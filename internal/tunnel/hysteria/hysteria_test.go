package hysteria

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"fmt"
	"io"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	hyserver "github.com/apernet/hysteria/core/v2/server"
	"github.com/sagernet/gvisor/pkg/buffer"
	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/adapters/gonet"
	"github.com/sagernet/gvisor/pkg/tcpip/link/channel"
	"github.com/sagernet/gvisor/pkg/tcpip/network/ipv4"
	"github.com/sagernet/gvisor/pkg/tcpip/stack"
)

type testAuth struct{ password string }

func (a testAuth) Authenticate(_ net.Addr, auth string, _ uint64) (bool, string) {
	return auth == a.password, "test"
}

type pcFactory struct{ pc net.PacketConn }

func (f *pcFactory) New(net.Addr) (net.PacketConn, error) { return f.pc, nil }

func selfSigned(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"test"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// pump переносит пакеты между endpoint'ами, имитируя TUN в обе стороны.
func pump(from, to *channel.Endpoint) {
	for {
		pkt := from.ReadContext(context.Background())
		if pkt == nil {
			return
		}
		buf := pkt.ToBuffer()
		data := buf.Flatten()
		proto := pkt.NetworkProtocolNumber
		pkt.DecRef()
		np := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(data)})
		to.InjectInbound(proto, np)
		np.DecRef()
	}
}

func echoTCP(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(c, c); c.Close() }()
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return ln
}

func echoUDP(t *testing.T) net.PacketConn {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		buf := make([]byte, 65535)
		for {
			n, a, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			pc.WriteTo(buf[:n], a)
		}
	}()
	t.Cleanup(func() { pc.Close() })
	return pc
}

// startServer поднимает сервер Hysteria2 и возвращает адрес и SHA-256 отпечаток его сертификата.
func startServer(t *testing.T) (*net.UDPAddr, string) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cert := selfSigned(t)
	sum := sha256.Sum256(cert.Certificate[0])
	srv, err := hyserver.NewServer(&hyserver.Config{
		TLSConfig:     hyserver.TLSConfig{Certificates: []tls.Certificate{cert}},
		Conn:          pc,
		Authenticator: testAuth{password: "secret"},
	})
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve()
	t.Cleanup(func() { srv.Close() })
	return pc.LocalAddr().(*net.UDPAddr), hex.EncodeToString(sum[:])
}

// phoneStack имитирует приложение на Android: отправляет трафик в TUN-endpoint.
func phoneStack(t *testing.T, ep stack.LinkEndpoint) *stack.Stack {
	t.Helper()
	s, err := newStack(ep)
	if err != nil {
		t.Fatal(err)
	}
	addr := tcpip.ProtocolAddress{
		Protocol: ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{
			Address:   tcpip.AddrFrom4([4]byte{10, 0, 0, 2}),
			PrefixLen: 24,
		},
	}
	if err := s.AddProtocolAddress(nicID, addr, stack.AddressProperties{}); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestBackendForwardsTCPAndUDP(t *testing.T) {
	serverAddr, _ := startServer(t)
	tcpEcho := echoTCP(t)
	udpEcho := echoUDP(t)
	const tcpPort, udpPort = 443, 53

	// Фабрика транспорта: в приложении здесь PacketConn TURN-релея.
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })

	phoneEP := channel.New(1024, 1280, "")
	tunEP := channel.New(1024, 1280, "")
	go pump(phoneEP, tunEP)
	go pump(tunEP, phoneEP)

	b := New(Deps{Factory: &pcFactory{pc: pc}})
	b.rewrite = func(dst string) string {
		_, port, _ := net.SplitHostPort(dst)
		if port == fmt.Sprint(tcpPort) {
			return tcpEcho.Addr().String()
		}
		return udpEcho.LocalAddr().String()
	}
	if err := b.Up(Config{
		Server:     serverAddr.String(),
		Password:   "secret",
		ServerName: "test",
		Insecure:   true,
	}, tunEP); err != nil {
		t.Fatalf("up: %v", err)
	}
	t.Cleanup(func() { b.Down() })

	phone := phoneStack(t, phoneEP)

	conn, err := gonet.DialTCP(phone, tcpip.FullAddress{
		NIC:  nicID,
		Addr: tcpip.AddrFrom4([4]byte{10, 0, 0, 1}),
		Port: tcpPort,
	}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("tcp dial: %v", err)
	}
	defer conn.Close()
	msg := []byte("hello through hysteria tunnel")
	if _, err := conn.Write(msg); err != nil {
		t.Fatalf("tcp write: %v", err)
	}
	got := make([]byte, len(msg))
	conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("tcp read: %v", err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("tcp echo mismatch: %q", got)
	}

	uconn, err := gonet.DialUDP(phone, nil, &tcpip.FullAddress{
		NIC:  nicID,
		Addr: tcpip.AddrFrom4([4]byte{10, 0, 0, 1}),
		Port: udpPort,
	}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("udp dial: %v", err)
	}
	defer uconn.Close()
	umsg := []byte("dns-like datagram")
	if _, err := uconn.Write(umsg); err != nil {
		t.Fatalf("udp write: %v", err)
	}
	ubuf := make([]byte, 256)
	uconn.SetReadDeadline(time.Now().Add(10 * time.Second))
	n, err := uconn.Read(ubuf)
	if err != nil {
		t.Fatalf("udp read: %v", err)
	}
	if !bytes.Equal(ubuf[:n], umsg) {
		t.Fatalf("udp echo mismatch: %q", ubuf[:n])
	}
}

func TestUpRejectsEmptyConfig(t *testing.T) {
	b := New(Deps{Factory: &pcFactory{}})
	if err := b.Up(Config{}, channel.New(1, 1280, "")); err == nil {
		t.Fatal("expected error for empty config")
	}
}

func TestPinnedCertificate(t *testing.T) {
	serverAddr, pin := startServer(t)
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })

	wrong := strings.Repeat("0", 64)
	tunEP := channel.New(16, 1280, "")
	b := New(Deps{Factory: &pcFactory{pc: pc}})
	if err := b.Up(Config{Server: serverAddr.String(), Password: "secret", PinSHA256: wrong}, tunEP); err == nil {
		b.Down()
		t.Fatal("up with wrong pin must fail")
	}

	pc2, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc2.Close() })
	ok := New(Deps{Factory: &pcFactory{pc: pc2}})
	if err := ok.Up(Config{Server: serverAddr.String(), Password: "secret", PinSHA256: strings.ToUpper(pin)}, channel.New(16, 1280, "")); err != nil {
		t.Fatalf("up with right pin: %v", err)
	}
	ok.Down()
}

func TestPinMustBeSHA256Hex(t *testing.T) {
	for _, pin := range []string{"zz", strings.Repeat("a", 63)} {
		if _, err := tlsConfig(Config{PinSHA256: pin}, "x"); err == nil {
			t.Fatalf("pin %q accepted", pin)
		}
	}
}
