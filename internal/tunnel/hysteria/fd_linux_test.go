//go:build linux

package hysteria

import (
	"bytes"
	"io"
	"net"
	"syscall"
	"testing"
	"time"

	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/adapters/gonet"
	"github.com/sagernet/gvisor/pkg/tcpip/link/fdbased"
	"github.com/sagernet/gvisor/pkg/tcpip/network/ipv4"
)

// socketPair возвращает две стороны датаграммного канала: одна - "приложение",
// вторая - дескриптор TUN, который получает бэкенд.
func socketPair(t *testing.T) (int, int) {
	t.Helper()
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	return fds[0], fds[1]
}

func TestBackendUpFDForwardsOverKernelDescriptor(t *testing.T) {
	serverAddr, _ := startServer(t)
	tcpEcho := echoTCP(t)
	udpEcho := echoUDP(t)

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })

	appFD, tunFD := socketPair(t)
	appEP, err := fdbased.New(&fdbased.Options{FDs: []int{appFD}, MTU: 1280})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { appEP.Close() })

	b := New(Deps{Factory: &pcFactory{pc: pc}})
	b.rewrite = func(dst string) string {
		_, port, _ := net.SplitHostPort(dst)
		if port == "443" {
			return tcpEcho.Addr().String()
		}
		return udpEcho.LocalAddr().String()
	}
	if err := b.UpFD(Config{
		Server:     serverAddr.String(),
		Password:   "secret",
		ServerName: "test",
		Insecure:   true,
	}, tunFD, 1280); err != nil {
		t.Fatalf("up: %v", err)
	}
	t.Cleanup(func() { b.Down() })

	phone := phoneStack(t, appEP)

	conn, err := gonet.DialTCP(phone, tcpip.FullAddress{
		NIC:  nicID,
		Addr: tcpip.AddrFrom4([4]byte{10, 0, 0, 1}),
		Port: 443,
	}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("tcp dial: %v", err)
	}
	defer conn.Close()
	msg := []byte("tcp over kernel fd")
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
		Port: 53,
	}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("udp dial: %v", err)
	}
	defer uconn.Close()
	umsg := []byte("udp over kernel fd")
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
