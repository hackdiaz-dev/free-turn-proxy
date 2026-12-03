// Package hysteria поднимает туннель поверх Hysteria2. IP-пакеты из link-endpoint
// (TUN) разворачиваются gVisor-стеком в TCP- и UDP-потоки, которые уходят через
// клиент Hysteria2. Транспорт до сервера подставляет вызывающий код (TURN-релей).
package hysteria

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/apernet/hysteria/core/v2/client"
	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/adapters/gonet"
	"github.com/sagernet/gvisor/pkg/tcpip/header"
	"github.com/sagernet/gvisor/pkg/tcpip/network/ipv4"
	"github.com/sagernet/gvisor/pkg/tcpip/network/ipv6"
	"github.com/sagernet/gvisor/pkg/tcpip/stack"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/icmp"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/tcp"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/udp"
	"github.com/sagernet/gvisor/pkg/waiter"

	"github.com/samosvalishe/free-turn-proxy/internal/logx"
	"github.com/samosvalishe/free-turn-proxy/internal/tunnel"
)

const nicID tcpip.NICID = 1

// Config задаёт подключение к серверу Hysteria2.
type Config struct {
	Server     string // host:port сервера
	Password   string
	ServerName string // SNI; пусто - берётся хост из Server
	// PinSHA256 - SHA-256 отпечаток DER-сертификата сервера (hex, 64 символа).
	// Задан - сертификат проверяется только по нему, остальные проверки не нужны.
	PinSHA256 string
	Insecure  bool // пропустить проверку сертификата (без отпечатка)
}

// Deps - зависимости бэкенда.
type Deps struct {
	// Factory отдаёт транспорт до сервера (в приложении - PacketConn TURN-релея).
	Factory client.ConnFactory
	Log     logx.Logger
}

// Backend - туннель Hysteria2. Не потокобезопасен для параллельного Up.
type Backend struct {
	deps Deps

	mu     sync.Mutex
	cli    client.Client
	stk    *stack.Stack
	ep     stack.LinkEndpoint
	closed chan struct{}

	tx, rx    atomic.Int64
	connected time.Time

	// rewrite переписывает адрес назначения перед открытием потока; в тестах
	// подменяет виртуальный адрес на эхо-сервер. В приложении не задаётся.
	rewrite func(dst string) string
}

func New(deps Deps) *Backend {
	deps.Log = logx.OrNop(deps.Log)
	return &Backend{deps: deps}
}

// Up поднимает клиент Hysteria2 и стек, который обслуживает пакеты из ep.
func (b *Backend) Up(cfg Config, ep stack.LinkEndpoint) error {
	if cfg.Server == "" || cfg.Password == "" {
		return errors.New("hysteria: server and password are required")
	}
	if b.deps.Factory == nil {
		return errors.New("hysteria: transport factory is nil")
	}
	serverAddr, err := net.ResolveUDPAddr("udp", cfg.Server)
	if err != nil {
		return fmt.Errorf("hysteria: server address: %w", err)
	}
	serverName := cfg.ServerName
	if serverName == "" {
		if host, _, err := net.SplitHostPort(cfg.Server); err == nil {
			serverName = host
		}
	}

	b.mu.Lock()
	defer b.mu.Unlock()
	if b.cli != nil {
		return errors.New("hysteria: tunnel is already up")
	}

	tlsCfg, err := tlsConfig(cfg, serverName)
	if err != nil {
		return err
	}
	cli, _, err := client.NewClient(&client.Config{
		ConnFactory: b.deps.Factory,
		ServerAddr:  serverAddr,
		Auth:        cfg.Password,
		TLSConfig:   tlsCfg,
	})
	if err != nil {
		return fmt.Errorf("hysteria: connect: %w", err)
	}

	stk, err := newStack(ep)
	if err != nil {
		cli.Close()
		return err
	}
	b.attach(stk, cli)

	b.cli = cli
	b.stk = stk
	b.ep = ep
	b.connected = time.Now()
	b.closed = make(chan struct{})
	b.deps.Log.Infof("tunnel: hysteria up, server %s", cfg.Server)
	return nil
}

// UpFD поднимает туннель поверх дескриптора TUN. Владение fd переходит к бэкенду
// при любом исходе, как у awg.Backend.Up.
func (b *Backend) UpFD(cfg Config, fd, mtu int) error {
	ep, err := newFDEndpoint(fd, mtu)
	if err != nil {
		closeFD(fd)
		return err
	}
	if err := b.Up(cfg, ep); err != nil {
		ep.Close()
		return err
	}
	return nil
}

func closeFD(fd int) {
	_ = os.NewFile(uintptr(fd), "tun").Close()
}

// Down закрывает стек, клиент и endpoint. Повторный вызов безопасен.
func (b *Backend) Down() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.cli == nil {
		return nil
	}
	close(b.closed)
	b.stk.Destroy()
	b.ep.Close()
	b.cli.Close()
	b.cli, b.stk, b.ep = nil, nil, nil
	b.deps.Log.Infof("tunnel: hysteria down")
	return nil
}

// Stats отдаёт счётчики трафика туннеля. LastHandshake - момент установки QUIC-соединения.
func (b *Backend) Stats() (tunnel.Stats, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return tunnel.Stats{
		RxBytes:       b.rx.Load(),
		TxBytes:       b.tx.Load(),
		LastHandshake: b.connected,
	}, nil
}

// tlsConfig проверяет сертификат по отпечатку, если он задан, иначе по обычной цепочке
// (или без проверки при Insecure).
func tlsConfig(cfg Config, serverName string) (client.TLSConfig, error) {
	tc := client.TLSConfig{ServerName: serverName, InsecureSkipVerify: cfg.Insecure}
	if cfg.PinSHA256 == "" {
		return tc, nil
	}
	want, err := hex.DecodeString(strings.ToLower(cfg.PinSHA256))
	if err != nil || len(want) != sha256.Size {
		return tc, errors.New("hysteria: pinSHA256 must be 64 hex characters")
	}
	tc.InsecureSkipVerify = true
	tc.VerifyPeerCertificate = func(raw [][]byte, _ [][]*x509.Certificate) error {
		if len(raw) == 0 {
			return errors.New("hysteria: server sent no certificate")
		}
		sum := sha256.Sum256(raw[0])
		if !bytes.Equal(sum[:], want) {
			return errors.New("hysteria: server certificate does not match pinSHA256")
		}
		return nil
	}
	return tc, nil
}

// countCopy переносит поток и добавляет размер в n.
func countCopy(dst io.Writer, src io.Reader, n *atomic.Int64) {
	buf := make([]byte, 32*1024)
	for {
		m, err := src.Read(buf)
		if m > 0 {
			n.Add(int64(m))
			if _, werr := dst.Write(buf[:m]); werr != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

func newStack(ep stack.LinkEndpoint) (*stack.Stack, error) {
	s := stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{
			tcp.NewProtocol, udp.NewProtocol, icmp.NewProtocol4, icmp.NewProtocol6,
		},
	})
	if err := s.CreateNICWithOptions(nicID, ep, stack.NICOptions{}); err != nil {
		return nil, fmt.Errorf("hysteria: create nic: %v", err)
	}
	s.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: nicID},
		{Destination: header.IPv6EmptySubnet, NIC: nicID},
	})
	if err := s.SetSpoofing(nicID, true); err != nil {
		return nil, fmt.Errorf("hysteria: spoofing: %v", err)
	}
	if err := s.SetPromiscuousMode(nicID, true); err != nil {
		return nil, fmt.Errorf("hysteria: promiscuous: %v", err)
	}
	return s, nil
}

func (b *Backend) target(id stack.TransportEndpointID) string {
	dst := net.JoinHostPort(id.LocalAddress.String(), fmt.Sprint(id.LocalPort))
	if b.rewrite != nil {
		return b.rewrite(dst)
	}
	return dst
}

// attach ставит форвардеры TCP и UDP: каждый поток открывается в Hysteria2.
func (b *Backend) attach(s *stack.Stack, cli client.Client) {
	tcpFwd := tcp.NewForwarder(s, 0, 1024, func(r *tcp.ForwarderRequest) {
		id := r.ID()
		var wq waiter.Queue
		ep, err := r.CreateEndpoint(&wq)
		if err != nil {
			r.Complete(true)
			return
		}
		r.Complete(false)
		inConn := gonet.NewTCPConn(&wq, ep)
		out, errDial := cli.TCP(b.target(id))
		if errDial != nil {
			inConn.Close()
			return
		}
		go func() { countCopy(out, inConn, &b.tx); out.Close() }()
		go func() { countCopy(inConn, out, &b.rx); inConn.Close() }()
	})
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpFwd.HandlePacket)

	udpFwd := udp.NewForwarder(s, func(r *udp.ForwarderRequest) bool {
		id := r.ID()
		var wq waiter.Queue
		ep, err := r.CreateEndpoint(&wq)
		if err != nil {
			return true
		}
		inConn := gonet.NewUDPConn(&wq, ep)
		out, errDial := cli.UDP()
		if errDial != nil {
			inConn.Close()
			return true
		}
		dst := b.target(id)
		go func() {
			defer inConn.Close()
			buf := make([]byte, 65535)
			for {
				n, _, err := inConn.ReadFrom(buf)
				if err != nil {
					return
				}
				if out.Send(buf[:n], dst) != nil {
					return
				}
				b.tx.Add(int64(n))
			}
		}()
		go func() {
			defer out.Close()
			for {
				data, _, err := out.Receive()
				if err != nil {
					return
				}
				if _, err := inConn.Write(data); err != nil {
					return
				}
				b.rx.Add(int64(len(data)))
			}
		}()
		return true
	})
	s.SetTransportProtocolHandler(udp.ProtocolNumber, udpFwd.HandlePacket)
}
