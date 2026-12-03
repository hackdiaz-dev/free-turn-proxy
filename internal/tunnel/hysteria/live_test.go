package hysteria

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"os"
	"testing"
	"time"

	"github.com/sagernet/gvisor/pkg/tcpip/link/channel"
)

// TestLiveServer подключается к внешнему серверу Hysteria2, поднятому установщиком.
// Запускается только при HY_LIVE_INFO (путь к client.json) и HY_LIVE_SERVER (host:port).
func TestLiveServer(t *testing.T) {
	infoPath, server := os.Getenv("HY_LIVE_INFO"), os.Getenv("HY_LIVE_SERVER")
	if infoPath == "" || server == "" {
		t.Skip("HY_LIVE_INFO/HY_LIVE_SERVER не заданы")
	}
	raw, err := os.ReadFile(infoPath)
	if err != nil {
		t.Fatal(err)
	}
	var info struct {
		Password  string `json:"password"`
		PinSHA256 string `json:"pinSHA256"`
	}
	if err := json.Unmarshal(raw, &info); err != nil {
		t.Fatal(err)
	}

	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(c, c); c.Close() }()
		}
	}()

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()

	b := New(Deps{Factory: &pcFactory{pc: pc}})
	if err := b.Up(Config{Server: server, Password: info.Password, PinSHA256: info.PinSHA256}, channel.New(16, 1280, "")); err != nil {
		t.Fatalf("up: %v", err)
	}
	defer b.Down()

	conn, err := b.cli.TCP(echo.Addr().String())
	if err != nil {
		t.Fatalf("tcp via hysteria: %v", err)
	}
	defer conn.Close()
	msg := []byte("live hysteria2 round trip")
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := conn.Write(msg); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("echo mismatch: %q", got)
	}
}
