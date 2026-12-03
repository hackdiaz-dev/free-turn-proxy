package ok

import (
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	fhttp "github.com/bogdanfinn/fhttp"
	"github.com/bogdanfinn/fhttp/httptest"
	"github.com/bogdanfinn/websocket"

	"github.com/samosvalishe/free-turn-proxy/internal/logx"
	"github.com/samosvalishe/free-turn-proxy/internal/provider"
	"github.com/samosvalishe/free-turn-proxy/internal/provider/multi"
)

func TestSignalingURLAddsWebClientParams(t *testing.T) {
	got, err := signalingURL("wss://videowebrtc.okcdn.ru/ws2?userId=1&token=T&appVersion=9")
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(got)
	q := u.Query()
	if q.Get("token") != "T" || q.Get("userId") != "1" {
		t.Fatalf("original params lost: %s", got)
	}
	if q.Get("appVersion") != "9" {
		t.Fatalf("existing param overwritten: %s", got)
	}
	if q.Get("device") != "browser" || q.Get("platform") != "WEB" {
		t.Fatalf("web client params missing: %s", got)
	}
	for _, bad := range []string{"https://ok.ru/x", "wss://", "::"} {
		if _, err := signalingURL(bad); err == nil {
			t.Fatalf("signalingURL(%q) accepted", bad)
		}
	}
}

// signalingServer отвечает как сигнальный сервер OK: connection, затем ответ на hangup.
func signalingServer(t *testing.T, first string, gotHangup *bool) *httptest.Server {
	t.Helper()
	up := websocket.Upgrader{CheckOrigin: func(*fhttp.Request) bool { return true }}
	return httptest.NewServer(fhttp.HandlerFunc(func(w fhttp.ResponseWriter, r *fhttp.Request) {
		if r.URL.Query().Get("device") == "" {
			t.Errorf("signaling request without device param: %s", r.URL.RawQuery)
		}
		ws, err := up.Upgrade(w, r, nil)
		if err != nil {
			t.Errorf("upgrade: %v", err)
			return
		}
		defer func() { _ = ws.Close() }()
		_ = ws.WriteMessage(websocket.TextMessage, []byte(first))
		var cmd struct {
			Command  string `json:"command"`
			Sequence int    `json:"sequence"`
		}
		if err := ws.ReadJSON(&cmd); err != nil {
			return
		}
		if cmd.Command == "hangup" {
			*gotHangup = true
		}
		_ = ws.WriteMessage(websocket.TextMessage, []byte(`{"type":"notification","notification":"x"}`))
		_ = ws.WriteJSON(map[string]any{"type": "response", "sequence": cmd.Sequence})
	}))
}

func TestLeaveCallSendsHangup(t *testing.T) {
	var hung bool
	srv := signalingServer(t, `{"type":"notification","notification":"connection"}`, &hung)
	defer srv.Close()
	ep := "ws" + strings.TrimPrefix(srv.URL, "http") + "/ws2?token=T"
	if err := LeaveCall(t.Context(), &http.Client{Transport: &http.Transport{}}, ep); err != nil {
		t.Fatal(err)
	}
	if !hung {
		t.Fatal("hangup not sent")
	}
}

func TestLeaveCallReportsSignalingError(t *testing.T) {
	var hung bool
	srv := signalingServer(t, `{"type":"error","error":"invalid-request","message":"Parameter x is required"}`, &hung)
	defer srv.Close()
	ep := "ws" + strings.TrimPrefix(srv.URL, "http") + "/ws2"
	err := LeaveCall(t.Context(), nil, ep)
	if err == nil || !strings.Contains(err.Error(), "Parameter x is required") {
		t.Fatalf("err = %v", err)
	}
	if hung {
		t.Fatal("hangup sent after error")
	}
}

func TestLeaveCallWithoutEndpointIsNoop(t *testing.T) {
	if err := LeaveCall(t.Context(), nil, ""); err != nil {
		t.Fatal(err)
	}
}

// holdServer - сигнальный сервер для heldCall: считает подключения и hangup,
// по dropFirst закрывает первое подключение сразу после connection.
type holdServer struct {
	mu      sync.Mutex
	conns   int
	hangups int
	open    int
}

func (s *holdServer) stats() (conns, hangups, open int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.conns, s.hangups, s.open
}

func newHoldServer(t *testing.T, dropFirst bool) (*holdServer, string, func()) {
	t.Helper()
	hs := &holdServer{}
	up := websocket.Upgrader{CheckOrigin: func(*fhttp.Request) bool { return true }}
	srv := httptest.NewServer(fhttp.HandlerFunc(func(w fhttp.ResponseWriter, r *fhttp.Request) {
		ws, err := up.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer func() { _ = ws.Close() }()
		hs.mu.Lock()
		hs.conns++
		n := hs.conns
		hs.open++
		hs.mu.Unlock()
		defer func() { hs.mu.Lock(); hs.open--; hs.mu.Unlock() }()
		_ = ws.WriteMessage(websocket.TextMessage, []byte(`{"type":"notification","notification":"connection"}`))
		if dropFirst && n == 1 {
			return
		}
		for {
			var cmd struct {
				Command  string `json:"command"`
				Sequence int    `json:"sequence"`
			}
			if err := ws.ReadJSON(&cmd); err != nil {
				return
			}
			if cmd.Command == "hangup" {
				hs.mu.Lock()
				hs.hangups++
				hs.mu.Unlock()
				_ = ws.WriteJSON(map[string]any{"type": "response", "sequence": cmd.Sequence})
				return
			}
		}
	}))
	return hs, "ws" + strings.TrimPrefix(srv.URL, "http") + "/ws2?token=T", srv.Close
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition not met in time")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestHeldCallStaysUntilLeave(t *testing.T) {
	hs, ep, stop := newHoldServer(t, false)
	defer stop()
	h := holdCall(nil, ep, logx.Nop())
	waitFor(t, func() bool { _, _, open := hs.stats(); return open == 1 })
	time.Sleep(200 * time.Millisecond)
	if _, hangups, open := hs.stats(); hangups != 0 || open != 1 {
		t.Fatalf("guest left early: hangups=%d open=%d", hangups, open)
	}
	if err := h.Leave(); err != nil {
		t.Fatal(err)
	}
	if conns, hangups, _ := hs.stats(); hangups != 1 || conns != 1 {
		t.Fatalf("leave: conns=%d hangups=%d", conns, hangups)
	}
	if err := h.Leave(); err != nil {
		t.Fatalf("second Leave: %v", err)
	}
}

func TestHeldCallReconnectsAfterDrop(t *testing.T) {
	hs, ep, stop := newHoldServer(t, true)
	defer stop()
	h := holdCall(nil, ep, logx.Nop())
	waitFor(t, func() bool { conns, _, open := hs.stats(); return conns == 2 && open == 1 })
	if err := h.Leave(); err != nil {
		t.Fatal(err)
	}
	if _, hangups, _ := hs.stats(); hangups != 1 {
		t.Fatalf("hangups = %d", hangups)
	}
}

func TestHeldCallLeaveWithoutConnection(t *testing.T) {
	// Endpoint недоступен: hold крутит переподключение, Leave не виснет и сообщает ошибку.
	h := holdCall(nil, "ws://127.0.0.1:1/ws2", logx.Nop())
	done := make(chan error, 1)
	go func() { done <- h.Leave() }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("Leave without signaling reported success")
		}
	case <-time.After(15 * time.Second):
		t.Fatal("Leave hung")
	}
}

func TestProviderCloseLeavesHeldCalls(t *testing.T) {
	hs, ep, stop := newHoldServer(t, false)
	defer stop()
	p, err := New(Config{Link: "CODE", StreamsPerCache: 1})
	if err != nil {
		t.Fatal(err)
	}
	for id := 1; id <= 2; id++ {
		c, _ := p.cacheFor(id)
		c.swapCall(holdCall(nil, ep, logx.Nop()))
	}
	waitFor(t, func() bool { _, _, open := hs.stats(); return open == 2 })
	m := multi.New([]provider.Provider{p})
	m.Close()
	if _, hangups, _ := hs.stats(); hangups != 2 {
		t.Fatalf("hangups after Close = %d, want 2", hangups)
	}
	p.Close() // повторно - без паники и без новых hangup
	if _, hangups, _ := hs.stats(); hangups != 2 {
		t.Fatalf("hangups after second Close = %d", hangups)
	}
}
