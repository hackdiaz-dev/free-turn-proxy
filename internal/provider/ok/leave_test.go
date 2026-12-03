package ok

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	fhttp "github.com/bogdanfinn/fhttp"
	"github.com/bogdanfinn/fhttp/httptest"
	"github.com/bogdanfinn/websocket"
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
