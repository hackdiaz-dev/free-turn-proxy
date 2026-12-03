package ok

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sync"
	"time"

	fhttp "github.com/bogdanfinn/fhttp"
	"github.com/bogdanfinn/websocket"

	"github.com/samosvalishe/free-turn-proxy/internal/logx"
)

const (
	leaveTimeout   = 10 * time.Second
	hangupWait     = 3 * time.Second
	pingInterval   = 20 * time.Second
	maxReconnectIn = 30 * time.Second
)

// Параметры веб-клиента, без которых сигнальный сервер отклоняет подключение.
var signalingParams = url.Values{
	"platform":     {"WEB"},
	"appVersion":   {"1.1"},
	"version":      {"5"},
	"device":       {"browser"},
	"capabilities": {"2F7F"},
	"clientType":   {"VIDEOCHAT"},
	"tgt":          {"join"},
}

var hangupCmd = map[string]any{"command": "hangup", "sequence": 1, "reason": "HUNGUP"}

// signalingURL дополняет endpoint из ответа OK параметрами веб-клиента.
func signalingURL(endpoint string) (string, error) {
	u, err := url.Parse(endpoint)
	if err != nil || (u.Scheme != "wss" && u.Scheme != "ws") || u.Host == "" {
		return "", fmt.Errorf("bad signaling endpoint")
	}
	q := u.Query()
	for k, v := range signalingParams {
		if q.Get(k) == "" {
			q[k] = v
		}
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}

type signalingMsg struct {
	Type     string `json:"type"`
	Sequence int    `json:"sequence"`
	Message  string `json:"message"`
}

// dialSignaling подключается к сигнальному WebSocket гостя и читает первое
// сообщение (connection или error). client задаёт dialer (на Android - сокеты в обход VPN).
func dialSignaling(ctx context.Context, client *http.Client, endpoint string) (*websocket.Conn, error) {
	wsURL, err := signalingURL(endpoint)
	if err != nil {
		return nil, err
	}
	d := websocket.Dialer{HandshakeTimeout: leaveTimeout}
	if t, ok := transportOf(client); ok && t.DialContext != nil {
		d.NetDialContext = t.DialContext
	}
	h := fhttp.Header{}
	h.Set("Origin", "https://ok.ru")
	dctx, cancel := context.WithTimeout(ctx, leaveTimeout)
	defer cancel()
	ws, _, err := d.DialContext(dctx, wsURL, h)
	if err != nil {
		return nil, fmt.Errorf("signaling dial: %w", err)
	}
	_ = ws.SetReadDeadline(time.Now().Add(leaveTimeout))
	var first signalingMsg
	if err := ws.ReadJSON(&first); err != nil {
		_ = ws.Close()
		return nil, fmt.Errorf("signaling read: %w", err)
	}
	if first.Type == "error" {
		_ = ws.Close()
		return nil, fmt.Errorf("signaling: %s", first.Message)
	}
	_ = ws.SetReadDeadline(time.Time{})
	return ws, nil
}

// LeaveCall выводит гостевого участника из звонка одним подключением: connect + hangup.
// Пустой endpoint - выходить не из чего.
func LeaveCall(ctx context.Context, client *http.Client, endpoint string) error {
	if endpoint == "" {
		return nil
	}
	ws, err := dialSignaling(ctx, client, endpoint)
	if err != nil {
		return err
	}
	defer func() { _ = ws.Close() }()
	_ = ws.SetWriteDeadline(time.Now().Add(leaveTimeout))
	if err := ws.WriteJSON(hangupCmd); err != nil {
		return fmt.Errorf("signaling hangup: %w", err)
	}
	_ = ws.SetReadDeadline(time.Now().Add(leaveTimeout))
	for {
		var msg signalingMsg
		if err := ws.ReadJSON(&msg); err != nil {
			if _, ok := errors.AsType[*websocket.CloseError](err); ok {
				return nil // сервер закрыл соединение после hangup
			}
			return fmt.Errorf("signaling hangup response: %w", err)
		}
		switch {
		case msg.Type == "error":
			return fmt.Errorf("signaling hangup: %s", msg.Message)
		case msg.Type == "response" && msg.Sequence == 1:
			return nil
		}
	}
}

// heldCall держит гостя в звонке, пока жива сессия: открытый сигнальный WebSocket
// с пингами, переподключение при обрыве. Leave отправляет hangup и закрывает соединение.
type heldCall struct {
	client   *http.Client
	endpoint string
	log      logx.Logger

	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{}

	mu       sync.Mutex
	ws       *websocket.Conn
	hungUp   chan struct{} // закрывается, когда сервер ответил на hangup
	leaving  bool
	leftOnce sync.Once
}

func holdCall(client *http.Client, endpoint string, log logx.Logger) *heldCall {
	ctx, cancel := context.WithCancel(context.Background())
	h := &heldCall{
		client: client, endpoint: endpoint, log: log,
		ctx: ctx, cancel: cancel, done: make(chan struct{}), hungUp: make(chan struct{}),
	}
	go h.run()
	return h
}

func (h *heldCall) run() {
	defer close(h.done)
	backoff := time.Second
	for h.ctx.Err() == nil {
		ws, err := dialSignaling(h.ctx, h.client, h.endpoint)
		if err != nil {
			if h.ctx.Err() != nil {
				return
			}
			h.log.Infof("[OK] Hold call: %v (retry in %v)", err, backoff)
			select {
			case <-h.ctx.Done():
				return
			case <-time.After(backoff):
			}
			backoff = min(backoff*2, maxReconnectIn)
			continue
		}
		backoff = time.Second
		h.mu.Lock()
		if h.leaving {
			h.mu.Unlock()
			_ = ws.Close()
			return
		}
		h.ws = ws
		h.mu.Unlock()

		h.serve(ws)

		h.mu.Lock()
		h.ws = nil
		leaving := h.leaving
		h.mu.Unlock()
		_ = ws.Close()
		if leaving {
			return
		}
		if h.ctx.Err() == nil {
			h.log.Infof("[OK] Hold call: signaling closed, reconnecting")
		}
	}
}

// serve читает соединение до обрыва и шлёт пинги; ответ на hangup закрывает hungUp.
func (h *heldCall) serve(ws *websocket.Conn) {
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		t := time.NewTicker(pingInterval)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
				_ = ws.WriteControl(websocket.PingMessage, nil, time.Now().Add(5*time.Second))
			}
		}
	}()
	for {
		var msg signalingMsg
		if err := ws.ReadJSON(&msg); err != nil {
			return
		}
		if msg.Type == "response" && msg.Sequence == 1 {
			h.mu.Lock()
			leaving := h.leaving
			h.mu.Unlock()
			if leaving {
				h.leftOnce.Do(func() { close(h.hungUp) })
				return
			}
		}
	}
}

// Leave выводит гостя из звонка: hangup через открытое соединение, а если его
// сейчас нет - отдельным подключением. Повторный вызов ничего не делает.
func (h *heldCall) Leave() error {
	h.mu.Lock()
	if h.leaving {
		h.mu.Unlock()
		return nil
	}
	h.leaving = true
	ws := h.ws
	h.mu.Unlock()

	var err error
	if ws != nil {
		_ = ws.SetWriteDeadline(time.Now().Add(hangupWait))
		if werr := ws.WriteJSON(hangupCmd); werr != nil {
			err = fmt.Errorf("signaling hangup: %w", werr)
		} else {
			select {
			case <-h.hungUp:
			case <-h.done:
			case <-time.After(hangupWait):
				err = errors.New("signaling hangup: no response")
			}
		}
		_ = ws.Close()
	} else {
		err = LeaveCall(context.Background(), h.client, h.endpoint)
	}
	h.cancel()
	<-h.done
	return err
}

func transportOf(c *http.Client) (*http.Transport, bool) {
	if c == nil {
		return nil, false
	}
	t, ok := c.Transport.(*http.Transport)
	return t, ok
}
