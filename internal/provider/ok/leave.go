package ok

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"time"

	fhttp "github.com/bogdanfinn/fhttp"
	"github.com/bogdanfinn/websocket"
)

const leaveTimeout = 10 * time.Second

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

// LeaveCall выводит гостевого участника из звонка: подключается к его сигнальному
// WebSocket и отправляет hangup. Пустой endpoint - выходить не из чего.
// client задаёт dialer (на Android - защищённые от VPN сокеты).
func LeaveCall(ctx context.Context, client *http.Client, endpoint string) error {
	if endpoint == "" {
		return nil
	}
	wsURL, err := signalingURL(endpoint)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, leaveTimeout)
	defer cancel()

	d := websocket.Dialer{HandshakeTimeout: leaveTimeout}
	if t, ok := transportOf(client); ok && t.DialContext != nil {
		d.NetDialContext = t.DialContext
	}
	h := fhttp.Header{}
	h.Set("Origin", "https://ok.ru")
	ws, _, err := d.DialContext(ctx, wsURL, h)
	if err != nil {
		return fmt.Errorf("signaling dial: %w", err)
	}
	defer func() { _ = ws.Close() }()
	if dl, ok := ctx.Deadline(); ok {
		_ = ws.SetReadDeadline(dl)
		_ = ws.SetWriteDeadline(dl)
	}

	// Сервер сначала присылает connection (или error); hangup шлём после него.
	var first struct {
		Type    string `json:"type"`
		Message string `json:"message"`
	}
	if err := ws.ReadJSON(&first); err != nil {
		return fmt.Errorf("signaling read: %w", err)
	}
	if first.Type == "error" {
		return fmt.Errorf("signaling: %s", first.Message)
	}
	if err := ws.WriteJSON(map[string]any{"command": "hangup", "sequence": 1, "reason": "HUNGUP"}); err != nil {
		return fmt.Errorf("signaling hangup: %w", err)
	}
	// Ждём ответ на hangup (sequence 1), пропуская уведомления.
	for {
		var msg struct {
			Type     string `json:"type"`
			Sequence int    `json:"sequence"`
			Message  string `json:"message"`
		}
		if err := ws.ReadJSON(&msg); err != nil {
			var ce *websocket.CloseError
			if errors.As(err, &ce) {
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

func transportOf(c *http.Client) (*http.Transport, bool) {
	if c == nil {
		return nil, false
	}
	t, ok := c.Transport.(*http.Transport)
	return t, ok
}
