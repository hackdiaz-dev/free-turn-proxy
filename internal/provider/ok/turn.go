package ok

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/samosvalishe/free-turn-proxy/internal/namegen"
)

const (
	joinPageURL   = "https://ok.ru/joincall/"
	videoChatCall = "https://ok.ru/dk?cmd=VideoChatCall&st.call.dir=JOINING&st.call.ft=CALL_AUDIO&st.cmd=anonymJoinCall&st.location=landing_anonym&st.call.link="
	joinTimeout   = 20 * time.Second
	maxJoinBody   = 1 << 20

	// Срок годности TURN-кредов OK совпадает с VK (username = "<expiryUnix>:<userId>").
	credentialLifetime = 10 * time.Minute
	cacheSafetyMargin  = 60 * time.Second
	minCredentialTTL   = 1 * time.Minute

	convByLinkAttr = `data-conversation-by-link="`
)

// ErrInvalidJoinLink означает, что ссылка на звонок недействительна или звонок недоступен
// гостю: чаще всего звонок завершён (OK открывает вместо него главную страницу).
var ErrInvalidJoinLink = errors.New("OK join: call link is not active (call ended or link is invalid)")

// TurnCredentials - WebRTC TURN-реквизиты из гостевой медиасессии OK Calls.
type TurnCredentials struct {
	Username    string
	Password    string
	ServerAddrs []string
	ExpiresAt   time.Time
	// SignalingEndpoint - сигнальный WebSocket гостевого участника, для [LeaveCall].
	SignalingEndpoint string
}

type conversationByLink struct {
	// Endpoint - сигнальный WebSocket гостя; через него гость выходит из звонка.
	Endpoint   string `json:"endpoint"`
	IceServers []struct {
		URLs       []string `json:"urls"`
		Username   string   `json:"username"`
		Credential string   `json:"credential"`
	} `json:"iceServers"`
}

// FetchGuestTurnCredentials присоединяется к звонку OK Calls как гость и возвращает
// TURN-реквизиты для релея. link - полный URL (https://ok.ru/joincall/<code>) или сам код.
func FetchGuestTurnCredentials(ctx context.Context, client *http.Client, link string) (TurnCredentials, error) {
	ctx, cancel := context.WithTimeout(ctx, joinTimeout)
	defer cancel()

	code := joinCode(link)
	if code == "" {
		return TurnCredentials{}, ErrInvalidJoinLink
	}

	// Общий cookie jar для GET страницы и POST VideoChatCall: гостевой POST
	// опирается на куки, выставленные страницей joincall.
	jar, err := cookiejar.New(nil)
	if err != nil {
		return TurnCredentials{}, fmt.Errorf("OK join: cookie jar: %w", err)
	}
	c := http.Client{Jar: jar}
	if client != nil {
		c.Transport = client.Transport
	}

	if err := getJoinPage(ctx, &c, code); err != nil {
		return TurnCredentials{}, err
	}
	return postVideoChatCall(ctx, &c, code)
}

func getJoinPage(ctx context.Context, c *http.Client, code string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, joinPageURL+code, nil)
	if err != nil {
		return fmt.Errorf("OK join: build page request: %w", err)
	}
	resp, err := c.Do(req)
	if err != nil {
		return fmt.Errorf("OK join: fetch page: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxJoinBody))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("OK join: page HTTP status %d", resp.StatusCode)
	}
	return nil
}

func postVideoChatCall(ctx context.Context, c *http.Client, code string) (TurnCredentials, error) {
	// Имя гостя - как у обычного участника, а не одинаковое "Guest" у всех.
	form := url.Values{"st.call.anonymName": {namegen.Generate()}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, videoChatCall+url.QueryEscape(code), strings.NewReader(form.Encode()))
	if err != nil {
		return TurnCredentials{}, fmt.Errorf("OK join: build join request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-Requested-With", "XMLHttpRequest")
	req.Header.Set("Origin", "https://ok.ru")
	req.Header.Set("Referer", joinPageURL+code)

	resp, err := c.Do(req)
	if err != nil {
		return TurnCredentials{}, fmt.Errorf("OK join: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return TurnCredentials{}, fmt.Errorf("OK join: HTTP status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxJoinBody+1))
	if err != nil {
		return TurnCredentials{}, fmt.Errorf("OK join: read response: %w", err)
	}
	if len(body) > maxJoinBody {
		return TurnCredentials{}, fmt.Errorf("OK join: response too large")
	}
	return parseConversation(string(body), time.Now())
}

// parseConversation извлекает TURN-реквизиты из HTML-атрибута data-conversation-by-link.
func parseConversation(page string, now time.Time) (TurnCredentials, error) {
	i := strings.Index(page, convByLinkAttr)
	if i < 0 {
		return TurnCredentials{}, ErrInvalidJoinLink
	}
	rest := page[i+len(convByLinkAttr):]
	// Внутренние кавычки JSON закодированы как &quot;, поэтому значение заканчивается
	// на первой литеральной двойной кавычке.
	end := strings.IndexByte(rest, '"')
	if end < 0 {
		return TurnCredentials{}, fmt.Errorf("OK join: unterminated conversation attribute")
	}
	var conv conversationByLink
	if err := json.Unmarshal([]byte(html.UnescapeString(rest[:end])), &conv); err != nil {
		return TurnCredentials{}, fmt.Errorf("OK join: decode conversation: %w", err)
	}
	for _, s := range conv.IceServers {
		if s.Username == "" || s.Credential == "" {
			continue // stun-сервер без реквизитов
		}
		addrs := parseTURNAddresses(s.URLs)
		if len(addrs) == 0 {
			continue
		}
		return TurnCredentials{
			Username:    s.Username,
			Password:    s.Credential,
			ServerAddrs: addrs,
			ExpiresAt:   parseTurnExpiry(s.Username, now),

			SignalingEndpoint: conv.Endpoint,
		}, nil
	}
	return TurnCredentials{}, fmt.Errorf("OK join: no TURN server in response")
}

// joinCode извлекает код звонка из ссылки joincall/<code> или возвращает уже очищенный код.
func joinCode(link string) string {
	s := strings.TrimSpace(link)
	if idx := strings.LastIndex(s, "joincall/"); idx != -1 {
		s = s[idx+len("joincall/"):]
	}
	if idx := strings.IndexAny(s, "/?#"); idx != -1 {
		s = s[:idx]
	}
	return s
}

func parseTURNAddresses(rawURLs []string) []string {
	addrs := make([]string, 0, len(rawURLs))
	for _, raw := range rawURLs {
		clean, _, _ := strings.Cut(strings.TrimSpace(raw), "?")
		addr := strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(clean, "turn:"), "turns:"))
		if addr != "" {
			addrs = append(addrs, addr)
		}
	}
	return addrs
}

// parseTurnExpiry берёт срок годности из username формата "<expiryUnix>:<userId>".
func parseTurnExpiry(username string, now time.Time) time.Time {
	fallback := now.Add(credentialLifetime - cacheSafetyMargin)
	expStr, _, ok := strings.Cut(username, ":")
	if !ok {
		return fallback
	}
	exp, err := strconv.ParseInt(expStr, 10, 64)
	if err != nil || exp <= 0 {
		return fallback
	}
	ttl := time.Unix(exp, 0).Sub(now) - cacheSafetyMargin
	if ttl < minCredentialTTL {
		ttl = minCredentialTTL
	}
	return now.Add(ttl)
}
