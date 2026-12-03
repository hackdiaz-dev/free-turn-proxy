package ok

import (
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

// Фрагмент реального ответа VideoChatCall: JSON закодирован как HTML-атрибут (&quot;).
const sampleConversation = `<div data-module="call2" data-conversation-by-link="{&quot;conversationId&quot;:&quot;abc&quot;,&quot;iceServers&quot;:[{&quot;urls&quot;:[&quot;stun:videostun.okcdn.ru:19302&quot;]},{&quot;urls&quot;:[&quot;turn:90.156.236.72:19302&quot;,&quot;turn:91.231.135.129:19302?transport=udp&quot;],&quot;username&quot;:&quot;4102444800:584663801927&quot;,&quot;credential&quot;:&quot;secretpass&quot;}]}" class="h-mod"></div>`

func TestParseConversation(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	creds, err := parseConversation(sampleConversation, now)
	if err != nil {
		t.Fatal(err)
	}
	if creds.Username != "4102444800:584663801927" || creds.Password != "secretpass" {
		t.Fatalf("creds = %q / %q", creds.Username, creds.Password)
	}
	want := []string{"90.156.236.72:19302", "91.231.135.129:19302"}
	if strings.Join(creds.ServerAddrs, ",") != strings.Join(want, ",") {
		t.Fatalf("addrs = %v, want %v", creds.ServerAddrs, want)
	}
	if !creds.ExpiresAt.After(now) {
		t.Fatalf("expiry %v not after %v", creds.ExpiresAt, now)
	}
}

func TestParseConversationErrors(t *testing.T) {
	now := time.Now()
	for _, tc := range []struct {
		name, page, want string
	}{
		{"no attribute", `<div>nothing here</div>`, "call link is not active"},
		{"stun only", `<div data-conversation-by-link="{&quot;iceServers&quot;:[{&quot;urls&quot;:[&quot;stun:x:1&quot;]}]}"></div>`, "no TURN server"},
		{"bad json", `<div data-conversation-by-link="{not json}"></div>`, "decode conversation"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := parseConversation(tc.page, now); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want %q, got %v", tc.want, err)
			}
		})
	}
}

func TestJoinCode(t *testing.T) {
	for in, want := range map[string]string{
		"https://ok.ru/joincall/ABC-123?x=1": "ABC-123",
		"ok.ru/joincall/ABC-123/":            "ABC-123",
		"  ABC-123  ":                        "ABC-123",
		"":                                   "",
	} {
		if got := joinCode(in); got != want {
			t.Fatalf("joinCode(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestFetchGuestTurnCredentials(t *testing.T) {
	var sawGet, sawPost bool
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.Body != nil {
			defer func() { _ = req.Body.Close() }()
		}
		switch req.Method {
		case http.MethodGet:
			sawGet = true
			if !strings.HasSuffix(req.URL.Path, "/joincall/CODE") {
				t.Fatalf("GET path = %q", req.URL.Path)
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("<html>form</html>")), Header: http.Header{}}, nil
		case http.MethodPost:
			sawPost = true
			if req.URL.Query().Get("st.call.link") != "CODE" || req.URL.Query().Get("st.cmd") != "anonymJoinCall" {
				t.Fatalf("POST query = %q", req.URL.RawQuery)
			}
			body, _ := io.ReadAll(req.Body)
			form, _ := url.ParseQuery(string(body))
			if name := form.Get("st.call.anonymName"); name == "" || name == "Guest" {
				t.Fatalf("guest name = %q, want generated name", name)
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(sampleConversation)), Header: http.Header{}}, nil
		default:
			t.Fatalf("unexpected method %s", req.Method)
			return nil, nil
		}
	})}

	creds, err := FetchGuestTurnCredentials(t.Context(), client, "https://ok.ru/joincall/CODE")
	if err != nil {
		t.Fatal(err)
	}
	if !sawGet || !sawPost {
		t.Fatalf("flow incomplete: get=%v post=%v", sawGet, sawPost)
	}
	if creds.Password != "secretpass" || len(creds.ServerAddrs) != 2 {
		t.Fatalf("creds = %+v", creds)
	}
}

func TestParseConversationSignalingEndpoint(t *testing.T) {
	page := strings.Replace(sampleConversation, `{&quot;conversationId`,
		`{&quot;endpoint&quot;:&quot;wss://videowebrtc.okcdn.ru/ws2?token=T&amp;userId=1&quot;,&quot;conversationId`, 1)
	creds, err := parseConversation(page, time.Unix(1_700_000_000, 0))
	if err != nil {
		t.Fatal(err)
	}
	if creds.SignalingEndpoint != "wss://videowebrtc.okcdn.ru/ws2?token=T&userId=1" {
		t.Fatalf("endpoint = %q", creds.SignalingEndpoint)
	}
}
