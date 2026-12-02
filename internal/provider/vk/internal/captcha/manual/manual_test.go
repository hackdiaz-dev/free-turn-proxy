package manual

import (
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func newLocalCallbackReq(method, path, body string) *http.Request {
	req := httptest.NewRequestWithContext(context.Background(), method, localCaptchaOrigin()+path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", localCaptchaOrigin())
	return req
}

func TestPowCaptureHandlerRequiresSecretPath(t *testing.T) {
	const path = "/local-captcha-pow/test-secret"
	pow := "v2." + base64.StdEncoding.EncodeToString([]byte(`{"hash":"fixture"}`))
	keyCh := make(chan string, 1)
	handler := powCaptureHandler(path, keyCh)

	wrongPath := newLocalCallbackReq(http.MethodPost, "/local-captcha-pow/wrong-secret", "pow="+url.QueryEscape(pow))
	wrongPathResponse := httptest.NewRecorder()
	handler.ServeHTTP(wrongPathResponse, wrongPath)
	if wrongPathResponse.Code != http.StatusNotFound {
		t.Fatalf("wrong path status = %d, want %d", wrongPathResponse.Code, http.StatusNotFound)
	}

	wrongOrigin := newLocalCallbackReq(http.MethodPost, path, "pow="+url.QueryEscape(pow))
	wrongOrigin.Header.Set("Origin", "https://evil.example")
	wrongOriginResponse := httptest.NewRecorder()
	handler.ServeHTTP(wrongOriginResponse, wrongOrigin)
	if wrongOriginResponse.Code != http.StatusNotFound {
		t.Fatalf("wrong origin status = %d, want %d", wrongOriginResponse.Code, http.StatusNotFound)
	}

	request := newLocalCallbackReq(http.MethodPost, path, "pow="+url.QueryEscape(pow))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("valid request status = %d, want %d", response.Code, http.StatusOK)
	}
	if got := response.Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Fatalf("Access-Control-Allow-Origin = %q, want no CORS allow header", got)
	}
	select {
	case got := <-keyCh:
		if got != pow {
			t.Fatalf("captured PoW = %q, want %q", got, pow)
		}
	default:
		t.Fatal("valid request did not deliver PoW")
	}
}

func TestPowCaptureHandlerRejectsInvalidRequests(t *testing.T) {
	const path = "/local-captcha-pow/test-secret"
	handler := powCaptureHandler(path, make(chan string, 1))

	tests := []struct {
		name   string
		method string
		body   string
		want   int
	}{
		{name: "wrong method", method: http.MethodGet, want: http.StatusMethodNotAllowed},
		{name: "malformed envelope", method: http.MethodPost, body: "pow=not-base64", want: http.StatusBadRequest},
		{name: "missing envelope", method: http.MethodPost, want: http.StatusBadRequest},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			request := newLocalCallbackReq(tc.method, path, tc.body)
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != tc.want {
				t.Fatalf("status = %d, want %d", response.Code, tc.want)
			}
		})
	}
}

func TestCaptchaResultHandlerAcceptsLoopbackOrigins(t *testing.T) {
	const path = "/local-captcha-result/test-secret"
	keyCh := make(chan string, 1)
	handler := captchaResultHandler(path, keyCh)

	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "http://127.0.0.1:8765"+path, strings.NewReader("token=ok-tok"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "http://127.0.0.1:8765")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
	}
	if got := <-keyCh; got != "ok-tok" {
		t.Fatalf("token = %q, want ok-tok", got)
	}
}

func TestPathProxyURL(t *testing.T) {
	t.Parallel()
	if got := pathProxyURL("https://st.vk.ru"); got != "/_p/st.vk.ru/" {
		t.Fatalf("empty path = %q, want /_p/st.vk.ru/", got)
	}
	if got := pathProxyURL("https://st.vk.ru/a/b.js?v=1"); got != "/_p/st.vk.ru/a/b.js?v=1" {
		t.Fatalf("with path = %q", got)
	}
}

func TestRunCaptchaServerPresentsAfterListen(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	keyCh := make(chan string, 1)
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ready")
	})
	present := func(captchaURL string) {
		response, err := http.Get(captchaURL) //nolint:gosec,noctx // local test server
		if err != nil {
			t.Errorf("present called before server was ready: %v", err)
			keyCh <- "failed"
			return
		}
		_ = response.Body.Close()
		keyCh <- "token"
	}

	got, err := runCaptchaServerAndWait(ctx, handler, localCaptchaOrigin(), keyCh, false, present)
	if err != nil {
		t.Fatal(err)
	}
	if got != "token" {
		t.Fatalf("token = %q, want token", got)
	}
}

func TestRewriteProxyRedirectLocation(t *testing.T) {
	t.Parallel()

	targetURL, err := url.Parse("https://id.vk.ru/captcha")
	if err != nil {
		t.Fatalf("failed to parse target URL: %v", err)
	}

	testCases := []struct {
		name     string
		location string
		want     string
		ok       bool
	}{
		{
			name:     "keeps safe relative path",
			location: "/captcha?step=2",
			want:     "/captcha?step=2",
			ok:       true,
		},
		{
			name:     "rewrites same-origin absolute URL",
			location: "https://id.vk.ru/captcha?step=2",
			want:     "http://localhost:8765/captcha?step=2",
			ok:       true,
		},
		{
			name:     "blocks scheme-relative redirect",
			location: "//evil.example/captcha",
			ok:       false,
		},
		{
			name:     "blocks slash-backslash redirect",
			location: `/\evil.example/captcha`,
			ok:       false,
		},
		{
			name:     "blocks lookalike absolute host",
			location: "https://id.vk.ru.evil.example/captcha",
			ok:       false,
		},
	}

	for _, tc := range testCases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got, ok := rewriteProxyRedirectLocation(tc.location, targetURL)
			if ok != tc.ok {
				t.Fatalf("rewriteProxyRedirectLocation() ok = %v, want %v", ok, tc.ok)
			}
			if got != tc.want {
				t.Fatalf("rewriteProxyRedirectLocation() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestIsAllowedProxyHost(t *testing.T) {
	t.Parallel()

	tests := []struct {
		hostname string
		want     bool
	}{
		{"id.vk.ru", true},
		{"api.vk.com", true},
		{"vk.com", true},
		{"sun9-1.userapi.com", true},
		{"ads.vk.com", false},
		{"ads.vk.ru", false},
		{"top-fwz1.mail.ru", false},
		{"sdk-api.apptracer.ru", false},
		{"stats.vk-portal.net", false},
		{"evil.com", false},
	}

	for _, tc := range tests {
		t.Run(tc.hostname, func(t *testing.T) {
			t.Parallel()

			if got := isAllowedProxyHost(tc.hostname); got != tc.want {
				t.Fatalf("isAllowedProxyHost(%q) = %v, want %v", tc.hostname, got, tc.want)
			}
		})
	}
}
