package ok

import (
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pion/stun/v4"
)

// countingClient отвечает sampleConversation на POST и считает обращения к сети.
type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func countingClient(posts *int32) *http.Client {
	return &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.Body != nil {
			defer func() { _ = req.Body.Close() }()
		}
		body := "<html>form</html>"
		if req.Method == http.MethodPost {
			atomic.AddInt32(posts, 1)
			body = sampleConversation
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}}, nil
	})}
}

func newTestProvider(t *testing.T, posts *int32) *Provider {
	t.Helper()
	p, err := New(Config{Link: "https://ok.ru/joincall/CODE", Client: countingClient(posts)})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestProviderCachesPerGroup(t *testing.T) {
	var posts int32
	p := newTestProvider(t, &posts)

	// Два стрима одной группы (streamsPerCache=12 по умолчанию) делят один fetch.
	for _, sid := range []int{1, 2, 12} {
		if _, err := p.GetCredentials(t.Context(), sid); err != nil {
			t.Fatalf("stream %d: %v", sid, err)
		}
	}
	if posts != 1 {
		t.Fatalf("posts = %d, want 1 (cached across group)", posts)
	}
	// Стрим 13 попадает в следующую группу - отдельный fetch.
	if _, err := p.GetCredentials(t.Context(), 13); err != nil {
		t.Fatal(err)
	}
	if posts != 2 {
		t.Fatalf("posts = %d, want 2 (new cache group)", posts)
	}
}

func TestProviderExpiryRefetch(t *testing.T) {
	var posts int32
	p := newTestProvider(t, &posts)
	// Протухшие креды в кеше: следующий GetCredentials обязан сходить за новыми.
	c, _ := p.cacheFor(1)
	c.store(TurnCredentials{Username: "u", Password: "p", ServerAddrs: []string{"1.2.3.4:1"}, ExpiresAt: time.Now().Add(-time.Second)})
	if _, err := p.GetCredentials(t.Context(), 1); err != nil {
		t.Fatal(err)
	}
	if posts != 1 {
		t.Fatalf("posts = %d, want 1 (expired creds must refetch)", posts)
	}
}

func TestProviderAuthErrorRecovery(t *testing.T) {
	var posts int32
	p := newTestProvider(t, &posts)
	if _, err := p.GetCredentials(t.Context(), 1); err != nil {
		t.Fatal(err)
	}
	// maxCacheErrors подряд инвалидируют кеш; последний возвращает true.
	for i := 1; i <= maxCacheErrors; i++ {
		got := p.HandleAuthError(1)
		want := i == maxCacheErrors
		if got != want {
			t.Fatalf("HandleAuthError #%d = %v, want %v", i, got, want)
		}
	}
	if _, err := p.GetCredentials(t.Context(), 1); err != nil {
		t.Fatal(err)
	}
	if posts != 2 {
		t.Fatalf("posts = %d, want 2 (refetch after auth invalidation)", posts)
	}
}

func TestProviderDropCredentials(t *testing.T) {
	var posts int32
	p := newTestProvider(t, &posts)
	if _, err := p.GetCredentials(t.Context(), 1); err != nil {
		t.Fatal(err)
	}
	p.DropCredentials(1) // неподтверждённая аллокация снята - креды сброшены
	if _, err := p.GetCredentials(t.Context(), 1); err != nil {
		t.Fatal(err)
	}
	if posts != 2 {
		t.Fatalf("posts = %d, want 2 (refetch after drop)", posts)
	}
}

func TestProviderIsAuthError(t *testing.T) {
	p := &Provider{}
	turnErr := &stun.TurnError{ErrorCodeAttr: stun.ErrorCodeAttribute{Code: stun.CodeUnauthorized}}
	if !p.IsAuthError(turnErr) {
		t.Fatal("401 must be an auth error")
	}
	other := &stun.TurnError{ErrorCodeAttr: stun.ErrorCodeAttribute{Code: stun.CodeRoleConflict}}
	if p.IsAuthError(other) || p.IsAuthError(nil) || p.IsAuthError(fmt.Errorf("boom")) {
		t.Fatal("non-auth errors must not be auth errors")
	}
}

func TestProviderMeta(t *testing.T) {
	p := newTestProvider(t, new(int32))
	if p.Name() != "ok" || p.BackoffUntilUnix() != 0 {
		t.Fatalf("name=%q backoff=%d", p.Name(), p.BackoffUntilUnix())
	}
}
