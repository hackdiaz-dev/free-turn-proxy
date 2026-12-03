package ok

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/pion/stun/v4"

	"github.com/samosvalishe/free-turn-proxy/internal/logx"
	"github.com/samosvalishe/free-turn-proxy/internal/provider"
)

const (
	defaultStreamsPerCache = 12
	maxCacheErrors         = 3
	errorWindow            = 10 * time.Second
)

// Config настраивает OK-провайдер гостевых TURN-реквизитов.
type Config struct {
	Link            string
	StreamsPerCache int
	Client          *http.Client
	Log             logx.Logger
}

// Provider реализует provider.Provider поверх гостевой медиасессии OK Calls.
type Provider struct {
	link   string
	client *http.Client
	log    logx.Logger

	mu              sync.Mutex
	caches          map[int]*cache
	streamsPerCache int
}

type cache struct {
	fetchMu sync.Mutex

	mu            sync.Mutex
	creds         TurnCredentials
	errorCount    int
	lastErrorTime int64
}

func New(cfg Config) (*Provider, error) {
	if cfg.Link == "" {
		return nil, fmt.Errorf("ok: empty Link")
	}
	log := cfg.Log
	if log == nil {
		log = logx.Nop()
	}
	spc := cfg.StreamsPerCache
	if spc <= 0 {
		spc = defaultStreamsPerCache
	}
	return &Provider{
		link:            cfg.Link,
		client:          cfg.Client,
		log:             log,
		caches:          make(map[int]*cache),
		streamsPerCache: spc,
	}, nil
}

func (p *Provider) cacheFor(streamID int) (*cache, int) {
	id := 0
	if streamID >= 1 {
		id = (streamID - 1) / p.streamsPerCache
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	c, ok := p.caches[id]
	if !ok {
		c = &cache{}
		p.caches[id] = c
	}
	return c, id
}

func (p *Provider) GetCredentials(ctx context.Context, streamID int) (provider.Credentials, error) {
	c, cacheID := p.cacheFor(streamID)

	if creds, ok := c.lookup(); ok {
		addrs := orderAddrs(creds.ServerAddrs, streamID)
		p.log.Debugf("[STREAM %d] [OK] Using cached credentials (cache=%d, expires in %v, server=%s)",
			streamID, cacheID, time.Until(creds.ExpiresAt).Round(time.Second), addrs[0])
		return provider.Credentials{User: creds.Username, Pass: creds.Password, ServerAddrs: addrs}, nil
	}

	c.fetchMu.Lock()
	defer c.fetchMu.Unlock()
	if creds, ok := c.lookup(); ok {
		return provider.Credentials{User: creds.Username, Pass: creds.Password, ServerAddrs: orderAddrs(creds.ServerAddrs, streamID)}, nil
	}

	creds, err := FetchGuestTurnCredentials(ctx, p.client, p.link)
	if err != nil {
		if errors.Is(err, ErrInvalidJoinLink) {
			return provider.Credentials{}, errors.Join(provider.ErrFatalNoStreams, err)
		}
		return provider.Credentials{}, err
	}
	c.store(creds)
	p.log.Debugf("[STREAM %d] [OK] Fetched guest credentials (cache=%d, server=%s)", streamID, cacheID, creds.ServerAddrs[0])
	// Реквизиты TURN после выхода остаются в силе: гость сразу покидает звонок и не
	// висит в нём участником - ни после остановки, ни после убитого процесса.
	if err := LeaveCall(ctx, p.client, creds.SignalingEndpoint); err != nil {
		p.log.Infof("[STREAM %d] [OK] Leave call: %v", streamID, err)
	}
	return provider.Credentials{User: creds.Username, Pass: creds.Password, ServerAddrs: orderAddrs(creds.ServerAddrs, streamID)}, nil
}

func (*Provider) IsAuthError(err error) bool {
	if err == nil {
		return false
	}
	turnErr, ok := errors.AsType[*stun.TurnError](err)
	if !ok {
		return false
	}
	switch turnErr.ErrorCodeAttr.Code {
	case stun.CodeUnauthorized, stun.CodeWrongCredentials, stun.CodeStaleNonce:
		return true
	default:
		return false
	}
}

func (p *Provider) HandleAuthError(streamID int) bool {
	c, cacheID := p.cacheFor(streamID)
	count, invalidated := c.recordAuthError(time.Now().Unix())
	p.log.Warnf("[STREAM %d] [OK] Auth error (cache=%d, count=%d/%d)", streamID, cacheID, count, maxCacheErrors)
	if invalidated {
		p.log.Warnf("[STREAM %d] [OK] Credentials cache invalidated (cache=%d)", streamID, cacheID)
	}
	return invalidated
}

func (p *Provider) ResetErrors(streamID int) {
	c, _ := p.cacheFor(streamID)
	c.mu.Lock()
	c.errorCount = 0
	c.mu.Unlock()
}

func (p *Provider) DropCredentials(streamID int) {
	c, cacheID := p.cacheFor(streamID)
	if !c.invalidate() {
		return
	}
	p.log.Warnf("[STREAM %d] [OK] Deallocate unconfirmed - credentials dropped (cache=%d)", streamID, cacheID)
}

// Гостевой вход OK не держит глобальный backoff: 0 означает «готов».
func (*Provider) BackoffUntilUnix() int64 { return 0 }

func (*Provider) Name() string { return "ok" }

func (c *cache) lookup() (TurnCredentials, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.creds.Username == "" || !time.Now().Before(c.creds.ExpiresAt) || len(c.creds.ServerAddrs) == 0 {
		return TurnCredentials{}, false
	}
	return c.creds, true
}

func (c *cache) store(creds TurnCredentials) {
	c.mu.Lock()
	c.creds = creds
	c.mu.Unlock()
}

func (c *cache) invalidate() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	had := c.creds.Username != ""
	c.creds = TurnCredentials{}
	c.errorCount = 0
	c.lastErrorTime = 0
	return had
}

func (c *cache) recordAuthError(now int64) (int, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if now-c.lastErrorTime > int64(errorWindow.Seconds()) {
		c.errorCount = 0
	}
	c.errorCount++
	c.lastErrorTime = now
	if c.errorCount >= maxCacheErrors {
		c.creds = TurnCredentials{}
		c.errorCount = 0
		c.lastErrorTime = 0
		return maxCacheErrors, true
	}
	return c.errorCount, false
}

// orderAddrs циклически сдвигает список TURN-серверов по streamID для равномерной нагрузки.
func orderAddrs(addrs []string, streamID int) []string {
	n := len(addrs)
	if n <= 1 {
		return append([]string(nil), addrs...)
	}
	k := streamID % n
	if k < 0 {
		k = 0
	}
	out := make([]string, 0, n)
	out = append(out, addrs[k:]...)
	out = append(out, addrs[:k]...)
	return out
}
