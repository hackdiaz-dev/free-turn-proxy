package session

import (
	"context"
	"fmt"
	"net"
	"net/http"

	"github.com/samosvalishe/free-turn-proxy/internal/config"
	"github.com/samosvalishe/free-turn-proxy/internal/logx"
	"github.com/samosvalishe/free-turn-proxy/internal/provider"
	"github.com/samosvalishe/free-turn-proxy/internal/provider/multi"
	"github.com/samosvalishe/free-turn-proxy/internal/provider/ok"
	"github.com/samosvalishe/free-turn-proxy/internal/provider/vk"
	"github.com/samosvalishe/free-turn-proxy/internal/proxy/allocpace"
	"github.com/samosvalishe/free-turn-proxy/internal/proxy/udprelay"
	"github.com/samosvalishe/free-turn-proxy/internal/transport/turndial"
)

func (s *Session) link(dialer net.Dialer, peer *net.UDPAddr) (udprelay.AuthHandler, udprelay.DialFunc, func(), error) {
	log := s.deps.Logger
	if s.cfg.Provider.Name == config.ProviderDirect {
		log.Infof("provider=%s", config.ProviderDirect)
		return udprelay.NopAuth{}, func(ctx context.Context, _ int) (*turndial.Stream, error) {
			return turndial.Direct(ctx, peer)
		}, nil, nil
	}

	prov, acc, err := buildProvider(s.cfg, dialer, s.deps.VKAccount, log, s.total)
	if err != nil {
		return nil, nil, nil, err
	}
	log.Infof("provider=%s", prov.Name())
	getCreds := func(ctx context.Context, streamID int) (string, string, []string, error) {
		c, err := prov.GetCredentials(ctx, streamID)
		if err != nil {
			return "", "", nil, err
		}
		return c.User, c.Pass, c.ServerAddrs, nil
	}
	pacer := allocpace.New(allocpace.DefaultInterval)
	turn := s.cfg.TURN
	var cleanup func()
	if acc != nil {
		cleanup = acc.Close
	}
	// Остановка сессии (явное отключение) закрывает провайдер: гости OK выходят из звонка.
	if c, ok := prov.(interface{ Close() }); ok {
		prev := cleanup
		cleanup = func() {
			c.Close()
			if prev != nil {
				prev()
			}
		}
	}
	return prov, func(ctx context.Context, streamID int) (*turndial.Stream, error) {
		if !pacer.Wait(ctx) {
			return nil, ctx.Err()
		}
		return udprelay.DialTURN(ctx, turn.Host, turn.Port, turn.TransportUDP, peer, streamID, getCreds, log)
	}, cleanup, nil
}

// buildProvider создаёт provider.Provider с единым vk.Account на все ссылки сессии.
func buildProvider(
	cfg *config.Client,
	dialer net.Dialer,
	account *vk.Account,
	logger logx.Logger,
	total int,
) (provider.Provider, *vk.Account, error) {
	switch cfg.Provider.Name {
	case config.ProviderVK:
		if len(cfg.VK.Links) == 0 {
			return nil, nil, fmt.Errorf("vk: no links configured")
		}
		if account == nil {
			account = vk.NewAccount(vk.AccountConfig{
				Dialer:          dialer,
				Platform:        string(cfg.VK.Platform),
				FingerprintSeed: cfg.ClientID,
				StatePaths:      vk.DefaultSessionPaths(),
				Log:             logger,
			})
		} else {
			account.SetDialer(dialer)
		}

		newVK := func(link string) (provider.Provider, error) {
			return vk.New(vk.Config{
				Link:            link,
				Account:         account,
				StreamsPerCache: cfg.VK.StreamsPerCred,
				Log:             logger,
			})
		}
		if len(cfg.VK.Links) == 1 {
			p, err := newVK(cfg.VK.Links[0])
			return p, account, err
		}
		providers := make([]provider.Provider, 0, len(cfg.VK.Links))
		for i, link := range cfg.VK.Links {
			p, err := newVK(link)
			if err != nil {
				return nil, nil, fmt.Errorf("vk provider [%d]: %w", i, err)
			}
			providers = append(providers, p)
		}
		logger.Infof("multi-provider: %d VK links, %d total streams", len(providers), total)
		return multi.New(providers), account, nil
	case config.ProviderOK:
		if len(cfg.VK.Links) == 0 {
			return nil, nil, fmt.Errorf("ok: no links configured")
		}
		// Гостевой вход OK без аккаунта: нужен лишь HTTP-клиент с клиентским dialer.
		client := &http.Client{Transport: &http.Transport{DialContext: dialer.DialContext}}
		newOK := func(link string) (provider.Provider, error) {
			return ok.New(ok.Config{
				Link:            link,
				StreamsPerCache: cfg.VK.StreamsPerCred,
				Client:          client,
				Log:             logger,
			})
		}
		if len(cfg.VK.Links) == 1 {
			p, err := newOK(cfg.VK.Links[0])
			return p, nil, err
		}
		providers := make([]provider.Provider, 0, len(cfg.VK.Links))
		for i, link := range cfg.VK.Links {
			p, err := newOK(link)
			if err != nil {
				return nil, nil, fmt.Errorf("ok provider [%d]: %w", i, err)
			}
			providers = append(providers, p)
		}
		logger.Infof("multi-provider: %d OK links, %d total streams", len(providers), total)
		return multi.New(providers), nil, nil
	default:
		return nil, nil, fmt.Errorf("unknown provider %q", cfg.Provider.Name)
	}
}
