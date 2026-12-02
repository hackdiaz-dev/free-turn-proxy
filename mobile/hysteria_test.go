package mobile

import (
	"testing"

	"github.com/samosvalishe/free-turn-proxy/internal/config"
	"github.com/samosvalishe/free-turn-proxy/internal/logx"
	"github.com/samosvalishe/free-turn-proxy/internal/tunnel"
)

func TestParseHysteriaSettings(t *testing.T) {
	cfg, err := parseHysteriaSettings(`{"server":"198.51.100.7:4443","password":"p","serverName":"vpn.example","insecure":true}`)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server != "198.51.100.7:4443" || cfg.Password != "p" || cfg.ServerName != "vpn.example" || !cfg.Insecure {
		t.Fatalf("unexpected config: %+v", cfg)
	}
	if _, err := parseHysteriaSettings("not json"); err == nil {
		t.Fatal("expected error for invalid json")
	}
}

func TestBuildTunnelSelectsHysteriaBackend(t *testing.T) {
	cfg := &config.Client{Tunnel: config.TunnelOpts{
		Mode:   tunnel.ModeHysteria,
		Config: `{"server":"198.51.100.7:4443","password":"p"}`,
		MTU:    1280,
	}}
	parts, tunCfg, err := buildTunnel(cfg, logx.Nop())
	if err != nil {
		t.Fatal(err)
	}
	defer parts.close()
	if _, ok := parts.backend.(*hysteriaBackend); !ok {
		t.Fatalf("backend is %T, want *hysteriaBackend", parts.backend)
	}
	if tunCfg.MTU != 1280 {
		t.Fatalf("mtu = %d", tunCfg.MTU)
	}
}
