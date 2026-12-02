package vk

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/samosvalishe/free-turn-proxy/internal/provider/vk/internal/browserprofile"
	"github.com/samosvalishe/free-turn-proxy/internal/provider/vk/internal/captcha"
	manualcaptcha "github.com/samosvalishe/free-turn-proxy/internal/provider/vk/internal/captcha/manual"
)

// Порт 8765 один на процесс: канальный семафор позволяет отменять ожидание по ctx.
var captchaPageSem = make(chan struct{}, 1)
var proxyPowCooldownMu sync.Mutex
var proxyPowCooldownUntil time.Time

const proxyPowFailureCooldown = 90 * time.Second

// ProxyManualSolver показывает UI после запуска локального captcha-прокси.
func ProxyManualSolver(show func(url string), hide func()) ManualSolverFunc {
	return func(ctx context.Context, e *captcha.Error, dialer net.Dialer, profile browserprofile.Profile) (string, error) {
		if e.RedirectURI == "" {
			return "", fmt.Errorf("manual captcha: no redirect_uri")
		}

		unlock, err := lockCaptchaPage(ctx)
		if err != nil {
			return "", err
		}
		defer unlock()
		present, finish := wrapPresenter(show, hide)
		defer finish()

		return manualcaptcha.SolveViaProxyWithPresenter(ctx, e.RedirectURI, dialer, profile, present)
	}
}

func wrapPresenter(show func(url string), hide func()) (present func(string), finish func()) {
	shown := false
	present = func(url string) {
		shown = true
		if show != nil {
			show(url)
		}
	}
	finish = func() {
		if shown && hide != nil {
			hide()
		}
	}
	return present, finish
}

// lockCaptchaPage ставит multi-link провайдеры в очередь на порт 8765 с отменой по ctx.
func lockCaptchaPage(ctx context.Context) (unlock func(), err error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	select {
	case captchaPageSem <- struct{}{}:
		return func() { <-captchaPageSem }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func tryLockCaptchaPage() (func(), bool) {
	select {
	case captchaPageSem <- struct{}{}:
		return func() { <-captchaPageSem }, true
	default:
		return nil, false
	}
}

// ProxyPowCapture прокидывает встроенный браузер приложения в автозахват PoW.
func ProxyPowCapture(show func(url string), hide func()) PowCaptureFunc {
	return lockedPowCapture(func(ctx context.Context, redirectURI string, dialer net.Dialer, profile browserprofile.Profile) (string, error) {
		present, finish := wrapPresenter(show, hide)
		defer finish()
		return manualcaptcha.CapturePowViaProxyWithPresenter(ctx, redirectURI, dialer, profile, present)
	})
}

// DefaultPowCapture - захват PoW для CLI через системный браузер с очередью и кулдауном.
func DefaultPowCapture(ctx context.Context, redirectURI string, dialer net.Dialer, profile browserprofile.Profile) (string, error) {
	return lockedPowCapture(manualcaptcha.CapturePowViaProxy)(ctx, redirectURI, dialer, profile)
}

func lockedPowCapture(capture PowCaptureFunc) PowCaptureFunc {
	return func(ctx context.Context, redirectURI string, dialer net.Dialer, profile browserprofile.Profile) (string, error) {
		if redirectURI == "" {
			return "", fmt.Errorf("browser pow capture: no redirect_uri")
		}
		proxyPowCooldownMu.Lock()
		cooldown := time.Until(proxyPowCooldownUntil)
		proxyPowCooldownMu.Unlock()
		if cooldown > 0 {
			return "", fmt.Errorf("browser pow capture cooling down for %s after previous capture failure", cooldown.Round(time.Second))
		}
		// Не держим параллельные потоки в очереди на фоновый WebView - сразу отдаем в legacy.
		unlock, ok := tryLockCaptchaPage()
		if !ok {
			return "", fmt.Errorf("browser pow capture already in progress")
		}
		defer unlock()
		pow, err := capture(ctx, redirectURI, dialer, profile)
		recordPowCaptureResult(err)
		return pow, err
	}
}

// recordPowCaptureResult ставит паузу после сбоя захвата PoW; отмена ctx не трогает кулдаун.
func recordPowCaptureResult(err error) {
	if errors.Is(err, context.Canceled) {
		return
	}
	proxyPowCooldownMu.Lock()
	defer proxyPowCooldownMu.Unlock()
	if err == nil {
		proxyPowCooldownUntil = time.Time{}
		return
	}
	proxyPowCooldownUntil = time.Now().Add(proxyPowFailureCooldown)
}
