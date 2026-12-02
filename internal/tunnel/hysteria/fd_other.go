//go:build !linux

package hysteria

import (
	"errors"

	"github.com/sagernet/gvisor/pkg/tcpip/stack"
)

func newFDEndpoint(int, int) (stack.LinkEndpoint, error) {
	return nil, errors.New("hysteria: tun fd endpoint is supported on linux and android only")
}
