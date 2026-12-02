//go:build linux

package hysteria

import (
	"github.com/sagernet/gvisor/pkg/tcpip/link/fdbased"
	"github.com/sagernet/gvisor/pkg/tcpip/stack"
)

// newFDEndpoint оборачивает дескриптор TUN в link-endpoint, читает и пишет IP-пакеты.
func newFDEndpoint(fd, mtu int) (stack.LinkEndpoint, error) {
	return fdbased.New(&fdbased.Options{FDs: []int{fd}, MTU: uint32(mtu)})
}
