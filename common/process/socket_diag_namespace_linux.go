//go:build linux

package process

import (
	"net/netip"
	"syscall"
	"time"
)

// Minerva: SocketInode asks fd, a NETLINK_INET_DIAG socket opened in another network namespace, which socket there
// has these endpoints. The answer is for that namespace, whatever namespace the caller is in.
func SocketInode(fd int, network string, source, destination netip.AddrPort) (uint32, error) {
	family, protocol, err := socketDiagSettings(network, source)
	if err != nil {
		return 0, err
	}
	timeout := syscall.NsecToTimeval((100 * time.Millisecond).Nanoseconds())
	_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &timeout)
	inode, _, err := querySocketDiag(fd, packSocketDiagRequest(family, protocol, source, destination, false))
	return inode, err
}
