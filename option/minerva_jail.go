package option

import "github.com/sagernet/sing/common/json/badoption"

// MinervaJailInboundOptions: an inbound that adopts the TUN devices of Minerva jails. Each jail runs
// in its own network namespace whose only interface is a TUN; minerva-launch creates it inside the
// namespace and hands the fd to this inbound over a Unix socket. Addresses and DNS come with the fd
// (the launch spec is the single source); rules match the inbound's tag.
type MinervaJailInboundOptions struct {
	Listen     string             `json:"listen"`
	Stack      string             `json:"stack,omitempty"`
	UDPTimeout badoption.Duration `json:"udp_timeout,omitempty"`
}
