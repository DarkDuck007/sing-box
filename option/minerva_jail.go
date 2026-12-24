package option

import (
	"net/netip"

	"github.com/sagernet/sing/common/json/badoption"
)

// MinervaJailInboundOptions: an inbound that adopts the TUN devices of Minerva jails. A jail is a network namespace whose
// only interface is a TUN; its keeper (minerva-launch) hands the fd to this inbound over a Unix socket. Addresses and DNS
// come with the fd (the launch spec is the single source).
type MinervaJailInboundOptions struct {
	Listen string `json:"listen"`
	// Linux service workers require a TUN and socket diagnostics. Legacy standalone keepers may supply just the TUN.
	RequireDiagnostics bool `json:"require_diagnostics,omitempty"`
	// Address of the adapter on Windows. The fake addresses are in its range.
	Address badoption.Listable[netip.Prefix] `json:"address,omitempty"`
	Stack   string                           `json:"stack,omitempty"`
	// Loopback, on Windows: when a VPN's kill switch blocks the adapter. Windows asks for names at LoopbackDNS, fake addresses are in
	// LoopbackRange (the DNS server's fakeip range), and the engine listens on each one it gives out, on LoopbackPorts.
	LoopbackDNS   string             `json:"loopback_dns,omitempty"`
	LoopbackRange string             `json:"loopback_range,omitempty"`
	LoopbackPorts []uint16           `json:"loopback_ports,omitempty"`
	UDPTimeout    badoption.Duration `json:"udp_timeout,omitempty"`
	// Profiles: many apps share a jail. The launcher records which app each program it starts is, and
	// the connections have the inbound tag "jail-<profile>" for rules. Programs without a profile listed here keep the
	// inbound's own tag.
	Profiles []string `json:"profiles,omitempty"`
	// BypassPrograms is a file of absolute paths, one a line, read again when it changes. Connections of these programs,
	// and of what they start, carry the user name "bypass", for rules with auth_user.
	BypassPrograms string `json:"bypass_programs,omitempty"`
	// Windows is a file of "<profile> <unix time>" lines, read again when it changes: until then the profile's connections carry
	// the user name "window", unless it is "bypass" already.
	Windows string `json:"windows,omitempty"`
}
