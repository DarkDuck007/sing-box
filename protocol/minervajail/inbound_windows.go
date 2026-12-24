// Package minervajail on Windows: there are no network namespaces. Windows' own filter (Minerva's service) keeps marked
// programs off every network; this inbound's adapter is the one way on. Listed names get fake addresses that lead to
// it, whoever asks, because Windows looks names up for all programs in one place. So the connection has to tell: the
// program behind it is in its app's job object, or marked without one, or not in Minerva at all. The last kind gets the
// tag "outside" and goes where it would have gone.
package minervajail

import (
	"context"
	"net"
	"net/netip"
	"path/filepath"
	"strings"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/tun"
	E "github.com/sagernet/sing/common/exceptions"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/winiphlpapi"
)

// OutsideTag is the inbound tag of programs that aren't in Minerva.
const OutsideTag = "outside"

func RegisterInbound(registry *inbound.Registry) {
	inbound.Register[option.MinervaJailInboundOptions](registry, C.TypeMinervaJail, NewInbound)
}

type Inbound struct {
	*tun.Inbound // the adapter's, which asks routerFor
	loopback     *loopback
}

func (h *Inbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if err := h.Inbound.Start(stage, scope); err != nil {
		return err
	}
	if stage == adapter.StartStateStart && h.loopback != nil {
		if err := h.loopback.start(); err != nil {
			return E.Cause(err, "listen for names on loopback")
		}
		scope.Add(h.loopback.close)
	}
	return nil
}

func (h *Inbound) Type() string { return C.TypeMinervaJail }

func NewInbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.MinervaJailInboundOptions) (adapter.Inbound, error) {
	if options.Listen == "" || len(options.Address) == 0 {
		return nil, E.New("missing listen path or address")
	}
	w, err := newWhose(tag, options)
	if err != nil {
		return nil, err
	}
	if err = winiphlpapi.LoadExtendedTable(); err != nil {
		return nil, err
	}
	t, err := tun.NewInbound(ctx, &routerFor{router, w, logger}, logger, tag, option.TunInboundOptions{
		InterfaceName: "Minerva",
		Address:       options.Address, // also the route: only the fake range leads here, never the internet
		MTU:           9000,
		DNSMode:       "disabled", // the name rule leads here, not the adapter's settings; rules answer DNS
		UDPTimeout:    option.UDPTimeoutCompat(options.UDPTimeout),
	})
	if err != nil {
		return nil, err
	}
	r := &routerFor{router, w, logger}
	in := &Inbound{Inbound: t.(*tun.Inbound)}
	if options.LoopbackDNS != "" {
		dns, err := netip.ParseAddr(options.LoopbackDNS)
		if err != nil {
			return nil, E.Cause(err, "loopback_dns")
		}
		fake, err := netip.ParsePrefix(options.LoopbackRange)
		if err != nil || !dns.IsLoopback() || !fake.Addr().IsLoopback() {
			return nil, E.New("loopback_dns and loopback_range must be on loopback")
		}
		in.loopback = &loopback{ctx: ctx, router: r, logger: logger, tag: tag, dns: netip.AddrPortFrom(dns, 53), fake: fake, ports: options.LoopbackPorts}
	}
	return in, nil
}

// whose finds the app behind a connection.
type whose struct {
	tag      string
	jobs     string // the job objects' names after the session; the profile follows
	programs *programList
	windows  *windowList
	profiles map[string]string // profile → inbound tag
}

func newWhose(tag string, options option.MinervaJailInboundOptions) (*whose, error) {
	w := &whose{tag: tag, jobs: jobPrefix(options.Listen), programs: &programList{path: options.BypassPrograms}, windows: &windowList{path: options.Windows}, profiles: make(map[string]string)}
	for _, p := range options.Profiles {
		if !jailIDPattern.MatchString(p) {
			return nil, E.New("invalid profile ", p)
		}
		w.profiles[p] = "jail-" + p
	}
	return w, nil
}

// jobPrefix: the launcher names the jobs after the same file (WindowsJail.JobPrefix), so a jail belongs to one server's persona.
func jobPrefix(listen string) string {
	base := filepath.Base(listen)
	return `Minerva-` + strings.TrimSuffix(base, filepath.Ext(base)) + "-"
}

// fill sets who a connection is from. What can't be told keeps the inbound's own tag, which may reach nothing.
func (w *whose) fill(metadata *adapter.InboundContext) {
	metadata.Inbound, metadata.InboundType = w.tag, C.TypeMinervaJail
	network := metadata.Network
	if network == "" {
		network = N.NetworkTCP
	}
	owner, err := winiphlpapi.FindSocketOwner(network, metadata.Source.AddrPort(), metadata.Destination.AddrPort())
	if err != nil {
		return
	}
	w.process(owner.Pid, metadata)
}

func (w *whose) process(pid uint32, metadata *adapter.InboundContext) {
	metadata.ProcessInfo = &adapter.ConnectionOwner{ProcessID: pid, UserId: -1}
	p, err := openProcess(pid)
	if err != nil {
		return
	}
	defer p.close()
	if path := p.path(); path != "" {
		metadata.ProcessInfo.ProcessPaths = []string{path}
	}
	marked, err := p.marked()
	if err != nil {
		return
	}
	if !marked {
		metadata.Inbound = OutsideTag
		if programs := w.programs.get(); len(programs) > 0 && startedBy(pid, 0, programs) {
			metadata.User = BypassUser
		}
		return
	}
	session, err := sessionOf(pid)
	if err != nil {
		return
	}
	for profile, tag := range w.profiles {
		job := openJob(session + w.jobs + profile)
		if job == 0 {
			continue
		}
		in := p.in(job)
		if in {
			if programs := w.programs.get(); len(programs) > 0 && startedBy(pid, job, programs) {
				metadata.User = BypassUser
			}
		}
		closeHandle(job)
		if in {
			metadata.Inbound = tag
			w.windows.mark(metadata, profile)
			return
		}
	}
}

// routerFor says whose each connection is before the rules see it.
type routerFor struct {
	adapter.Router
	whose  *whose
	logger log.ContextLogger
}

func (r *routerFor) PreMatch(metadata adapter.InboundContext, firstPacket []byte) adapter.PreMatchResult {
	r.whose.fill(&metadata)
	return r.Router.PreMatch(metadata, firstPacket)
}

func (r *routerFor) HijackDNSPacket(ctx context.Context, payload []byte, writer N.PacketWriter, metadata adapter.InboundContext) {
	r.whose.fill(&metadata)
	r.Router.HijackDNSPacket(ctx, payload, writer, metadata)
}

func (r *routerFor) RouteConnectionEx(ctx context.Context, conn net.Conn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	metadata.Network = N.NetworkTCP
	r.whose.fill(&metadata)
	r.said(ctx, "connection", metadata)
	r.Router.RouteConnectionEx(ctx, conn, metadata, onClose)
}

func (r *routerFor) RoutePacketConnectionEx(ctx context.Context, conn N.PacketConn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	metadata.Network = N.NetworkUDP
	r.whose.fill(&metadata)
	r.said(ctx, "packet connection", metadata)
	r.Router.RoutePacketConnectionEx(ctx, conn, metadata, onClose)
}

// said logs a connection as the Linux inbound does: Minerva reads from it what was refused, and to whom.
func (r *routerFor) said(ctx context.Context, what string, metadata adapter.InboundContext) {
	r.logger.InfoContext(ctx, "jail ", strings.TrimPrefix(metadata.Inbound, "jail-"), ": ", what, " to ", metadata.Destination)
}
