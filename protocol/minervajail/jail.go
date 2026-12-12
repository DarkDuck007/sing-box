package minervajail

import (
	"context"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"

	"github.com/sagernet/gvisor/pkg/tcpip/header"
	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-tun"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// jail is one adopted TUN: one launch of a jail, with its own stack.
type jail struct {
	inbound *Inbound
	id      string
	pid     int32
	dns     []netip.Addr
	pidfd   *os.File
	owners  *owners
	tun     tun.Tun
	stack   tun.Stack
	once    sync.Once
}

// watch waits until the jail's main process exits, then releases the TUN (and with it the namespace).
func (j *jail) watch() {
	if err := waitPidfd(j.pidfd); err != nil {
		return // closed by j.close
	}
	j.close("process exited")
}

func (j *jail) close(reason string) {
	j.once.Do(func() {
		h := j.inbound
		h.access.Lock()
		delete(h.jails, j)
		h.access.Unlock()
		if j.stack != nil {
			_ = j.stack.Close()
		}
		if j.tun != nil {
			_ = j.tun.Close()
		}
		_ = j.pidfd.Close()
		if j.owners != nil {
			j.owners.close()
		}
		if reason != "" {
			h.logger.Info("jail ", j.id, " (pid ", j.pid, ") detached: ", reason)
		}
	})
}

func (j *jail) metadata() adapter.InboundContext {
	return adapter.InboundContext{Inbound: j.inbound.Tag(), InboundType: C.TypeMinervaJail}
}

func (j *jail) JudgeFlow(network uint8, source netip.AddrPort, destination netip.AddrPort, firstPacket []byte) tun.FlowVerdict {
	if slices.Contains(j.dns, destination.Addr()) {
		if network == uint8(header.UDPProtocolNumber) {
			return tun.FlowVerdict{Action: tun.ActionHijackDNS}
		}
		return tun.FlowVerdict{Action: tun.ActionAccept}
	}
	return adapter.JudgeFlow(j.inbound.router, j.metadata(), network, source, destination, firstPacket)
}

func (j *jail) NewDNSPacket(payload []byte, source M.Socksaddr, destination M.Socksaddr, writer N.PacketWriter) {
	ctx := log.ContextWithNewID(j.inbound.ctx)
	metadata := j.metadata()
	metadata.Network = N.NetworkUDP
	metadata.Source = source
	metadata.Destination = destination
	metadata.Protocol = C.ProtocolDNS
	j.identify(&metadata, N.NetworkUDP, source, destination)
	j.inbound.logger.DebugContext(ctx, "jail ", j.id, ": DNS packet from ", source)
	j.inbound.router.HijackDNSPacket(ctx, payload, writer, metadata)
}

func (j *jail) NewConnectionEx(ctx context.Context, conn net.Conn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	ctx = log.ContextWithNewID(ctx)
	metadata := j.metadata()
	metadata.Source = source
	metadata.Destination = destination
	if slices.Contains(j.dns, destination.Addr) {
		metadata.Protocol = C.ProtocolDNS
	}
	j.identify(&metadata, N.NetworkTCP, source, destination)
	j.inbound.logger.InfoContext(ctx, "jail ", j.id, ": connection to ", destination)
	j.inbound.router.RouteConnectionEx(ctx, conn, metadata, onClose)
}

func (j *jail) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	ctx = log.ContextWithNewID(ctx)
	metadata := j.metadata()
	metadata.Source = source
	metadata.Destination = destination
	if slices.Contains(j.dns, destination.Addr) {
		metadata.Protocol = C.ProtocolDNS
	}
	j.identify(&metadata, N.NetworkUDP, source, destination)
	j.inbound.logger.InfoContext(ctx, "jail ", j.id, ": packet connection to ", destination)
	j.inbound.router.RoutePacketConnectionEx(ctx, conn, metadata, onClose)
}
