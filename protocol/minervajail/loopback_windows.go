package minervajail

import (
	"context"
	"net"
	"net/netip"
	"sync"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	mDNS "github.com/miekg/dns"
)

// loopback is the way into Minerva when a VPN's kill switch blocks its adapter (Minerva's decision D49): every kill switch lets
// the computer reach itself. Listed names get fake addresses in a loopback range; Windows asks for names at dns. Before an
// answer leaves, a listener opens on each fake address in it, on the served ports. Routing turns the fake address back into
// the name, as for the adapter. Bare addresses, other ports and UDP don't come here: they fail, and don't leak.
type loopback struct {
	ctx    context.Context
	router *routerFor
	logger log.ContextLogger
	tag    string
	dns    netip.AddrPort
	fake   netip.Prefix
	ports  []uint16

	access    sync.Mutex
	conn      *net.UDPConn
	listeners map[netip.AddrPort]net.Listener
	closed    bool
}

func (l *loopback) start() error {
	conn, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(l.dns))
	if err != nil {
		return err
	}
	l.access.Lock()
	l.conn, l.listeners = conn, make(map[netip.AddrPort]net.Listener)
	l.access.Unlock()
	l.logger.Info("loopback: names at ", l.dns)
	go l.serveDNS(conn)
	return nil
}

func (l *loopback) close() error {
	l.access.Lock()
	defer l.access.Unlock()
	l.closed = true
	if l.conn != nil {
		l.conn.Close()
	}
	for _, listener := range l.listeners {
		listener.Close()
	}
	l.listeners = nil
	return nil
}

func (l *loopback) serveDNS(conn *net.UDPConn) {
	packet := make([]byte, 65535)
	for {
		n, from, err := conn.ReadFromUDPAddrPort(packet)
		if err != nil {
			l.access.Lock()
			closed := l.closed
			l.access.Unlock()
			if closed {
				return
			}
			continue
		}
		payload := append([]byte(nil), packet[:n]...)
		ctx := log.ContextWithNewID(l.ctx)
		l.logger.InfoContext(ctx, "loopback: DNS question from ", from)
		metadata := adapter.InboundContext{
			Inbound: l.tag, InboundType: C.TypeMinervaJail, Network: N.NetworkUDP, Protocol: C.ProtocolDNS,
			Source: M.SocksaddrFromNetIP(from), Destination: M.SocksaddrFromNetIP(l.dns),
		}
		l.router.HijackDNSPacket(ctx, payload, &answer{l, conn, from}, metadata)
	}
}

// answer opens the listeners for the fake addresses in a DNS answer, then sends it.
type answer struct {
	l    *loopback
	conn *net.UDPConn
	to   netip.AddrPort
}

func (a *answer) WritePacket(buffer *buf.Buffer, _ M.Socksaddr) error {
	defer buffer.Release()
	var message mDNS.Msg
	if message.Unpack(buffer.Bytes()) == nil {
		for _, record := range message.Answer {
			if r, ok := record.(*mDNS.A); ok {
				if address, ok := netip.AddrFromSlice(r.A.To4()); ok && a.l.fake.Contains(address) {
					a.l.listen(address)
				}
			}
		}
	}
	_, err := a.conn.WriteToUDPAddrPort(buffer.Bytes(), a.to)
	return err
}

func (l *loopback) listen(address netip.Addr) {
	for _, port := range l.ports {
		at := netip.AddrPortFrom(address, port)
		l.access.Lock()
		_, there := l.listeners[at]
		if there || l.closed {
			l.access.Unlock()
			continue
		}
		listener, err := net.Listen("tcp", at.String())
		if err != nil {
			l.access.Unlock()
			l.logger.Error("loopback: listen on ", at, ": ", err)
			continue
		}
		l.listeners[at] = listener
		l.access.Unlock()
		l.logger.Info("loopback: listening on ", at)
		go l.accept(listener, at)
	}
}

func (l *loopback) accept(listener net.Listener, at netip.AddrPort) {
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		from := M.SocksaddrFromNet(conn.RemoteAddr())
		ctx := log.ContextWithNewID(l.ctx)
		metadata := adapter.InboundContext{
			Inbound: l.tag, InboundType: C.TypeMinervaJail, Source: from, Destination: M.SocksaddrFromNetIP(at),
		}
		go l.router.RouteConnectionEx(ctx, conn, metadata, func(error) {})
	}
}
