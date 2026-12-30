// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"time"
	"unsafe"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-tun"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
	"golang.org/x/sys/unix"
)

// UDP of programs outside Minerva, with a server that carries every destination. A firewall can lead TCP to a listener
// here and say where it was going, but not UDP. So minerva-netd makes a TUN device that belongs to this user, and marks
// what goes into it; this inbound opens it, which takes no rights. It comes and goes with netd's rules, so it is looked
// for as long as the engine runs. Without it that UDP goes nowhere.

const typeHostUDP = "minerva-udp"

type hostUDPOptions struct {
	Interface  string `json:"interface"`
	UDPTimeout int    `json:"udp_timeout,omitempty"` // seconds
}

type hostUDP struct {
	inbound.Adapter
	ctx     context.Context
	cancel  context.CancelFunc
	router  adapter.Router
	logger  log.ContextLogger
	network adapter.NetworkManager
	name    string
	timeout time.Duration
	done    sync.WaitGroup
}

func registerHostUDP(registry *inbound.Registry) {
	inbound.Register[hostUDPOptions](registry, typeHostUDP, newHostUDP)
}

func newHostUDP(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options hostUDPOptions) (adapter.Inbound, error) {
	if options.Interface == "" || len(options.Interface) >= unix.IFNAMSIZ {
		return nil, E.New("invalid interface")
	}
	timeout := time.Duration(options.UDPTimeout) * time.Second
	if timeout == 0 {
		timeout = C.UDPTimeout
	}
	ctx, cancel := context.WithCancel(ctx)
	return &hostUDP{
		Adapter: inbound.NewAdapter(typeHostUDP, tag), ctx: ctx, cancel: cancel, router: router, logger: logger,
		network: service.FromContext[adapter.NetworkManager](ctx), name: options.Interface, timeout: timeout,
	}, nil
}

func (h *hostUDP) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateStart {
		return nil
	}
	scope.Add(func() error {
		h.cancel()
		h.done.Wait()
		return nil
	})
	h.done.Add(1)
	go h.follow()
	return nil
}

func (h *hostUDP) follow() {
	defer h.done.Done()
	var last string
	for h.ctx.Err() == nil {
		if err := h.serve(); err != nil && err.Error() != last {
			last = err.Error()
			h.logger.Debug("UDP of other programs: ", err)
		} else if err == nil {
			last = ""
		}
		select {
		case <-h.ctx.Done():
		case <-time.After(500 * time.Millisecond):
		}
	}
}

// serve returns when the device is gone, or with why it can't be had.
func (h *hostUDP) serve() error {
	link, err := net.InterfaceByName(h.name)
	if err != nil {
		return err // opening it would try to make one
	}
	fd, err := openTun(h.name)
	if err != nil {
		return E.Cause(err, "open ", h.name)
	}
	// The address is netd's business: with a descriptor given, nothing is set up here.
	options := tun.Options{Name: h.name, MTU: uint32(link.MTU), FileDescriptor: fd, Logger: h.logger,
		Inet4Address: []netip.Prefix{netip.MustParsePrefix("198.19.0.1/32")}}
	device, err := tun.New(options)
	if err != nil {
		_ = unix.Close(fd)
		return E.Cause(err, "adopt ", h.name)
	}
	defer device.Close()
	stack, err := tun.NewStack("gvisor", tun.StackOptions{
		Context: h.ctx, Tun: device, TunOptions: options, UDPTimeout: h.timeout, ICMPTimeout: C.ICMPTimeout,
		Handler: h, Logger: h.logger, InterfaceFinder: h.network.InterfaceFinder(),
	})
	if err != nil {
		return err
	}
	if err = stack.Start(); err != nil {
		return err
	}
	defer stack.Close()
	if err = device.Start(); err != nil {
		return err
	}
	h.logger.Info("carrying UDP of other programs from ", h.name)
	for {
		select {
		case <-h.ctx.Done():
			return nil
		case <-time.After(time.Second):
		}
		if now, err := net.InterfaceByName(h.name); err != nil || now.Index != link.Index {
			h.logger.Info(h.name, " is gone")
			return nil
		}
	}
}

func openTun(name string) (int, error) {
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	var request struct {
		name  [unix.IFNAMSIZ]byte
		flags uint16
		_     [22]byte
	}
	copy(request.name[:], name)
	request.flags = unix.IFF_TUN | unix.IFF_NO_PI
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), unix.TUNSETIFF, uintptr(unsafe.Pointer(&request))); errno != 0 {
		_ = unix.Close(fd)
		return -1, errno
	}
	if err = unix.SetNonblock(fd, true); err != nil {
		_ = unix.Close(fd)
		return -1, err
	}
	return fd, nil
}

func (h *hostUDP) JudgeFlow(network uint8, source netip.AddrPort, destination netip.AddrPort, _ []byte) tun.FlowVerdict {
	if network != unix.IPPROTO_UDP {
		return tun.FlowVerdict{Action: tun.ActionDrop}
	}
	return tun.FlowVerdict{Action: tun.ActionAccept}
}

func (h *hostUDP) NewDNSPacket([]byte, M.Socksaddr, M.Socksaddr, N.PacketWriter) {}

func (h *hostUDP) NewConnectionEx(_ context.Context, conn net.Conn, _ M.Socksaddr, _ M.Socksaddr, onClose N.CloseHandlerFunc) {
	N.CloseOnHandshakeFailure(conn, onClose, E.New("only UDP"))
}

func (h *hostUDP) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	ctx = log.ContextWithNewID(ctx)
	metadata := adapter.InboundContext{Inbound: h.Tag(), InboundType: typeHostUDP, Source: source, Destination: destination}
	h.logger.InfoContext(ctx, "inbound packet connection to ", destination)
	h.router.RoutePacketConnectionEx(ctx, conn, metadata, onClose)
}
