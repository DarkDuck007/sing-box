//go:build !windows

// Package minervajail adopts the TUN devices of Minerva jails (Minerva decision D23).
//
// A jail is a network namespace whose only interface is a TUN. Its keeper (minerva-launch) connects to this inbound's
// Unix socket and sends one hello line with the fd (SCM_RIGHTS) and a socket to look up connection owners with. The
// connection then stays open: its end tells the keeper that this engine is gone, and the keeper lends the same TUN to the
// next one. Each fd gets its own userspace stack. A connection is routed as the app that made it (see owner_linux.go).
// The jail has no other way out, so without sing-box it has no network: fail-closed without a firewall.
package minervajail

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-tun"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/service"
)

func RegisterInbound(registry *inbound.Registry) {
	inbound.Register[option.MinervaJailInboundOptions](registry, C.TypeMinervaJail, NewInbound)
}

type Inbound struct {
	inbound.Adapter
	ctx                context.Context
	router             adapter.Router
	logger             log.ContextLogger
	networkManager     adapter.NetworkManager
	listen             string
	requireDiagnostics bool
	stack              string
	udpTimeout         time.Duration
	programs           *programList
	windows            *windowList
	profiles           map[string]string // profile → inbound tag
	listener           *net.UnixListener

	access sync.Mutex
	jails  map[*jail]struct{}
	closed bool
}

func NewInbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.MinervaJailInboundOptions) (adapter.Inbound, error) {
	if options.Listen == "" {
		return nil, E.New("missing listen path")
	}
	stack := options.Stack
	if stack == "" && tun.WithGVisor {
		stack = "gvisor"
	}
	if !tun.WithGVisor && (stack == "gvisor" || stack == "mixed") {
		stack = ""
	}
	if stack == "system" || stack == "mixed" {
		// The kernel side of these stacks would live in sing-box's namespace, not the jail's.
		return nil, E.New("stack ", stack, " can't serve a TUN from another network namespace")
	}
	udpTimeout := time.Duration(options.UDPTimeout)
	if udpTimeout == 0 {
		udpTimeout = C.UDPTimeout
	}
	profiles := make(map[string]string)
	for _, p := range options.Profiles {
		if !jailIDPattern.MatchString(p) {
			return nil, E.New("invalid profile ", p)
		}
		profiles[p] = "jail-" + p
	}
	return &Inbound{
		profiles:           profiles,
		Adapter:            inbound.NewAdapter(C.TypeMinervaJail, tag),
		ctx:                ctx,
		router:             router,
		logger:             logger,
		networkManager:     service.FromContext[adapter.NetworkManager](ctx),
		listen:             options.Listen,
		requireDiagnostics: options.RequireDiagnostics,
		stack:              stack,
		udpTimeout:         udpTimeout,
		programs:           &programList{path: options.BypassPrograms},
		windows:            &windowList{path: options.Windows},
		jails:              make(map[*jail]struct{}),
	}, nil
}

func (h *Inbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateStart {
		return nil
	}
	listener, err := listenPrivate(h.listen)
	if err != nil {
		return E.Cause(err, "listen ", h.listen)
	}
	h.listener = listener
	scope.Add(h.close)
	go h.acceptLoop()
	h.logger.Info("waiting for jails at ", h.listen, " (stack ", stackName(h.stack), ")")
	return nil
}

func stackName(s string) string {
	if s == "" {
		return "go"
	}
	return s
}

func (h *Inbound) close() error {
	h.access.Lock()
	h.closed = true
	jails := make([]*jail, 0, len(h.jails))
	for j := range h.jails {
		jails = append(jails, j)
	}
	h.access.Unlock()
	for _, j := range jails {
		j.close("sing-box stopping")
	}
	err := h.listener.Close()
	_ = os.Remove(h.listen)
	return err
}

func (h *Inbound) acceptLoop() {
	for {
		conn, err := h.listener.AcceptUnix()
		if err != nil {
			if !E.IsClosed(err) {
				h.logger.Error("accept: ", err)
			}
			return
		}
		go h.handle(conn)
	}
}

// hello is what minerva-launch sends with the TUN fd.
type hello struct {
	Version int            `json:"v"`
	NetNs   string         `json:"netns"` // as /proc/<pid>/ns/net shows it
	Apps    string         `json:"apps"`  // directory with the profile of each started program, see owners.profile
	Tun     string         `json:"tun"`
	MTU     uint32         `json:"mtu"`
	Address []netip.Prefix `json:"address"`
	DNS     []netip.Addr   `json:"dns"`
}

var (
	netnsPattern   = regexp.MustCompile(`^net:\[[0-9]+\]$`)
	tunNamePattern = regexp.MustCompile(`^[a-z0-9]{1,15}$`)
)

func (m *hello) validate() error {
	switch {
	case m.Version != 2:
		return E.New("unsupported hello version ", m.Version)
	case !netnsPattern.MatchString(m.NetNs):
		return E.New("invalid netns")
	case !filepath.IsAbs(m.Apps):
		return E.New("invalid apps directory")
	case !tunNamePattern.MatchString(m.Tun):
		return E.New("invalid tun name")
	case m.MTU < 1280 || m.MTU > 65535:
		return E.New("invalid mtu ", m.MTU)
	case len(m.Address) == 0:
		return E.New("no address")
	}
	return nil
}

func (h *Inbound) handle(conn *net.UnixConn) {
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	reply := func(err error) {
		msg := map[string]any{"ok": err == nil}
		if err != nil {
			msg["error"] = err.Error()
		}
		data, _ := json.Marshal(msg)
		_, _ = conn.Write(append(data, '\n'))
	}
	j, err := h.adopt(conn)
	if err != nil {
		h.logger.Error("refused a jail: ", err)
		reply(err)
		_ = conn.Close()
		return
	}
	reply(nil)
	go j.watch()
}

func (h *Inbound) adopt(conn *net.UnixConn) (*jail, error) {
	peer, err := peerCredentials(conn)
	if err != nil {
		return nil, err
	}
	if peer.uid != uint32(os.Getuid()) {
		return nil, E.New("peer uid ", peer.uid, " is not this user")
	}
	var m hello
	tunFd, diagFd, err := readHello(conn, &m)
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			_ = closeFd(tunFd)
			if diagFd >= 0 {
				_ = closeFd(diagFd)
			}
		}
	}()
	if err := m.validate(); err != nil {
		return nil, err
	}
	if h.requireDiagnostics {
		if err := validateDescriptors(tunFd, diagFd, m.Tun); err != nil {
			return nil, err
		}
	}
	pidfd, err := openPidfd(peer.pid)
	if err != nil {
		return nil, E.Cause(err, "pidfd for ", peer.pid)
	}
	j := &jail{inbound: h, conn: conn, pid: peer.pid, dns: m.DNS, pidfd: pidfd, owners: newOwners(diagFd, m.NetNs, m.Apps)}
	tunOptions := tun.Options{
		Name:           m.Tun,
		MTU:            m.MTU,
		FileDescriptor: tunFd,
		Logger:         h.logger,
	}
	for _, p := range m.Address {
		if p.Addr().Is4() {
			tunOptions.Inet4Address = append(tunOptions.Inet4Address, p)
		} else {
			tunOptions.Inet6Address = append(tunOptions.Inet6Address, p)
		}
	}
	tunIf, err := tun.New(tunOptions)
	if err != nil {
		_ = pidfd.Close()
		return nil, E.Cause(err, "adopt tun")
	}
	ok = true // tunIf owns the fd now
	j.tun = tunIf
	stack, err := tun.NewStack(h.stack, tun.StackOptions{
		Context:         h.ctx,
		Tun:             tunIf,
		TunOptions:      tunOptions,
		UDPTimeout:      h.udpTimeout,
		ICMPTimeout:     C.ICMPTimeout,
		Handler:         j,
		Logger:          h.logger,
		InterfaceFinder: h.networkManager.InterfaceFinder(),
	})
	if err != nil {
		j.close("")
		return nil, E.Cause(err, "create stack")
	}
	j.stack = stack
	if err := stack.Start(); err != nil {
		j.close("")
		return nil, E.Cause(err, "start stack")
	}
	if err := tunIf.Start(); err != nil {
		j.close("")
		return nil, E.Cause(err, "start tun")
	}
	h.access.Lock()
	if h.closed {
		h.access.Unlock()
		j.close("")
		return nil, E.New("sing-box is stopping")
	}
	h.jails[j] = struct{}{}
	h.access.Unlock()
	h.logger.Info("jail of keeper ", peer.pid, " attached: ", m.Tun, " ", fmt.Sprint(m.Address))
	return j, nil
}
