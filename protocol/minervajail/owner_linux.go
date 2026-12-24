package minervajail

import (
	"bytes"
	"encoding/hex"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/process"
	M "github.com/sagernet/sing/common/metadata"
	"golang.org/x/sys/unix"
)

// Which program in a jail made a connection, and which app it belongs to. The keeper sends a socket-diagnostics socket
// from inside the jail's network namespace with the TUN; the rest is read from /proc (the jail runs as this user and
// shares its process ids). The launcher starts each program in a host name namespace of its own, which everything it
// starts inherits, and records whose it is. This tells the apps of one user apart so that each gets its own rules; it
// isn't a wall between them.

// lookupKept: a flow is judged and then opened; both ask for its owner.
const lookupKept = time.Second

// maxHidden bounds the search in a program that doesn't show its descriptors.
const maxHidden = 1 << 16

type owners struct {
	access sync.Mutex
	diag   int // -1: the launcher sent none
	netns  string
	apps   string
	hot    []int // owners seen last, newest first
	recent map[flow]owner
}

type flow struct {
	network             string
	source, destination netip.AddrPort
}

type owner struct {
	pid     int
	path    string // of the program
	profile string
	at      time.Time
}

func newOwners(diag int, netns, apps string) *owners {
	return &owners{diag: diag, netns: netns, apps: apps, recent: make(map[flow]owner)}
}

// of returns who made a connection; pid 0 if nobody is found.
func (o *owners) of(network string, source, destination netip.AddrPort) owner {
	key := flow{network, source, destination}
	now := time.Now()
	o.access.Lock()
	w, known := o.recent[key]
	if len(o.recent) > 256 {
		for k, v := range o.recent {
			if now.Sub(v.at) > lookupKept {
				delete(o.recent, k)
			}
		}
	}
	o.access.Unlock()
	if known && now.Sub(w.at) < lookupKept {
		return w
	}
	w = owner{pid: o.find(network, source, destination), at: now}
	if w.pid == 0 {
		return w
	}
	if exe, err := os.Readlink(procPath(w.pid, "exe")); err == nil {
		w.path = strings.TrimSuffix(exe, " (deleted)")
	}
	w.profile = o.profile(w.pid)
	o.access.Lock()
	o.recent[key] = w
	o.access.Unlock()
	return w
}

// profile is the app a process belongs to. One that made namespaces of its own is its parent's.
func (o *owners) profile(pid int) string {
	for range 64 {
		if pid <= 1 {
			return ""
		}
		if ns, err := os.Readlink(procPath(pid, "ns/net")); err != nil || ns != o.netns {
			return ""
		}
		if ns, err := os.Readlink(procPath(pid, "ns/uts")); err == nil {
			if app, err := os.ReadFile(filepath.Join(o.apps, ns)); err == nil {
				return string(app)
			}
		}
		pid = parentOf(pid)
	}
	return ""
}

// find returns the process holding the socket, or 0.
func (o *owners) find(network string, source, destination netip.AddrPort) int {
	o.access.Lock()
	defer o.access.Unlock()
	if o.diag < 0 || o.netns == "" {
		return 0
	}
	inode, err := process.SocketInode(o.diag, network, source, destination)
	if err != nil || inode == 0 {
		// Its kernel modules can't always be loaded: after an update without a restart they are gone.
		if inode = o.listed(network, source, destination); inode == 0 {
			return 0
		}
	}
	link := "socket:[" + strconv.Itoa(int(inode)) + "]"
	for i, pid := range o.hot {
		if o.holds(pid, link) {
			o.hot = append([]int{pid}, slices.Delete(slices.Clone(o.hot), i, i+1)...)
			return pid
		}
	}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return 0
	}
	for _, entry := range slices.Backward(entries) {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || slices.Contains(o.hot, pid) || !o.holds(pid, link) {
			continue
		}
		o.hot = append([]int{pid}, o.hot...)
		if len(o.hot) > 16 {
			o.hot = o.hot[:16]
		}
		return pid
	}
	return 0
}

func (o *owners) holds(pid int, link string) bool {
	if ns, err := os.Readlink(procPath(pid, "ns/net")); err != nil || ns != o.netns {
		return false
	}
	dir := procPath(pid, "fd")
	f, err := os.Open(dir)
	if err != nil {
		return o.holdsHidden(pid, link)
	}
	defer f.Close()
	names, _ := f.Readdirnames(-1)
	for _, name := range names {
		if l, err := os.Readlink(dir + "/" + name); err == nil && l == link {
			return true
		}
	}
	return false
}

// holdsHidden asks for the descriptors one by one. A program that switched off core dumps (PR_SET_DUMPABLE), or whose file
// this user may not read, has its list closed. A program in the jail can still be asked: its user namespace is this user's.
func (o *owners) holdsHidden(pid int, link string) bool {
	status, err := os.ReadFile(procPath(pid, "status"))
	if err != nil {
		return false
	}
	_, rest, _ := strings.Cut(string(status), "\nFDSize:")
	rest, _, _ = strings.Cut(rest, "\n")
	size, _ := strconv.Atoi(strings.TrimSpace(rest))
	pidfd, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		return false
	}
	defer unix.Close(pidfd)
	for i := range min(size, maxHidden) {
		fd, err := unix.PidfdGetfd(pidfd, i, 0)
		if err == unix.EBADF {
			continue
		}
		if err != nil {
			return false
		}
		l, err := os.Readlink("/proc/self/fd/" + strconv.Itoa(fd))
		_ = unix.Close(fd)
		if err == nil && l == link {
			return true
		}
	}
	return false
}

// listed finds a socket's inode in the tables that /proc shows of the jail, without socket diagnostics.
func (o *owners) listed(network string, source, destination netip.AddrPort) uint32 {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return 0
	}
	for _, entry := range slices.Backward(entries) {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue
		}
		if ns, err := os.Readlink(procPath(pid, "ns/net")); err != nil || ns != o.netns {
			continue
		}
		// A program may use an IPv6 socket for IPv4: it is in the other table.
		for _, table := range []string{network, network + "6"} {
			data, err := os.ReadFile(procPath(pid, "net/"+table))
			if err != nil {
				continue
			}
			if inode := inodeIn(string(data), source, destination); inode != 0 {
				return inode
			}
		}
		return 0
	}
	return 0
}

// inodeIn reads a table such as /proc/net/tcp. A UDP socket that isn't connected has no destination there.
func inodeIn(table string, source, destination netip.AddrPort) uint32 {
	var bound uint32
	for line := range strings.Lines(table) {
		f := strings.Fields(line)
		if len(f) < 10 {
			continue
		}
		local, ok := procAddrPort(f[1])
		if !ok || local.Port() != source.Port() {
			continue
		}
		remote, ok := procAddrPort(f[2])
		n, err := strconv.ParseUint(f[9], 10, 32)
		if !ok || err != nil || n == 0 {
			continue
		}
		if local == source && remote == destination {
			return uint32(n)
		}
		if remote.Port() == 0 && f[3] == "07" && (local.Addr() == source.Addr() || local.Addr().IsUnspecified()) {
			bound = uint32(n)
		}
	}
	return bound
}

// procAddrPort reads "0100007F:1F90": 32-bit words in the machine's order, little-endian on all that Minerva runs on.
func procAddrPort(s string) (netip.AddrPort, bool) {
	host, port, _ := strings.Cut(s, ":")
	p, err := strconv.ParseUint(port, 16, 16)
	raw, err2 := hex.DecodeString(host)
	if err != nil || err2 != nil || len(raw)%4 != 0 {
		return netip.AddrPort{}, false
	}
	for i := 0; i < len(raw); i += 4 {
		slices.Reverse(raw[i : i+4])
	}
	a, ok := netip.AddrFromSlice(raw)
	return netip.AddrPortFrom(a.Unmap(), uint16(p)), ok
}

func (o *owners) close() {
	o.access.Lock()
	defer o.access.Unlock()
	if o.diag >= 0 {
		_ = unix.Close(o.diag)
		o.diag = -1
	}
}

// startedBy reports whether pid, or a process that started it inside the jail, runs one of the programs. The agent
// leaves apps on the server's list out of them.
func (o *owners) startedBy(pid int, programs map[string]bool) bool {
	for range 64 {
		if pid <= 1 {
			return false
		}
		if ns, err := os.Readlink(procPath(pid, "ns/net")); err != nil || ns != o.netns {
			return false
		}
		if exe, err := os.Readlink(procPath(pid, "exe")); err == nil && programs[strings.TrimSuffix(exe, " (deleted)")] {
			return true
		}
		// A script's own path is an argument of its interpreter.
		if line, err := os.ReadFile(procPath(pid, "cmdline")); err == nil {
			for _, arg := range bytes.SplitN(line, []byte{0}, 4)[:min(3, bytes.Count(line, []byte{0}))] {
				if filepath.IsAbs(string(arg)) && programs[string(arg)] {
					return true
				}
			}
		}
		pid = parentOf(pid)
	}
	return false
}

func parentOf(pid int) int {
	stat, err := os.ReadFile(procPath(pid, "stat"))
	if err != nil {
		return 0
	}
	// "pid (name) state ppid ...": the name may hold anything, so count from its last parenthesis.
	fields := strings.Fields(string(stat[bytes.LastIndexByte(stat, ')')+1:]))
	if len(fields) < 2 {
		return 0
	}
	parent, _ := strconv.Atoi(fields[1])
	return parent
}

func procPath(pid int, rest string) string { return "/proc/" + strconv.Itoa(pid) + "/" + rest }

// identify fills in the program behind a connection and gives the connection its app's inbound tag. It returns the app.
func (j *jail) identify(metadata *adapter.InboundContext, network string, source, destination M.Socksaddr) string {
	const unknown = "unknown"
	if !source.IsIP() || !destination.IsIP() {
		return unknown
	}
	w := j.owners.of(network, source.AddrPort(), destination.AddrPort())
	if w.pid == 0 {
		return unknown
	}
	info := &adapter.ConnectionOwner{ProcessID: uint32(w.pid), UserId: -1}
	if w.path != "" {
		info.ProcessPaths = []string{w.path}
	}
	metadata.ProcessInfo = info
	if programs := j.inbound.programs.get(); len(programs) > 0 && j.owners.startedBy(w.pid, programs) {
		metadata.User = BypassUser
	}
	tag, ok := j.inbound.profiles[w.profile]
	if !ok {
		return unknown
	}
	metadata.Inbound = tag
	j.inbound.windows.mark(metadata, w.profile)
	return w.profile
}
