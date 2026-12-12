package minervajail

import (
	"bytes"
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

// Which program in a jail made a connection. The launcher sends a socket-diagnostics socket from inside the jail's
// network namespace with the TUN; the rest is read from /proc (the jail runs as this user and shares its process ids).

// BypassUser is metadata.User for a program the user lets out, and for what it starts; rules match it as auth_user.
const BypassUser = "bypass"

type owners struct {
	access sync.Mutex
	diag   int // -1: the launcher sent none
	netns  string
	main   int
	hot    []int // owners seen last, newest first
}

func newOwners(diag, pid int) *owners {
	ns, _ := os.Readlink(procPath(pid, "ns/net"))
	return &owners{diag: diag, netns: ns, main: pid}
}

func (o *owners) close() {
	o.access.Lock()
	defer o.access.Unlock()
	if o.diag >= 0 {
		_ = unix.Close(o.diag)
		o.diag = -1
	}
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
		return 0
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
		return false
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

// startedBy reports whether pid, or a process that started it inside the jail, runs one of the programs. The jail's
// main process is the app itself and never counts.
func (o *owners) startedBy(pid int, programs map[string]bool) bool {
	for range 64 {
		if pid <= 1 || pid == o.main {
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

// programList is the bypass list: one absolute path a line, read again when the file changes.
type programList struct {
	path    string
	access  sync.Mutex
	checked time.Time
	stamp   time.Time
	size    int64
	set     map[string]bool
}

func (l *programList) get() map[string]bool {
	if l.path == "" {
		return nil
	}
	l.access.Lock()
	defer l.access.Unlock()
	if time.Since(l.checked) < time.Second {
		return l.set
	}
	l.checked = time.Now()
	st, err := os.Stat(l.path)
	if err != nil {
		l.set, l.stamp = nil, time.Time{}
		return nil
	}
	if st.ModTime().Equal(l.stamp) && st.Size() == l.size {
		return l.set
	}
	content, err := os.ReadFile(l.path)
	if err != nil {
		l.set = nil
		return nil
	}
	set := make(map[string]bool)
	for line := range strings.SplitSeq(string(content), "\n") {
		if filepath.IsAbs(line) {
			set[line] = true
		}
	}
	l.set, l.stamp, l.size = set, st.ModTime(), st.Size()
	return set
}

// identify fills in the program behind a connection.
func (j *jail) identify(metadata *adapter.InboundContext, network string, source, destination M.Socksaddr) {
	if j.owners == nil || !source.IsIP() || !destination.IsIP() {
		return
	}
	programs := j.inbound.programs.get()
	if len(programs) == 0 && metadata.Protocol != "" {
		return // DNS: the program matters only if some may leave
	}
	pid := j.owners.find(network, source.AddrPort(), destination.AddrPort())
	if pid == 0 {
		return
	}
	info := &adapter.ConnectionOwner{ProcessID: uint32(pid), UserId: -1}
	if exe, err := os.Readlink(procPath(pid, "exe")); err == nil {
		info.ProcessPaths = []string{strings.TrimSuffix(exe, " (deleted)")}
	}
	metadata.ProcessInfo = info
	if len(programs) > 0 && j.owners.startedBy(pid, programs) {
		metadata.User = BypassUser
	}
}
