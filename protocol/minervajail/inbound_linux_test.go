package minervajail

import (
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func validHello() hello {
	return hello{Version: 2, NetNs: "net:[4026531840]", Apps: "/x", Tun: "minerva0", MTU: 1500,
		Address: []netip.Prefix{netip.MustParsePrefix("172.19.0.1/30")}, DNS: []netip.Addr{netip.MustParseAddr("172.19.0.2")}}
}

func TestHelloValidation(t *testing.T) {
	if err := (&hello{}).validate(); err == nil {
		t.Error("empty hello accepted")
	}
	m := validHello()
	if err := m.validate(); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*hello){
		"version": func(m *hello) { m.Version = 1 },
		"netns":   func(m *hello) { m.NetNs = "../x" },
		"tun":     func(m *hello) { m.Tun = "eth0;" },
		"mtu":     func(m *hello) { m.MTU = 100 },
		"address": func(m *hello) { m.Address = nil },
	} {
		m := validHello()
		mutate(&m)
		if m.validate() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func socketPair(t *testing.T) (*net.UnixConn, *net.UnixConn) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	conn := func(fd int) *net.UnixConn {
		f := os.NewFile(uintptr(fd), "pair")
		defer f.Close()
		c, err := net.FileConn(f)
		if err != nil {
			t.Fatal(err)
		}
		return c.(*net.UnixConn)
	}
	return conn(fds[0]), conn(fds[1])
}

func TestReadHelloTakesExactlyOneFd(t *testing.T) {
	a, b := socketPair(t)
	defer a.Close()
	defer b.Close()
	cred, err := peerCredentials(b)
	if err != nil || cred.uid != uint32(os.Getuid()) || cred.pid != int32(os.Getpid()) {
		t.Fatalf("peer credentials %+v, %v", cred, err)
	}
	r, w, _ := os.Pipe()
	defer r.Close()
	defer w.Close()
	line := []byte(`{"v":2,"netns":"net:[1]","apps":"/x","tun":"minerva0","mtu":1500,"address":["172.19.0.1/30"],"dns":["172.19.0.2"]}` + "\n")
	if _, _, err := a.WriteMsgUnix(line, unix.UnixRights(int(r.Fd())), nil); err != nil {
		t.Fatal(err)
	}
	var m hello
	fd, diag, err := readHello(b, &m)
	if err != nil {
		t.Fatal(err)
	}
	unix.Close(fd)
	if diag != -1 {
		t.Errorf("diagnostics fd %d from a hello without one", diag)
	}
	if m.NetNs != "net:[1]" || m.validate() != nil {
		t.Fatalf("hello %+v", m)
	}
	// No fd, or three: refused, and nothing leaks.
	if _, err := a.Write(line); err != nil {
		t.Fatal(err)
	}
	if _, _, err := readHello(b, &m); err == nil {
		t.Error("hello without an fd accepted")
	}
	if _, _, err := a.WriteMsgUnix(line, unix.UnixRights(int(r.Fd()), int(w.Fd()), int(w.Fd())), nil); err != nil {
		t.Fatal(err)
	}
	if _, _, err := readHello(b, &m); err == nil {
		t.Error("hello with three fds accepted")
	}
	// Unknown fields are refused.
	if _, _, err := a.WriteMsgUnix([]byte(`{"v":1,"surprise":true}`+"\n"), unix.UnixRights(int(r.Fd())), nil); err != nil {
		t.Fatal(err)
	}
	if _, _, err := readHello(b, &m); err == nil {
		t.Error("unknown field accepted")
	}
}

func TestPidfdSeesExit(t *testing.T) {
	var attr os.ProcAttr
	p, err := os.StartProcess("/bin/true", []string{"true"}, &attr)
	if err != nil {
		t.Skip(err)
	}
	f, err := openPidfd(int32(p.Pid))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := waitPidfd(f); err != nil {
		t.Fatal(err)
	}
	_, _ = p.Wait()
}

// The owner of a connection, and programs let out together with what they start.
func TestOwners(t *testing.T) {
	diag, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, unix.NETLINK_INET_DIAG)
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.Connect(diag, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	c, err := net.Dial("tcp4", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	netns, _ := os.Readlink("/proc/self/ns/net")
	o := newOwners(diag, netns, t.TempDir())
	defer o.close()
	src, dst := c.LocalAddr().(*net.TCPAddr).AddrPort(), c.RemoteAddr().(*net.TCPAddr).AddrPort()
	for range 2 { // the second time from the recent owners
		if pid := o.find("tcp", src, dst); pid != os.Getpid() {
			t.Fatalf("owner %d, want %d", pid, os.Getpid())
		}
	}
	if pid := o.find("tcp", netip.AddrPortFrom(src.Addr(), 1), dst); pid != 0 {
		t.Errorf("owner %d of a socket that doesn't exist", pid)
	}
	exe, _ := os.Executable()
	child, err := os.StartProcess("/bin/sleep", []string{"sleep", "30"}, &os.ProcAttr{})
	if err != nil {
		t.Skip(err)
	}
	defer func() { _ = child.Kill(); _, _ = child.Wait() }()
	if !o.startedBy(child.Pid, map[string]bool{exe: true}) {
		t.Error("a child of a listed program isn't let out")
	}
	if o.startedBy(child.Pid, map[string]bool{"/nowhere": true}) {
		t.Error("an unlisted program is let out")
	}
	if p := o.profile(child.Pid); p != "" {
		t.Errorf("profile %q before any is recorded", p)
	}
	uts, _ := os.Readlink("/proc/self/ns/uts")
	if err := os.WriteFile(filepath.Join(o.apps, uts), []byte("browsers"), 0o600); err != nil {
		t.Fatal(err)
	}
	if p := o.profile(child.Pid); p != "browsers" {
		t.Errorf("profile %q, want browsers", p)
	}
	if w := o.of("tcp", src, dst); w.pid != os.Getpid() || w.path != exe {
		t.Errorf("owner %+v", w)
	}
}

func TestServiceRefusesLegacyKeeper(t *testing.T) {
	a, b := socketPair(t)
	defer a.Close()
	defer b.Close()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	line := []byte(`{"v":2,"netns":"net:[1]","apps":"/x","tun":"minerva0","mtu":1500,"address":["172.19.0.1/30"],"dns":["172.19.0.2"]}` + "\n")
	if _, _, err := a.WriteMsgUnix(line, unix.UnixRights(int(r.Fd())), nil); err != nil {
		t.Fatal(err)
	}
	h := Inbound{requireDiagnostics: true}
	if _, err := h.adopt(b); err == nil || err.Error() != "service jail requires socket diagnostics" {
		t.Fatalf("unexpected adoption result: %v", err)
	}
}

func TestServiceDescriptorTypes(t *testing.T) {
	diag, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, unix.NETLINK_INET_DIAG)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(diag)
	if err = unix.Connect(diag, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		t.Fatal(err)
	}
	if err = validateDiagnostics(diag); err != nil {
		t.Fatal(err)
	}
	route, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(route)
	if validateDiagnostics(route) == nil {
		t.Fatal("routing socket accepted as diagnostics")
	}
	if validateDescriptors(route, diag, "minerva0") == nil {
		t.Fatal("routing socket accepted as TUN")
	}
}
