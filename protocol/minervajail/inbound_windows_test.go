package minervajail

import (
	"context"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"unsafe"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/winiphlpapi"

	"golang.org/x/sys/windows"
)

// TestDialer is no test: the others start this program again to make a connection from another process.
func TestDialer(t *testing.T) {
	to := os.Getenv("MINERVA_TEST_DIAL")
	if to == "" {
		t.Skip("only for the other tests")
	}
	c, err := net.Dial("tcp", to)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = c.Read(make([]byte, 1)) // until the test closes it
}

// markedToken is what minerva-run starts programs with.
func markedToken(t *testing.T) syscall.Token {
	var own, marked windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ALL_ACCESS, &own); err != nil {
		t.Fatal(err)
	}
	defer own.Close()
	local, _ := windows.CreateWellKnownSid(windows.WinInteractiveSid)
	off := windows.SIDAndAttributes{Sid: local}
	r, _, err := windows.NewLazySystemDLL("advapi32.dll").NewProc("CreateRestrictedToken").Call(uintptr(own), 0, 1, uintptr(unsafe.Pointer(&off)), 0, 0, 0, 0, uintptr(unsafe.Pointer(&marked)))
	if r == 0 {
		t.Fatal(err)
	}
	t.Cleanup(func() { marked.Close() })
	return syscall.Token(marked)
}

// connection starts a program that connects here, marked and in a job if given, and returns what the rules get to see.
func connection(t *testing.T, w *whose, token syscall.Token, job string) adapter.InboundContext {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	c := exec.Command(os.Args[0], "-test.run=^TestDialer$")
	c.Env = append(os.Environ(), "MINERVA_TEST_DIAL="+l.Addr().String())
	c.SysProcAttr = &syscall.SysProcAttr{Token: token, CreationFlags: windows.CREATE_SUSPENDED}
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	defer c.Wait()
	defer c.Process.Kill()
	if job != "" {
		n, _ := windows.UTF16PtrFromString(`Local\` + job)
		h, err := windows.CreateJobObject(nil, n)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { windows.CloseHandle(h) })
		p, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(c.Process.Pid))
		if err != nil {
			t.Fatal(err)
		}
		defer windows.CloseHandle(p)
		if err := windows.AssignProcessToJobObject(h, p); err != nil {
			t.Fatal(err)
		}
	}
	resume(t, uint32(c.Process.Pid))
	conn, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	var got adapter.InboundContext
	r := &routerFor{record{got: &got}, w, log.StdLogger()}
	r.RouteConnectionEx(context.Background(), conn, adapter.InboundContext{Source: M.SocksaddrFromNet(conn.RemoteAddr()), Destination: M.SocksaddrFromNet(conn.LocalAddr())}, nil)
	if got.ProcessInfo == nil || got.ProcessInfo.ProcessID != uint32(c.Process.Pid) {
		t.Fatalf("process not found: %+v", got.ProcessInfo)
	}
	return got
}

func resume(t *testing.T, pid uint32) {
	s, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPTHREAD, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(s)
	e := windows.ThreadEntry32{Size: uint32(unsafe.Sizeof(windows.ThreadEntry32{}))}
	for err = windows.Thread32First(s, &e); err == nil; err = windows.Thread32Next(s, &e) {
		if e.OwnerProcessID == pid {
			h, err := windows.OpenThread(windows.THREAD_SUSPEND_RESUME, false, e.ThreadID)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = windows.ResumeThread(h)
			_ = windows.CloseHandle(h)
		}
	}
}

type record struct {
	adapter.Router
	got *adapter.InboundContext
}

func (r record) RouteConnectionEx(_ context.Context, _ net.Conn, metadata adapter.InboundContext, _ N.CloseHandlerFunc) {
	*r.got = metadata
}

func TestWhoseConnection(t *testing.T) {
	if err := winiphlpapi.LoadExtendedTable(); err != nil {
		t.Fatal(err)
	}
	list := filepath.Join(t.TempDir(), "programs")
	w, err := newWhose("jail", option.MinervaJailInboundOptions{Listen: `C:\x\jail-test1.sock`, Profiles: []string{"one", "two"}, BypassPrograms: list})
	if err != nil {
		t.Fatal(err)
	}
	marked := markedToken(t)
	for _, c := range []struct {
		name  string
		token syscall.Token
		job   string
		want  string
	}{
		{"not in Minerva", 0, "", OutsideTag},
		{"not marked, whatever its job", 0, "Minerva-jail-test1-one", OutsideTag},
		{"in an app's jail", marked, "Minerva-jail-test1-two", "jail-two"},
		{"marked, no job", marked, "", "jail"},
		{"another server's jail", marked, "Minerva-jail-test2-two", "jail"},
		{"an app that isn't listed", marked, "Minerva-jail-test1-three", "jail"},
	} {
		if got := connection(t, w, c.token, c.job); got.Inbound != c.want || got.User != "" {
			t.Errorf("%s: tag %q, user %q; want %q", c.name, got.Inbound, got.User, c.want)
		}
	}
	if err := os.WriteFile(list, []byte(strings.ToUpper(os.Args[0])+"\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	w.programs.checked = w.programs.checked.AddDate(-1, 0, 0)
	if got := connection(t, w, marked, "Minerva-jail-test1-one"); got.Inbound != "jail-one" || got.User != BypassUser {
		t.Errorf("a program the user lets out: tag %q, user %q", got.Inbound, got.User)
	}
	if got := connection(t, w, 0, ""); got.Inbound != OutsideTag || got.User != BypassUser {
		t.Errorf("the same outside Minerva: tag %q, user %q", got.Inbound, got.User)
	}
}

func TestUnknownConnectionsKeepTheTagThatReachesNothing(t *testing.T) {
	_ = winiphlpapi.LoadExtendedTable()
	w, _ := newWhose("jail", option.MinervaJailInboundOptions{Listen: "x"})
	m := adapter.InboundContext{Network: N.NetworkTCP, Source: M.SocksaddrFromNetIP(netip.MustParseAddrPort("198.19.0.1:1")), Destination: M.SocksaddrFromNetIP(netip.MustParseAddrPort("198.19.128.2:443"))}
	if w.fill(&m); m.Inbound != "jail" {
		t.Errorf("tag %q", m.Inbound)
	}
}
