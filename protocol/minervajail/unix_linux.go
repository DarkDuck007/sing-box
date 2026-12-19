package minervajail

import (
	"bytes"
	"encoding/json"
	"net"
	"os"

	E "github.com/sagernet/sing/common/exceptions"
	"golang.org/x/sys/unix"
)

type credentials struct {
	pid int32
	uid uint32
}

// listenPrivate listens on path with mode 0600, replacing a stale socket (never another file type).
func listenPrivate(path string) (*net.UnixListener, error) {
	if st, err := os.Lstat(path); err == nil {
		if st.Mode()&os.ModeSocket == 0 {
			return nil, E.New(path, " exists and is not a socket")
		}
		_ = os.Remove(path)
	}
	old := unix.Umask(0o177)
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	unix.Umask(old)
	if err != nil {
		return nil, err
	}
	listener.SetUnlinkOnClose(true)
	return listener, nil
}

func peerCredentials(conn *net.UnixConn) (credentials, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return credentials{}, err
	}
	var cred *unix.Ucred
	var credErr error
	if err := raw.Control(func(fd uintptr) {
		cred, credErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return credentials{}, err
	}
	if credErr != nil {
		return credentials{}, E.Cause(credErr, "SO_PEERCRED")
	}
	return credentials{pid: cred.Pid, uid: cred.Uid}, nil
}

// readHello reads one JSON line carrying the TUN and, from newer launchers, a socket-diagnostics socket (else -1).
func readHello(conn *net.UnixConn, m *hello) (tunFd, diagFd int, err error) {
	buf := make([]byte, 4096)
	oob := make([]byte, unix.CmsgSpace(4*4))
	n, oobn, flags, _, err := conn.ReadMsgUnix(buf, oob)
	if err != nil {
		return -1, -1, E.Cause(err, "read hello")
	}
	var fds []int
	if msgs, err := unix.ParseSocketControlMessage(oob[:oobn]); err == nil {
		for _, msg := range msgs {
			if got, err := unix.ParseUnixRights(&msg); err == nil {
				fds = append(fds, got...)
			}
		}
	}
	fail := func(err error) (int, int, error) {
		for _, fd := range fds {
			_ = unix.Close(fd)
		}
		return -1, -1, err
	}
	if flags&(unix.MSG_CTRUNC|unix.MSG_TRUNC) != 0 {
		return fail(E.New("hello truncated"))
	}
	if len(fds) != 1 && len(fds) != 2 {
		return fail(E.New("expected the TUN and at most one more fd, got ", len(fds)))
	}
	line, _, _ := bytes.Cut(buf[:n], []byte("\n"))
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()
	if err := dec.Decode(m); err != nil {
		return fail(E.Cause(err, "decode hello"))
	}
	for _, fd := range fds {
		unix.CloseOnExec(fd)
	}
	if len(fds) == 2 {
		return fds[0], fds[1], nil
	}
	return fds[0], -1, nil
}

func closeFd(fd int) error { return unix.Close(fd) }

func openPidfd(pid int32) (*os.File, error) {
	fd, err := unix.PidfdOpen(int(pid), unix.PIDFD_NONBLOCK)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), "pidfd"), nil
}

// waitPidfd blocks until the process exits (the pidfd becomes readable) or the file is closed.
func waitPidfd(f *os.File) error {
	raw, err := f.SyscallConn()
	if err != nil {
		return err
	}
	first := true
	return raw.Read(func(uintptr) bool {
		if first {
			first = false
			// Already gone? poll once without blocking.
			fds := []unix.PollFd{{Fd: int32(f.Fd()), Events: unix.POLLIN}}
			n, _ := unix.Poll(fds, 0)
			return n > 0
		}
		return true
	})
}

// The keeper passes descriptors in order. Check the kernel objects before
// handing either one to the stack or starting the ownership lookup.
func validateDescriptors(tunFD, diagFD int, name string) error {
	if diagFD < 0 {
		return E.New("service jail requires socket diagnostics")
	}
	if err := validateDiagnostics(diagFD); err != nil {
		return err
	}
	var ifr unix.Ifreq
	if err := unix.IoctlIfreq(tunFD, unix.TUNGETIFF, &ifr); err != nil {
		return E.Cause(err, "expected a TUN descriptor")
	}
	const mask = unix.IFF_TUN | unix.IFF_TAP | unix.IFF_NO_PI
	if ifr.Name() != name || ifr.Uint16()&mask != unix.IFF_TUN|unix.IFF_NO_PI {
		return E.New("unexpected jail TUN name or flags")
	}
	return nil
}

func validateDiagnostics(fd int) error {
	for _, check := range []struct{ option, want int }{
		{unix.SO_DOMAIN, unix.AF_NETLINK},
		{unix.SO_PROTOCOL, unix.NETLINK_INET_DIAG},
		{unix.SO_TYPE, unix.SOCK_DGRAM},
	} {
		if got, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, check.option); err != nil || got != check.want {
			return E.New("expected a socket diagnostics descriptor")
		}
	}
	addr, err := unix.Getpeername(fd)
	peer, ok := addr.(*unix.SockaddrNetlink)
	if err != nil || !ok || peer.Pid != 0 || peer.Groups != 0 {
		return E.New("expected kernel diagnostics peer")
	}
	return nil
}
