package minervajail

import (
	"strconv"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	kernel32           = windows.NewLazySystemDLL("kernel32.dll")
	procOpenJobObjectW = kernel32.NewProc("OpenJobObjectW")
	procIsProcessInJob = kernel32.NewProc("IsProcessInJob")
)

const jobObjectQuery = 0x0004

func openJob(name string) windows.Handle {
	p, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return 0
	}
	h, _, _ := procOpenJobObjectW.Call(jobObjectQuery, 0, uintptr(unsafe.Pointer(p)))
	return windows.Handle(h)
}

func closeHandle(h windows.Handle) { _ = windows.CloseHandle(h) }

// sessionOf: where the names of a process's objects are, also seen from the service, which isn't in the user's session.
func sessionOf(pid uint32) (string, error) {
	var session uint32
	err := windows.ProcessIdToSessionId(pid, &session)
	return `Session\` + strconv.FormatUint(uint64(session), 10) + `\`, err
}

type processHandle windows.Handle

func openProcess(pid uint32) (processHandle, error) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	return processHandle(h), err
}

func (p processHandle) close() { closeHandle(windows.Handle(p)) }

func (p processHandle) path() string {
	buf := make([]uint16, windows.MAX_LONG_PATH)
	size := uint32(len(buf))
	if windows.QueryFullProcessImageName(windows.Handle(p), 0, &buf[0], &size) != nil {
		return ""
	}
	return windows.UTF16ToString(buf[:size])
}

func (p processHandle) in(job windows.Handle) bool {
	var in int32
	r, _, _ := procIsProcessInJob.Call(uintptr(p), uintptr(job), uintptr(unsafe.Pointer(&in)))
	return r != 0 && in != 0
}

// marked reports whether the process is in Minerva: the group INTERACTIVE is in its token, but switched off (src/Minerva.Core.Windows/Mark.cs).
func (p processHandle) marked() (bool, error) {
	var token windows.Token
	if err := windows.OpenProcessToken(windows.Handle(p), windows.TOKEN_QUERY, &token); err != nil {
		return false, err
	}
	defer token.Close()
	groups, err := token.GetTokenGroups()
	if err != nil {
		return false, err
	}
	for _, g := range groups.AllGroups() {
		if g.Sid.IsWellKnown(windows.WinInteractiveSid) {
			return g.Attributes&windows.SE_GROUP_ENABLED == 0, nil
		}
	}
	return false, nil
}

func (p processHandle) started() int64 {
	var created, exited, kernel, user windows.Filetime
	if windows.GetProcessTimes(windows.Handle(p), &created, &exited, &kernel, &user) != nil {
		return 0
	}
	return created.Nanoseconds()
}

// startedBy reports whether pid, or a process that started it inside the jail, runs one of the programs. Without a job, for programs
// outside, any process counts. Windows only
// remembers a parent's number, which another process may have by now: a parent is older than its child.
func startedBy(pid uint32, job windows.Handle, programs map[string]bool) bool {
	parents := map[uint32]uint32{}
	snapshot, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return false
	}
	entry := windows.ProcessEntry32{Size: uint32(unsafe.Sizeof(windows.ProcessEntry32{}))}
	for err = windows.Process32First(snapshot, &entry); err == nil; err = windows.Process32Next(snapshot, &entry) {
		parents[entry.ProcessID] = entry.ParentProcessID
	}
	closeHandle(snapshot)
	younger := int64(1<<63 - 1)
	for range 64 {
		p, err := openProcess(pid)
		if err != nil {
			return false
		}
		started, in, path := p.started(), job == 0 || p.in(job), p.path()
		p.close()
		if started == 0 || started > younger || !in {
			return false
		}
		if programs[strings.ToLower(path)] {
			return true
		}
		younger = started
		if pid = parents[pid]; pid == 0 {
			return false
		}
	}
	return false
}
