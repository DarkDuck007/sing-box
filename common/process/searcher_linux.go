//go:build linux

package process

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/contrab/freelru"
	"github.com/sagernet/sing/contrab/maphash"
)

const (
	pathProc = "/proc"

	processPathsAllUsers = ^uint32(0)

	// MozVpn: a full scan reads every fd of every process. On a desktop that is tens of thousands of readlinks
	// (one virtiofsd alone holds ~50k fds) and ~0.2 s of CPU, and it ran for every new connection and DNS query,
	// concurrently, pinning sing-box at 100% CPU. Processes that recently owned a socket are checked first,
	// and only processes with few fds are remembered, so a hot check stays cheap.
	hotProcessLimit  = 16
	hotProcessMaxFds = 4096
)

var _ Searcher = (*linuxSearcher)(nil)

type linuxSearcher struct {
	logger           log.ContextLogger
	packageManager   tun.PackageManager
	diagConns        [4]*socketDiagConn
	processPathCache *freelru.Cache[uint32, *uidProcessPaths]

	hotAccess    sync.Mutex
	hotProcesses []int
	scanAccess   sync.Mutex
}

type uidProcessPaths struct {
	entries  map[uint32][]string
	owners   map[uint32]int
	fdCounts map[int]int
}

func NewSearcher(config Config) (Searcher, error) {
	processPathCache := common.Must1(freelru.New[uint32, *uidProcessPaths](64, maphash.NewHasher[uint32]().Hash32, true))
	processPathCache.SetLifetime(time.Second)
	searcher := &linuxSearcher{
		logger:           config.Logger,
		packageManager:   config.PackageManager,
		processPathCache: processPathCache,
	}
	for _, family := range []uint8{syscall.AF_INET, syscall.AF_INET6} {
		for _, protocol := range []uint8{syscall.IPPROTO_TCP, syscall.IPPROTO_UDP} {
			searcher.diagConns[socketDiagConnIndex(family, protocol)] = &socketDiagConn{
				family:   family,
				protocol: protocol,
				fd:       -1,
			}
		}
	}
	return searcher, nil
}

func (s *linuxSearcher) ResetCache() {
	s.processPathCache.Purge()
	s.hotAccess.Lock()
	s.hotProcesses = nil
	s.hotAccess.Unlock()
}

func (s *linuxSearcher) Close() error {
	var errs []error
	for _, conn := range s.diagConns {
		if conn == nil {
			continue
		}
		errs = append(errs, conn.Close())
	}
	return E.Errors(errs...)
}

func (s *linuxSearcher) FindProcessInfo(ctx context.Context, network string, source netip.AddrPort, destination netip.AddrPort) (*adapter.ConnectionOwner, error) {
	inode, uid, err := s.resolveSocketByNetlink(network, source, destination)
	if err != nil {
		return nil, err
	}
	processInfo := &adapter.ConnectionOwner{
		UserId: int32(uid),
	}
	processPaths, err := s.findProcessPaths(inode, uid)
	if err != nil {
		s.logger.DebugContext(ctx, "find process path: ", err)
	} else if C.IsAndroid {
		processInfo.ProcessPaths = common.Filter(processPaths, func(processPath string) bool {
			return !strings.HasPrefix(processPath, "/system/bin/app_process")
		})
	} else {
		processInfo.ProcessPaths = processPaths
	}
	if s.packageManager != nil {
		appID := uid % 100000
		var packageNames []string
		if sharedPackage, loaded := s.packageManager.SharedPackageByID(appID); loaded {
			packageNames = append(packageNames, sharedPackage)
		}
		if packages, loaded := s.packageManager.PackagesByID(appID); loaded {
			packageNames = append(packageNames, packages...)
		}
		processInfo.PackageNames = common.Uniq(packageNames)
	}
	return processInfo, nil
}

func (s *linuxSearcher) resolveSocketByNetlink(network string, source netip.AddrPort, destination netip.AddrPort) (inode, uid uint32, err error) {
	source = netip.AddrPortFrom(source.Addr().Unmap(), source.Port())
	destination = netip.AddrPortFrom(destination.Addr().Unmap(), destination.Port())
	family, protocol, err := socketDiagSettings(network, source)
	if err != nil {
		return 0, 0, err
	}
	conn := s.diagConns[socketDiagConnIndex(family, protocol)]
	if conn == nil {
		return 0, 0, E.New("missing socket diag connection for family=", family, " protocol=", protocol)
	}
	if destination.IsValid() && source.Addr().BitLen() == destination.Addr().BitLen() {
		inode, uid, err = conn.query(source, destination)
		if err == nil {
			return inode, uid, nil
		}
		if !errors.Is(err, ErrNotFound) {
			return 0, 0, err
		}
	}
	return dumpSocketDiag(family, protocol, source, destination)
}

// The socket keeps the uid it was created with, while /proc reflects the
// current uid of the process, so a socket created before a privilege drop
// only appears under a scan of all users. On Android, netd chowns the DNS
// sockets it opens on behalf of an app to the app's uid.
func (s *linuxSearcher) findProcessPaths(targetInode, uid uint32) ([]string, error) {
	if processPath, found := s.findInHotProcesses(targetInode); found {
		return []string{processPath}, nil
	}
	// One full scan at a time: lookups that queue up behind it usually find their socket in the map it just built,
	// instead of every new connection burning a core on its own scan.
	s.scanAccess.Lock()
	defer s.scanAccess.Unlock()
	scanUIDs := []uint32{uid}
	if !C.IsAndroid {
		scanUIDs = append(scanUIDs, processPathsAllUsers)
	}
	for _, scanUID := range scanUIDs {
		if cached, ok := s.processPathCache.Get(scanUID); ok {
			if processPaths, found := cached.entries[targetInode]; found {
				s.rememberOwner(cached, targetInode)
				return processPaths, nil
			}
		}
		processPaths, err := buildProcessPaths(scanUID)
		if err != nil {
			return nil, err
		}
		s.processPathCache.Add(scanUID, processPaths)
		inodePaths, found := processPaths.entries[targetInode]
		if found {
			s.rememberOwner(processPaths, targetInode)
			return inodePaths, nil
		}
	}
	return nil, E.New("process of uid(", uid, "), inode(", targetInode, ") not found")
}

// findInHotProcesses checks only the processes that recently owned a socket, stopping at the first match.
// A socket shared by several processes reports just this owner here; a full scan reports all of them.
func (s *linuxSearcher) findInHotProcesses(targetInode uint32) (string, bool) {
	s.hotAccess.Lock()
	pids := slices.Clone(s.hotProcesses)
	s.hotAccess.Unlock()
	if len(pids) == 0 {
		return "", false
	}
	buffer := make([]byte, syscall.PathMax)
	for _, pid := range pids {
		processPath := filepath.Join(pathProc, strconv.Itoa(pid))
		fdPath := filepath.Join(processPath, "fd")
		fdNames, err := readDirNames(fdPath)
		if err != nil {
			if isIgnorableProcError(err) {
				s.forgetHotProcess(pid)
			}
			continue
		}
		for _, fdName := range fdNames {
			n, err := syscall.Readlink(filepath.Join(fdPath, fdName), buffer)
			if err != nil {
				continue
			}
			inode, ok := parseSocketInode(buffer[:n])
			if !ok || inode != targetInode {
				continue
			}
			exePath, err := os.Readlink(filepath.Join(processPath, "exe"))
			if err != nil {
				return "", false
			}
			s.markHotProcess(pid)
			return strings.TrimSuffix(exePath, " (deleted)"), true
		}
	}
	return "", false
}

func (s *linuxSearcher) rememberOwner(processPaths *uidProcessPaths, inode uint32) {
	pid, found := processPaths.owners[inode]
	if !found || processPaths.fdCounts[pid] > hotProcessMaxFds {
		return
	}
	s.markHotProcess(pid)
}

func (s *linuxSearcher) markHotProcess(pid int) {
	s.hotAccess.Lock()
	defer s.hotAccess.Unlock()
	if index := slices.Index(s.hotProcesses, pid); index == 0 {
		return
	} else if index > 0 {
		s.hotProcesses = slices.Delete(s.hotProcesses, index, index+1)
	}
	s.hotProcesses = slices.Insert(s.hotProcesses, 0, pid)
	if len(s.hotProcesses) > hotProcessLimit {
		s.hotProcesses = s.hotProcesses[:hotProcessLimit]
	}
}

func (s *linuxSearcher) forgetHotProcess(pid int) {
	s.hotAccess.Lock()
	defer s.hotAccess.Unlock()
	if index := slices.Index(s.hotProcesses, pid); index >= 0 {
		s.hotProcesses = slices.Delete(s.hotProcesses, index, index+1)
	}
}

func readDirNames(path string) ([]string, error) {
	dir, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	return dir.Readdirnames(-1)
}

func buildProcessPaths(uid uint32) (*uidProcessPaths, error) {
	files, err := os.ReadDir(pathProc)
	if err != nil {
		return nil, err
	}
	buffer := make([]byte, syscall.PathMax)
	result := &uidProcessPaths{
		entries:  make(map[uint32][]string),
		owners:   make(map[uint32]int),
		fdCounts: make(map[int]int),
	}
	for _, file := range files {
		if !file.IsDir() || !isPid(file.Name()) {
			continue
		}
		info, err := file.Info()
		if err != nil {
			if isIgnorableProcError(err) {
				continue
			}
			return nil, err
		}
		if uid != processPathsAllUsers && info.Sys().(*syscall.Stat_t).Uid != uid {
			continue
		}
		pid, err := strconv.Atoi(file.Name())
		if err != nil {
			continue
		}
		processPath := filepath.Join(pathProc, file.Name())
		fdPath := filepath.Join(processPath, "fd")
		exePath, err := os.Readlink(filepath.Join(processPath, "exe"))
		if err != nil {
			if isIgnorableProcError(err) {
				continue
			}
			return nil, err
		}
		exePath = strings.TrimSuffix(exePath, " (deleted)")
		fdNames, err := readDirNames(fdPath)
		if err != nil {
			continue
		}
		result.fdCounts[pid] = len(fdNames)
		for _, fdName := range fdNames {
			n, err := syscall.Readlink(filepath.Join(fdPath, fdName), buffer)
			if err != nil {
				continue
			}
			inode, ok := parseSocketInode(buffer[:n])
			if !ok {
				continue
			}
			if _, owned := result.owners[inode]; !owned {
				result.owners[inode] = pid
			}
			if !slices.Contains(result.entries[inode], exePath) {
				result.entries[inode] = append(result.entries[inode], exePath)
			}
		}
	}
	return result, nil
}

func isIgnorableProcError(err error) bool {
	return os.IsNotExist(err) || os.IsPermission(err)
}

func parseSocketInode(link []byte) (uint32, bool) {
	const socketPrefix = "socket:["
	if len(link) <= len(socketPrefix) || string(link[:len(socketPrefix)]) != socketPrefix || link[len(link)-1] != ']' {
		return 0, false
	}
	var inode uint64
	for _, char := range link[len(socketPrefix) : len(link)-1] {
		if char < '0' || char > '9' {
			return 0, false
		}
		inode = inode*10 + uint64(char-'0')
		if inode > uint64(^uint32(0)) {
			return 0, false
		}
	}
	return uint32(inode), true
}

func isPid(s string) bool {
	return strings.IndexFunc(s, func(r rune) bool {
		return !unicode.IsDigit(r)
	}) == -1
}
