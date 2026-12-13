package minervajail

import (
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"
)

// BypassUser is metadata.User for a program the user lets out, and for what it starts; rules match it as auth_user.
const BypassUser = "bypass"

var jailIDPattern = regexp.MustCompile(`^[a-z0-9-]{1,24}$`)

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
		if line = strings.TrimSuffix(line, "\r"); filepath.IsAbs(line) {
			set[programKey(line)] = true
		}
	}
	l.set, l.stamp, l.size = set, st.ModTime(), st.Size()
	return set
}

// programKey: Windows takes paths in any case.
func programKey(path string) string {
	if runtime.GOOS == "windows" {
		return strings.ToLower(path)
	}
	return path
}
