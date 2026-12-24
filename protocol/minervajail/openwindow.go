package minervajail

import (
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
)

// WindowUser is metadata.User for an app that may reach any destination for a few minutes; rules match it as auth_user.
const WindowUser = "window"

// windowList says which profiles have a window now. The end is compared with the clock here, at each connection: nobody has
// to take a line out in time.
type windowList struct {
	path    string
	access  sync.Mutex
	checked time.Time
	stamp   time.Time
	size    int64
	until   map[string]int64
}

func (l *windowList) open(profile string) bool {
	if l == nil || l.path == "" {
		return false
	}
	l.access.Lock()
	defer l.access.Unlock()
	// An app that was just started connects at once: it must not wait for its window.
	if now := time.Now(); now.Sub(l.checked) >= 50*time.Millisecond {
		l.checked = now
		l.read()
	}
	return time.Now().Unix() < l.until[profile]
}

func (l *windowList) read() {
	st, err := os.Stat(l.path)
	if err != nil {
		l.until, l.stamp = nil, time.Time{}
		return
	}
	if st.ModTime().Equal(l.stamp) && st.Size() == l.size {
		return
	}
	content, err := os.ReadFile(l.path)
	if err != nil {
		l.until, l.stamp = nil, time.Time{}
		return
	}
	until := make(map[string]int64)
	for line := range strings.SplitSeq(string(content), "\n") {
		if profile, end, found := strings.Cut(strings.TrimSpace(line), " "); found {
			if at, err := strconv.ParseInt(end, 10, 64); err == nil {
				until[profile] = at
			}
		}
	}
	l.until, l.stamp, l.size = until, st.ModTime(), st.Size()
}

func (l *windowList) mark(metadata *adapter.InboundContext, profile string) {
	if metadata.User == "" && l.open(profile) {
		metadata.User = WindowUser
	}
}
