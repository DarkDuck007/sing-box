package minervajail

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
)

func TestAWindowEndsByItself(t *testing.T) {
	file := filepath.Join(t.TempDir(), "windows")
	l := &windowList{path: file}
	user := func(profile, before string) string {
		l.checked = time.Time{}
		m := adapter.InboundContext{User: before}
		l.mark(&m, profile)
		return m.User
	}
	if got := user("codex", ""); got != "" {
		t.Errorf("no file: %q", got)
	}
	now := time.Now().Unix()
	if err := os.WriteFile(file, fmt.Appendf(nil, "codex %d\nclaude %d\nbroken\ncursor soon\n", now+2, now-1), 0o600); err != nil {
		t.Fatal(err)
	}
	for profile, want := range map[string]string{"codex": WindowUser, "claude": "", "cursor": "", "broken": "", "other": ""} {
		if got := user(profile, ""); got != want {
			t.Errorf("%s: %q, want %q", profile, got, want)
		}
	}
	if got := user("codex", BypassUser); got != BypassUser {
		t.Errorf("a program the user lets out: %q", got)
	}
	time.Sleep(2100 * time.Millisecond)
	if got := user("codex", ""); got != "" {
		t.Errorf("after its end: %q", got)
	}
	if got := (*windowList)(nil).open("codex"); got {
		t.Error("open without a list")
	}
}
