//go:build !linux

package minervajail

import (
	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
)

type owners struct{}

func newOwners(int, string, string) *owners { return nil }
func (o *owners) close()                    {}

type programList struct{ path string }

func (j *jail) identify(*adapter.InboundContext, string, M.Socksaddr, M.Socksaddr) string { return "" }
