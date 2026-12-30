// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/protocol/redirect"
)

func init() {
	registerPlatform = func(r *inbound.Registry) {
		redirect.RegisterRedirect(r)
		registerHostUDP(r)
	}
}
