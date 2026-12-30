// SPDX-License-Identifier: GPL-3.0-or-later
package main

import "github.com/sagernet/sing-tun"

// Windows shows "<type> Tunnel" as the adapter's description: this program's name instead of the library's.
func init() { tun.TunnelType = "Minerva" }
