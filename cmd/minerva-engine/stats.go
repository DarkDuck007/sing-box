// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/bufio"
	N "github.com/sagernet/sing/common/network"
)

// Live traffic for the connection monitor: with -stats, one JSON line a second on stdout (the log goes to stderr).
// Connections are counted per app, program, host and exit, which is what people look for; nothing is written to disk.

const statRows = 200 // most recently used first

type statKey struct{ Jail, Program, Host, Exit string }

type statRow struct {
	statKey
	open     atomic.Int32
	up, down atomic.Int64
	used     atomic.Int64 // unix milliseconds of the last open or close
}

type stats struct {
	access   sync.Mutex
	rows     map[statKey]*statRow
	goneUp   int64 // of rows no longer kept
	goneDown int64
}

func (s *stats) row(metadata adapter.InboundContext, outbound adapter.Outbound) *statRow {
	key := statKey{Jail: metadata.Inbound, Host: metadata.Destination.String()}
	if len(metadata.OutboundChain) > 0 {
		key.Exit = metadata.OutboundChain[len(metadata.OutboundChain)-1].Tag()
	} else if outbound != nil {
		key.Exit = outbound.Tag()
	}
	if p := metadata.ProcessInfo; p != nil && len(p.ProcessPaths) > 0 {
		key.Program = filepath.Base(p.ProcessPaths[0])
	}
	s.access.Lock()
	defer s.access.Unlock()
	r := s.rows[key]
	if r == nil {
		r = &statRow{statKey: key}
		s.rows[key] = r
	}
	r.open.Add(1)
	r.used.Store(time.Now().UnixMilli())
	return r
}

func (r *statRow) closed() {
	r.open.Add(-1)
	r.used.Store(time.Now().UnixMilli())
}

func (s *stats) RoutedConnection(_ context.Context, conn net.Conn, metadata adapter.InboundContext, _ adapter.Rule, outbound adapter.Outbound) net.Conn {
	r := s.row(metadata, outbound)
	return &statConn{ExtendedConn: bufio.NewInt64CounterConn(conn, []*atomic.Int64{&r.up}, []*atomic.Int64{&r.down}), row: r}
}

func (s *stats) RoutedPacketConnection(_ context.Context, conn N.PacketConn, metadata adapter.InboundContext, _ adapter.Rule, outbound adapter.Outbound) N.PacketConn {
	r := s.row(metadata, outbound)
	return &statPacketConn{PacketConn: bufio.NewInt64CounterPacketConn(conn, []*atomic.Int64{&r.up}, nil, []*atomic.Int64{&r.down}, nil), row: r}
}

func (s *stats) RoutedFlow(context.Context, adapter.InboundContext, adapter.Rule, adapter.Outbound) tun.FlowTracker {
	return nil // jails' flows always pass the stack as connections
}

type statConn struct {
	N.ExtendedConn
	row  *statRow
	once sync.Once
}

func (c *statConn) Close() error            { c.once.Do(c.row.closed); return c.ExtendedConn.Close() }
func (c *statConn) Upstream() any           { return c.ExtendedConn }
func (c *statConn) ReaderReplaceable() bool { return true }
func (c *statConn) WriterReplaceable() bool { return true }

type statPacketConn struct {
	N.PacketConn
	row  *statRow
	once sync.Once
}

func (c *statPacketConn) Close() error            { c.once.Do(c.row.closed); return c.PacketConn.Close() }
func (c *statPacketConn) Upstream() any           { return c.PacketConn }
func (c *statPacketConn) ReaderReplaceable() bool { return true }
func (c *statPacketConn) WriterReplaceable() bool { return true }

type statLine struct {
	Jail    string `json:"jail"`
	Program string `json:"program,omitempty"`
	Host    string `json:"host"`
	Exit    string `json:"exit"`
	Open    int32  `json:"open"`
	Up      int64  `json:"up"`
	Down    int64  `json:"down"`
	Used    int64  `json:"used"`
}

type statReport struct {
	Up   int64      `json:"up"`
	Down int64      `json:"down"`
	Rows []statLine `json:"rows"`
}

func (s *stats) report() statReport {
	s.access.Lock()
	defer s.access.Unlock()
	out := statReport{Up: s.goneUp, Down: s.goneDown, Rows: []statLine{}}
	for _, r := range s.rows {
		l := statLine{Jail: r.Jail, Program: r.Program, Host: r.Host, Exit: r.Exit, Open: r.open.Load(), Up: r.up.Load(), Down: r.down.Load(), Used: r.used.Load()}
		out.Up, out.Down = out.Up+l.Up, out.Down+l.Down
		out.Rows = append(out.Rows, l)
	}
	slices.SortFunc(out.Rows, func(a, b statLine) int {
		if (a.Open > 0) != (b.Open > 0) {
			if a.Open > 0 {
				return -1
			}
			return 1
		}
		return int(b.Used - a.Used)
	})
	if len(out.Rows) > statRows {
		for _, l := range out.Rows[statRows:] {
			if key := (statKey{l.Jail, l.Program, l.Host, l.Exit}); l.Open == 0 {
				s.goneUp, s.goneDown = s.goneUp+l.Up, s.goneDown+l.Down
				delete(s.rows, key)
			}
		}
		out.Rows = out.Rows[:statRows]
	}
	return out
}

func (s *stats) run(ctx context.Context) {
	enc := json.NewEncoder(os.Stdout)
	for tick := time.NewTicker(time.Second); ; {
		select {
		case <-ctx.Done():
			tick.Stop()
			return
		case <-tick.C:
			if enc.Encode(s.report()) != nil {
				return
			}
		}
	}
}
