//go:build linux

package process

import (
	"context"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"

	"github.com/sagernet/sing-box/log"

	"github.com/stretchr/testify/require"
)

func dialLoopback(t *testing.T, listener net.Listener) (net.Conn, net.Conn) {
	client, err := net.Dial("tcp", listener.Addr().String())
	require.NoError(t, err)
	server, err := listener.Accept()
	require.NoError(t, err)
	t.Cleanup(func() {
		client.Close()
		server.Close()
	})
	return client, server
}

func lookupClient(t *testing.T, searcher Searcher, client net.Conn) []string {
	source := client.LocalAddr().(*net.TCPAddr).AddrPort()
	destination := client.RemoteAddr().(*net.TCPAddr).AddrPort()
	info, err := searcher.FindProcessInfo(context.Background(), "tcp", netip.AddrPortFrom(source.Addr().Unmap(), source.Port()), netip.AddrPortFrom(destination.Addr().Unmap(), destination.Port()))
	require.NoError(t, err)
	return info.ProcessPaths
}

func TestLinuxSearcherHotProcess(t *testing.T) {
	executable, err := os.Executable()
	require.NoError(t, err)
	executable, err = filepath.EvalSymlinks(executable)
	require.NoError(t, err)

	searcher, err := NewSearcher(Config{Logger: log.NewNOPFactory().Logger()})
	require.NoError(t, err)
	defer searcher.Close()
	linux := searcher.(*linuxSearcher)

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()

	client, _ := dialLoopback(t, listener)
	require.Contains(t, lookupClient(t, searcher, client), executable)
	require.True(t, slices.Contains(linux.hotProcesses, os.Getpid()), "owner must be remembered after a full scan")

	// A socket created after the cached full scan must be found through the hot process, not a rescan.
	linux.processPathCache.Purge()
	client, _ = dialLoopback(t, listener)
	require.Equal(t, []string{executable}, lookupClient(t, searcher, client))
	require.Equal(t, 0, linux.processPathCache.Len(), "hot hit must not trigger a full scan")

	// Concurrent lookups for new sockets all resolve.
	var wait sync.WaitGroup
	for range 16 {
		client, _ := dialLoopback(t, listener)
		wait.Add(1)
		go func() {
			defer wait.Done()
			require.Contains(t, lookupClient(t, searcher, client), executable)
		}()
	}
	wait.Wait()

	searcher.ResetCache()
	require.Empty(t, linux.hotProcesses)
	client, _ = dialLoopback(t, listener)
	require.Contains(t, lookupClient(t, searcher, client), executable)
}

func BenchmarkLinuxSearcherNewConnection(b *testing.B) {
	searcher, err := NewSearcher(Config{Logger: log.NewNOPFactory().Logger()})
	require.NoError(b, err)
	defer searcher.Close()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(b, err)
	defer listener.Close()
	for b.Loop() {
		client, err := net.Dial("tcp", listener.Addr().String())
		require.NoError(b, err)
		server, err := listener.Accept()
		require.NoError(b, err)
		source := client.LocalAddr().(*net.TCPAddr).AddrPort()
		destination := client.RemoteAddr().(*net.TCPAddr).AddrPort()
		_, err = searcher.FindProcessInfo(context.Background(), "tcp", source, destination)
		require.NoError(b, err)
		client.Close()
		server.Close()
	}
}
