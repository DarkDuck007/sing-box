//go:build !linux && !windows

package minervajail

import (
	"net"
	"os"

	E "github.com/sagernet/sing/common/exceptions"
)

type credentials struct {
	pid int32
	uid uint32
}

var errUnsupported = E.New("minerva-jail is Linux only")

func listenPrivate(string) (*net.UnixListener, error)    { return nil, errUnsupported }
func peerCredentials(*net.UnixConn) (credentials, error) { return credentials{}, errUnsupported }
func readHello(*net.UnixConn, *hello) (int, int, error)  { return -1, -1, errUnsupported }
func closeFd(int) error                                  { return nil }
func openPidfd(int32) (*os.File, error)                  { return nil, errUnsupported }
func waitPidfd(*os.File) error                           { return errUnsupported }

func validateDescriptors(int, int, string) error { return errUnsupported }
