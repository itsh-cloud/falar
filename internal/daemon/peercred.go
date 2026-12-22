package daemon

import (
	"errors"
	"net"
)

// Cred is the process on the other end of a unix socket, as the kernel
// reports it. PID is 0 when the kernel does not tell it.
type Cred struct{ UID, PID int }

// PeerCred returns the process on the other end of a unix socket.
func PeerCred(c net.Conn) (Cred, error) {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return Cred{}, errors.New("daemon: not a unix socket")
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return Cred{}, err
	}
	var cred Cred
	var cerr error
	if err := raw.Control(func(fd uintptr) { cred, cerr = socketCred(int(fd)) }); err != nil {
		return Cred{}, err
	}
	return cred, cerr
}
