package daemon

import (
	"os"
	"sync"
)

// maxLogSize is the size at which daemon.log is moved to daemon.log.1,
// replacing the previous one.
const maxLogSize = 10 << 20

// rotatingLog appends to a log file with mode 0600 and keeps it and one
// previous file under limit bytes each.
type rotatingLog struct {
	path     string
	limit    int64
	openFile func(string) (*os.File, error)

	mu   sync.Mutex
	f    *os.File
	size int64
}

func openRotatingLog(path string, limit int64) (*rotatingLog, error) {
	l := &rotatingLog{path: path, limit: limit, openFile: openLogFile}
	if err := l.open(); err != nil {
		return nil, err
	}
	return l, nil
}

func openLogFile(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
}

func (l *rotatingLog) open() error {
	f, err := l.openFile(l.path)
	if err != nil {
		return err
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return err
	}
	l.f, l.size = f, fi.Size()
	return nil
}

// Write appends p, first moving a file that p would take past the limit
// to path.1. While no file is open, as after a failed rotation, p is
// dropped: logging stops rather than grow a file past the limit, and
// resumes with the next write whose open succeeds.
func (l *rotatingLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil && l.open() != nil {
		return len(p), nil
	}
	if l.size > 0 && l.size+int64(len(p)) > l.limit {
		l.rotate()
		if l.f == nil {
			return len(p), nil
		}
	}
	n, err := l.f.Write(p)
	l.size += int64(n)
	return n, err
}

// rotate closes the current file, moves it to path.1 and opens a new one;
// on a failure no file is left open.
func (l *rotatingLog) rotate() {
	_ = l.f.Close()
	l.f = nil
	if os.Rename(l.path, l.path+".1") == nil {
		_ = l.open()
	}
}

func (l *rotatingLog) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return nil
	}
	return l.f.Close()
}
