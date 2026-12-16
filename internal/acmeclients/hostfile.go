package acmeclients

import (
	"errors"
	"io"
	"os"
	"syscall"
)

// maxHostFile bounds what is read from a host file the Agent did not write. A
// certificate chain, or a certbot, cron or systemd file, is a few KB; the bound
// only has to stop an endless device such as /dev/zero.
const maxHostFile = 1 << 20

var (
	errNotRegular = errors.New("not a regular file")
	errTooLarge   = errors.New("file too large")
)

// readHostFile is the content of name when it is a regular file of at most
// maxHostFile bytes. These reads run before anything with a timeout (a
// Deployment's Plugin, a check-in's report), so nothing may block them: the
// open is non-blocking, which a FIFO with no writer would otherwise hang, and
// the type is checked on the descriptor opened, so a FIFO or device swapped in
// after an earlier check of the path is refused too.
func readHostFile(name string) ([]byte, error) {
	f, err := os.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, errNotRegular
	}
	data, err := io.ReadAll(io.LimitReader(f, maxHostFile+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxHostFile {
		return nil, errTooLarge
	}
	return data, nil
}
