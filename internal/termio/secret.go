package termio

import (
	"bufio"
	"fmt"
	"os"
	"os/signal"
	"strings"
)

// ReadSecret reads one line from the terminal f without echoing it, so a
// secret typed or pasted at a prompt never shows on the screen or in the
// terminal's scrollback. Where echo cannot be turned off, f not being a
// terminal for instance, the line is read as ReadLine reads one. Ctrl+C turns
// echo back on before ending the process.
func ReadSecret(f *os.File) (string, error) {
	restore := noEcho(f)
	got := make(chan string, 1)
	failed := make(chan error, 1)
	interrupted := make(chan os.Signal, 1)
	signal.Notify(interrupted, os.Interrupt)
	defer signal.Stop(interrupted)
	go func() {
		line, err := bufio.NewReader(f).ReadString('\n')
		if err != nil && line == "" {
			failed <- err
			return
		}
		got <- line
	}()
	select {
	case line := <-got:
		restore()
		fmt.Fprintln(os.Stderr)
		return strings.TrimRight(line, "\r\n"), nil
	case err := <-failed:
		restore()
		return "", err
	case <-interrupted:
		restore()
		fmt.Fprintln(os.Stderr)
		dieOfInterrupt()
		return "", nil // not reached
	}
}
