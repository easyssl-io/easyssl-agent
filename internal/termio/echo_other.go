//go:build !linux

package termio

import "os"

// noEcho does nothing where the Agent does not run as a service: the secret is
// read as an ordinary line.
func noEcho(*os.File) func() { return func() {} }
