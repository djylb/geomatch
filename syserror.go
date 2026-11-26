//go:build !plan9

package geomatch

import "syscall"

// systemError is the immutable error value returned by filesystem syscalls.
type systemError = syscall.Errno
