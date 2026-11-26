package geomatch

import "syscall"

// Plan 9 reports filesystem syscall failures as strings.
type systemError = syscall.ErrorString
