package main

import (
	"fmt"

	"golang.org/x/sys/unix"
)

var setDumpable = func(val uintptr) error {
	return unix.Prctl(unix.PR_SET_DUMPABLE, val, 0, 0, 0)
}

func getDumpable() (int, error) {
	return unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0)
}

// disableDumpability explicitly marks the process non-dumpable
// (SUID_DUMP_DISABLE) so same-UID processes cannot ptrace a capability-bearing
// narc daemon or inspect core dumps containing sensitive state.
func disableDumpability() error {
	if err := setDumpable(0); err != nil {
		return fmt.Errorf("disabling dumpable process state: %w", err)
	}
	return nil
}
