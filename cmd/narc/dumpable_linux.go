package main

import (
	"fmt"

	"golang.org/x/sys/unix"
)

func restoreDumpability() error {
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("restoring dumpable process state after capability bootstrap: %w", err)
	}
	return nil
}
