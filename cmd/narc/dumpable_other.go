//go:build !linux

package main

var setDumpable = func(uintptr) error {
	return nil
}

func getDumpable() (int, error) {
	return 0, nil
}

func disableDumpability() error {
	return setDumpable(0)
}
