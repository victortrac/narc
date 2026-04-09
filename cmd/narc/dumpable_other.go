//go:build !linux

package main

func restoreDumpability() error {
	return nil
}
