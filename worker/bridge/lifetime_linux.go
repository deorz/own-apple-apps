//go:build linux

package main

import (
	"golang.org/x/sys/unix"
	"os"
	"runtime"
)

func bindLifetime() error {
	runtime.LockOSThread()
	parent := os.Getppid()
	if err := unix.Prctl(unix.PR_SET_PDEATHSIG, uintptr(unix.SIGKILL), 0, 0, 0); err != nil {
		return err
	}
	// PID 1 is the legitimate Uvicorn supervisor in the worker namespace.
	// Reject only a parent change during setup; PDEATHSIG still binds its life.
	if os.Getppid() != parent {
		os.Exit(1)
	}
	return nil
}
