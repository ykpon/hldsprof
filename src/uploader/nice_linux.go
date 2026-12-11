package main

import "syscall"

func init() {
	// Leave CPU time to the game when the host is under load.
	_ = syscall.Setpriority(syscall.PRIO_PROCESS, 0, 10)
}
