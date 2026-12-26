//go:build !windows

package main

import "os/exec"

// hideWindow is a no-op outside Windows: child processes have no window.
func hideWindow(cmd *exec.Cmd) {}
