//go:build windows

package main

import (
	"os/exec"
	"syscall"
)

// createNoWindow is CREATE_NO_WINDOW: the child console program runs without
// a console window.
const createNoWindow = 0x08000000

// hideWindow keeps a child console program (relay.exe) from popping up its
// own window next to Snap Tunnel.
func hideWindow(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow}
}
