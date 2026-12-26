//go:build windows

package main

import (
	"os"
	"syscall"
	"unsafe"
)

// attachParentConsole reconnects stdout/stderr to the terminal that started
// us. The Windows release is a GUI-subsystem program (-H=windowsgui, so no
// console window pops up from Explorer); without this, `snaptunnel -help` or
// an invalid flag typed in a terminal would print nothing.
func attachParentConsole() {
	const attachParentProcess = ^uint32(0) // ATTACH_PARENT_PROCESS
	proc := syscall.NewLazyDLL("kernel32.dll").NewProc("AttachConsole")
	if proc.Find() != nil {
		return
	}
	if r, _, _ := proc.Call(uintptr(attachParentProcess)); r == 0 {
		return // started from Explorer / a shortcut: there is no console to attach to
	}
	if f, err := os.OpenFile("CONOUT$", os.O_WRONLY, 0); err == nil {
		os.Stdout, os.Stderr = f, f
	}
}

// showFatal shows a startup error in a message box when there is no console
// to print it to (the windowless release started from Explorer or a link).
func showFatal(msg string) {
	if stdoutUsable() {
		return
	}
	const mbIconError = 0x10
	title, _ := syscall.UTF16PtrFromString("Snap Tunnel")
	text, _ := syscall.UTF16PtrFromString(msg)
	proc := syscall.NewLazyDLL("user32.dll").NewProc("MessageBoxW")
	if proc.Find() == nil {
		_, _, _ = proc.Call(0, uintptr(unsafe.Pointer(text)), uintptr(unsafe.Pointer(title)), mbIconError)
	}
}
