//go:build !windows

package main

// attachParentConsole is a no-op outside Windows: stdout is always the terminal (or a pipe).
func attachParentConsole() {}

// showFatal is a no-op outside Windows: startup errors are printed and logged.
func showFatal(string) {}
