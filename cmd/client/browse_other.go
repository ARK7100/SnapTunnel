//go:build !windows

package main

import (
	"context"
	"os"
	"os/exec"
	"runtime"
)

// nativeBrowse tries the platform's own dialog helper when there is one
// (osascript on macOS, zenity on Linux) and otherwise tells the UI to keep the
// manual path box: headless machines and minimal installs are normal, not errors.
func nativeBrowse(ctx context.Context, kind string) browseResult {
	unsupported := func(why string) browseResult {
		return browseResult{Status: "unsupported", Message: why + "; type the path instead"}
	}
	switch runtime.GOOS {
	case "darwin":
		if _, err := exec.LookPath("osascript"); err != nil {
			return unsupported("osascript is not available")
		}
		script := `POSIX path of (choose file with prompt "Choose the file to share")`
		if kind == "folder" {
			script = `POSIX path of (choose folder with prompt "Choose the folder to share")`
		}
		out, _, err := runDialogCommand(ctx, "osascript", "-e", script)
		if err != nil || out == "" { // -128 = user cancelled
			return browseResult{Status: "cancelled"}
		}
		return browseResult{Status: "ok", Path: out}
	case "linux", "freebsd", "openbsd", "netbsd":
		if os.Getenv("DISPLAY") == "" && os.Getenv("WAYLAND_DISPLAY") == "" {
			return unsupported("no graphical session")
		}
		if _, err := exec.LookPath("zenity"); err != nil {
			return unsupported("zenity is not installed")
		}
		args := []string{"--file-selection", "--title=Choose what to share"}
		if kind == "folder" {
			args = append(args, "--directory")
		}
		out, code, err := runDialogCommand(ctx, "zenity", args...)
		switch {
		case err == nil && out != "":
			return browseResult{Status: "ok", Path: out}
		case code == 1 || err == nil: // zenity: 1 = cancel
			return browseResult{Status: "cancelled"}
		}
		return browseResult{Status: "error", Message: "zenity failed: " + err.Error()}
	}
	return unsupported("no file dialog on " + runtime.GOOS)
}
