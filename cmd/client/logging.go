package main

// Logging for a program that usually runs without a console window: the
// Windows release is built with -H=windowsgui, so stdout/stderr are often not
// attached. Logs therefore always go to a file as well:
//
//	<os.UserCacheDir()>/snaptunnel/snaptunnel.log   (%LocalAppData% on Windows)
//
// The file is user-only (0600) and rotated once it passes logMaxBytes (one
// previous copy is kept as snaptunnel.log.1). Tokens are never logged.

import (
	"io"
	"os"
	"path/filepath"
	"sync"
)

const (
	logFileName = "snaptunnel.log"
	logMaxBytes = 2 << 20 // 2 MiB
	logEnv      = "SNAPTUNNEL_LOG_FILE"
)

// logFilePath is where the log file goes: $SNAPTUNNEL_LOG_FILE, else the
// per-user cache directory.
func logFilePath() (string, error) {
	if p := os.Getenv(logEnv); p != "" {
		return p, nil
	}
	dir, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, configDirName, logFileName), nil
}

// openLogFile opens (creating or rotating as needed) the log file for appending.
func openLogFile() (*os.File, string, error) {
	p, err := logFilePath()
	if err != nil {
		return nil, "", err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return nil, p, err
	}
	if fi, err := os.Stat(p); err == nil && fi.Size() > logMaxBytes {
		_ = os.Remove(p + ".1")
		_ = os.Rename(p, p+".1")
	}
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	return f, p, err
}

// stdoutUsable reports whether writing to os.Stdout can work (false in a
// windowless program started from Explorer).
func stdoutUsable() bool {
	if os.Stdout == nil {
		return false
	}
	_, err := os.Stdout.Stat()
	return err == nil
}

// teeWriter writes to every target and ignores the ones that fail, so a
// vanished console never stops the log file (unlike io.MultiWriter).
type teeWriter struct {
	mu      sync.Mutex
	targets []io.Writer
}

func (t *teeWriter) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, w := range t.targets {
		_, _ = w.Write(p)
	}
	return len(p), nil
}

// setupOutput decides where output goes: the console when there is one
// (attaching to the parent console on Windows when started from a terminal),
// plus the log file. out is for logs (stdout), errOut for usage and startup
// errors (stderr); both also reach the file. logPath is the file's path, with
// the reason in fileErr if it could not be opened.
func setupOutput() (out, errOut io.Writer, logPath string, fileErr error, closeFn func()) {
	if !stdoutUsable() {
		attachParentConsole() // no-op outside Windows, or when not started from a terminal
	}
	stdout, stderr := &teeWriter{}, &teeWriter{}
	if stdoutUsable() {
		stdout.targets = append(stdout.targets, os.Stdout)
	}
	if fi, err := os.Stderr.Stat(); err == nil && fi != nil {
		stderr.targets = append(stderr.targets, os.Stderr)
	}
	f, p, err := openLogFile()
	closeFn = func() {}
	if err == nil {
		stdout.targets = append(stdout.targets, f)
		stderr.targets = append(stderr.targets, f)
		closeFn = func() { _ = f.Close() }
	}
	return stdout, stderr, p, err, closeFn
}
