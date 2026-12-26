package main

import (
	"context"
	"errors"
	"fmt"
	"html"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

// Target modes: what the tunnel forwards public traffic to.
const (
	targetPort   = "port"   // a service already listening on 127.0.0.1:<localPort>
	targetFolder = "folder" // Snap Tunnel serves a directory itself
	targetFile   = "file"   // Snap Tunnel serves exactly one file itself
)

// staticServer is the built-in file server behind "Folder" and "File" targets.
// It listens on an ephemeral loopback port, so it plugs into the exact same
// forwarding, inspector and /api/replay pipeline as any other local service,
// and is never reachable from the network except through the tunnel.
type staticServer struct {
	mode string
	path string // absolute path being served
	port int

	ln   net.Listener
	srv  *http.Server
	done chan struct{}
	once sync.Once
}

// startStaticServer validates the path and starts serving it on 127.0.0.1:0.
func startStaticServer(mode, p string, log *slog.Logger) (*staticServer, error) {
	h, abs, err := newStaticHandler(mode, p)
	if err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("cannot start the built-in file server: %w", err)
	}
	ss := &staticServer{
		mode: mode, path: abs, port: ln.Addr().(*net.TCPAddr).Port,
		ln:   ln,
		done: make(chan struct{}),
		srv: &http.Server{
			Handler:           h,
			ReadHeaderTimeout: 10 * time.Second,
			ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelDebug),
		},
	}
	go func() {
		defer close(ss.done)
		_ = ss.srv.Serve(ln)
	}()
	log.Info("built-in file server started", "mode", mode, "addr", ln.Addr().String())
	return ss, nil
}

// Close stops the server and waits for its goroutine. Safe to call twice and on nil.
func (s *staticServer) Close() {
	if s == nil {
		return
	}
	s.once.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := s.srv.Shutdown(ctx); err != nil {
			_ = s.srv.Close() // long-running downloads must not hold up Stop
		}
		<-s.done
	})
}

// newStaticHandler validates p for the given mode and returns the handler plus
// the absolute path it serves.
func newStaticHandler(mode, p string) (http.Handler, string, error) {
	p = strings.TrimSpace(p)
	if p == "" {
		return nil, "", &configError{"choose a " + mode + " to share (targetPath is empty)"}
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return nil, "", &configError{"invalid path: " + err.Error()}
	}
	fi, err := os.Stat(abs)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, "", &configError{"path does not exist: " + abs}
		}
		return nil, "", &configError{"cannot read path: " + err.Error()}
	}
	switch mode {
	case targetFolder:
		if !fi.IsDir() {
			return nil, "", &configError{"not a folder: " + abs}
		}
		real, err := filepath.EvalSymlinks(abs)
		if err != nil {
			return nil, "", &configError{"cannot read folder: " + err.Error()}
		}
		return &folderHandler{root: abs, realRoot: real}, abs, nil
	case targetFile:
		if !fi.Mode().IsRegular() {
			return nil, "", &configError{"not a file: " + abs}
		}
		return &fileHandler{file: abs, base: filepath.Base(abs)}, abs, nil
	}
	return nil, "", &configError{`targetMode must be "port", "folder" or "file"`}
}

// ------------------------------------------------------------------ handlers

// writeStaticError sends a small self-contained HTML error page.
func writeStaticError(w http.ResponseWriter, status int, detail string) {
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	title := fmt.Sprintf("%d %s", status, http.StatusText(status))
	fmt.Fprintf(w, "<!doctype html><meta charset=utf-8><title>%s</title>"+
		"<body style=\"font:16px/1.5 system-ui,sans-serif;max-width:32em;margin:15vh auto;padding:0 1em;color:#222\">"+
		"<h1 style=\"font-size:1.4em\">%s</h1><p>%s</p></body>", title, title, html.EscapeString(detail))
}

// serveRegular serves one regular file with the content type derived from its
// extension (then sniffed), range support and conditional requests.
//
// http.ServeFile would 301 any URL ending in "/index.html" to "./"; the request
// path is therefore replaced by a neutral one, the name that matters is the
// file argument.
func serveRegular(w http.ResponseWriter, r *http.Request, file string) {
	r2 := r.Clone(r.Context())
	u := *r.URL
	u.Path, u.RawPath = "/f", ""
	r2.URL = &u
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	http.ServeFile(w, r2, file)
}

func methodOK(w http.ResponseWriter, r *http.Request) bool {
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		return true
	}
	w.Header().Set("Allow", "GET, HEAD")
	writeStaticError(w, http.StatusMethodNotAllowed, "Only GET and HEAD are supported.")
	return false
}

// fileHandler serves exactly one file at "/" and "/<basename>".
type fileHandler struct{ file, base string }

func (h *fileHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !methodOK(w, r) {
		return
	}
	if p := r.URL.Path; p != "/" && p != "/"+h.base {
		writeStaticError(w, http.StatusNotFound, "Nothing is shared at this address.")
		return
	}
	fi, err := os.Stat(h.file)
	if err != nil || !fi.Mode().IsRegular() {
		writeStaticError(w, http.StatusNotFound, "The shared file is no longer available.")
		return
	}
	serveRegular(w, r, h.file)
}

// folderHandler serves the files below root. Directory listings are never
// produced: a directory answers with its index.html when it has one, and with a
// 403 page otherwise, so pointing the tunnel at e.g. the Desktop does not
// publish its table of contents. Traversal ("..", backslashes, drive letters,
// symlinks leading out of the folder) is refused, and so are dot-files and
// dot-folders (.git, .env, ...) except /.well-known.
type folderHandler struct{ root, realRoot string }

func (h *folderHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !methodOK(w, r) {
		return
	}
	raw := r.URL.Path
	if raw == "" || raw[0] != '/' || strings.ContainsAny(raw, "\x00\\") {
		writeStaticError(w, http.StatusBadRequest, "Invalid path.")
		return
	}
	for _, seg := range strings.Split(raw, "/") {
		switch {
		case seg == "..":
			writeStaticError(w, http.StatusForbidden, "Path traversal is not allowed.")
			return
		case runtime.GOOS == "windows" && strings.Contains(seg, ":"):
			writeStaticError(w, http.StatusForbidden, "Invalid path.")
			return
		case strings.HasPrefix(seg, ".") && seg != "" && seg != "." && seg != ".well-known":
			writeStaticError(w, http.StatusNotFound, "Not found.") // hidden files stay hidden
			return
		}
	}
	clean := path.Clean(raw) // "/" for "/", no trailing slash otherwise
	full := filepath.Join(h.root, filepath.FromSlash(clean))
	if rel, err := filepath.Rel(h.root, full); err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		writeStaticError(w, http.StatusForbidden, "Path traversal is not allowed.")
		return
	}
	real, err := filepath.EvalSymlinks(full)
	if err != nil {
		writeStaticError(w, http.StatusNotFound, "Not found.")
		return
	}
	if rel, err := filepath.Rel(h.realRoot, real); err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		writeStaticError(w, http.StatusForbidden, "This link points outside the shared folder.")
		return
	}
	fi, err := os.Stat(real)
	if err != nil {
		writeStaticError(w, http.StatusNotFound, "Not found.")
		return
	}
	if fi.IsDir() {
		idx := filepath.Join(real, "index.html")
		if ifi, err := os.Stat(idx); err != nil || !ifi.Mode().IsRegular() {
			writeStaticError(w, http.StatusForbidden, "Directory listing is disabled.")
			return
		}
		if !strings.HasSuffix(raw, "/") { // relative links inside the page need the slash
			target := raw + "/"
			if r.URL.RawQuery != "" {
				target += "?" + r.URL.RawQuery
			}
			http.Redirect(w, r, target, http.StatusMovedPermanently)
			return
		}
		serveRegular(w, r, idx)
		return
	}
	if !fi.Mode().IsRegular() {
		writeStaticError(w, http.StatusNotFound, "Not found.")
		return
	}
	if strings.HasSuffix(raw, "/") { // "/file.txt/" is not a thing
		writeStaticError(w, http.StatusNotFound, "Not found.")
		return
	}
	serveRegular(w, r, real)
}

// -------------------------------------------------------------- /api/browse

// browseResult is the JSON answer of GET /api/browse. Status is one of
//
//	ok          Path holds the chosen absolute path
//	cancelled   the user closed the dialog
//	unsupported no native dialog here (headless, no zenity/osascript, ...):
//	            the UI keeps the manual path input usable; Message says why
//	error       the dialog could not be shown; Message says why
type browseResult struct {
	Status  string `json:"status"`
	Path    string `json:"path,omitempty"`
	Message string `json:"message,omitempty"`
}

// browseDialog is replaced in tests. It must return a browseResult and never
// interpolate request data into anything it executes.
var browseDialog = nativeBrowse

var browseBusy sync.Mutex

func handleBrowse(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		jsonError(w, http.StatusMethodNotAllowed, "use GET")
		return
	}
	kind := r.URL.Query().Get("kind")
	if kind != "folder" && kind != "file" {
		jsonError(w, http.StatusBadRequest, `kind must be "folder" or "file"`)
		return
	}
	if !browseBusy.TryLock() {
		writeJSON(w, http.StatusConflict, browseResult{Status: "error", Message: "a file dialog is already open"})
		return
	}
	defer browseBusy.Unlock()

	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Minute)
	defer cancel()
	res := browseDialog(ctx, kind)
	if res.Status == "ok" {
		// Whatever produced the path (PowerShell, zenity, a test), only an
		// existing absolute path of the right kind leaves this function.
		fi, err := os.Stat(res.Path)
		switch {
		case !filepath.IsAbs(res.Path) || err != nil:
			res = browseResult{Status: "error", Message: "the dialog returned a path that does not exist"}
		case kind == "folder" && !fi.IsDir(), kind == "file" && !fi.Mode().IsRegular():
			res = browseResult{Status: "error", Message: "the dialog returned something that is not a " + kind}
		}
	}
	writeJSON(w, http.StatusOK, res)
}

// runDialogCommand runs a dialog helper, returns its trimmed stdout, and
// reports whether the context ended it. stderr is discarded.
func runDialogCommand(ctx context.Context, name string, args ...string) (out string, exit int, err error) {
	cmd := exec.CommandContext(ctx, name, args...)
	hideWindow(cmd)
	cmd.Stderr = io.Discard
	b, err := cmd.Output()
	out = strings.TrimSpace(strings.TrimPrefix(string(b), "\ufeff"))
	if err != nil {
		var ee interface{ ExitCode() int }
		if errors.As(err, &ee) {
			return out, ee.ExitCode(), err
		}
		return out, -1, err
	}
	return out, 0, nil
}
