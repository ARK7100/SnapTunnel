package main

// Opt-in saved remote relay.
//
// A remote relay (a VPS or an Azure VM) is set up with a mytunnel:// pairing
// link. So that link has to be pasted at most once, the user may tick
// "Remember this relay" when starting a tunnel; the relay address, token,
// certificate pin and public domain are then written to
//
//	<os.UserConfigDir()>/snaptunnel/saved-relay.json
//
// (directory 0700, file 0600, written atomically). When that file is absent,
// <os.UserConfigDir()>/mytunnel/saved-relay.json is read instead; Forget
// removes both. Nothing is ever written unless that box is ticked, and never
// for the managed local relay, whose token and certificate are random per run
// and live in memory only.
//
// The API exposes metadata only: GET /api/saved-relay never returns the token.

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

const (
	savedRelayEnv  = "SNAPTUNNEL_SAVED_RELAY_FILE" // full path of the file; used by tests and portable installs
	savedRelayFile = "saved-relay.json"
	configDirName  = "snaptunnel" // per-user config/log folder
	altDirName     = "mytunnel"   // fallback folder for a saved relay (read-only)
)

// savedRelayPathOverride, when set, replaces the default location (tests set it
// so they can never touch the real user config directory).
var savedRelayPathOverride string

// savedRelay is the on-disk record.
type savedRelay struct {
	RelayAddr    string `json:"relayAddr"`
	Token        string `json:"token"`
	CertFP       string `json:"certFP"`
	PublicDomain string `json:"publicDomain,omitempty"`
	PublicScheme string `json:"publicScheme,omitempty"`
}

// savedRelayMeta is what the API reveals: everything except the token itself.
type savedRelayMeta struct {
	Saved        bool   `json:"saved"`
	RelayAddr    string `json:"relayAddr,omitempty"`
	PublicDomain string `json:"publicDomain,omitempty"`
	PublicScheme string `json:"publicScheme,omitempty"`
	HasToken     bool   `json:"hasToken"`
	CertFPPrefix string `json:"certFPPrefix,omitempty"`
}

func (s *savedRelay) meta() savedRelayMeta {
	if s == nil {
		return savedRelayMeta{}
	}
	prefix := s.CertFP
	if len(prefix) > 12 {
		prefix = prefix[:12]
	}
	return savedRelayMeta{
		Saved: true, RelayAddr: s.RelayAddr, PublicDomain: s.PublicDomain, PublicScheme: s.PublicScheme,
		HasToken: s.Token != "", CertFPPrefix: prefix,
	}
}

// savedRelayPath resolves where the file lives: the test override, then the
// SNAPTUNNEL_SAVED_RELAY_FILE environment variable, then the per-user config dir.
func savedRelayPath() (string, error) {
	if savedRelayPathOverride != "" {
		return savedRelayPathOverride, nil
	}
	if p := strings.TrimSpace(os.Getenv(savedRelayEnv)); p != "" {
		return p, nil
	}
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("no user config directory: %w", err)
	}
	return filepath.Join(dir, configDirName, savedRelayFile), nil
}

// altSavedRelayPath is the fallback location, or "" when the location is
// overridden (tests, SNAPTUNNEL_SAVED_RELAY_FILE) or unknown.
func altSavedRelayPath() string {
	if savedRelayPathOverride != "" || strings.TrimSpace(os.Getenv(savedRelayEnv)) != "" {
		return ""
	}
	dir, err := os.UserConfigDir()
	if err != nil {
		return ""
	}
	return filepath.Join(dir, altDirName, savedRelayFile)
}

// loadSavedRelay reads the saved relay. A missing file is not an error: it
// returns (nil, nil). A corrupt or incomplete file is an error (the caller
// logs it and carries on without a saved relay; the file is left untouched).
func loadSavedRelay() (*savedRelay, error) {
	p, err := savedRelayPath()
	if err != nil {
		return nil, err
	}
	b, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		alt := altSavedRelayPath()
		if alt == "" {
			return nil, nil
		}
		if b, err = os.ReadFile(alt); errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		p = alt
	}
	if err != nil {
		return nil, err
	}
	var s savedRelay
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, fmt.Errorf("%s is not valid JSON: %w", filepath.Base(p), err)
	}
	hostport, _, err := normalizeRelayAddr(s.RelayAddr)
	if err != nil {
		return nil, fmt.Errorf("%s has no usable relayAddr", filepath.Base(p))
	}
	s.RelayAddr = hostport
	if s.CertFP != "" {
		if s.CertFP, err = normalizeFingerprint(s.CertFP); err != nil {
			return nil, fmt.Errorf("%s has an invalid certFP", filepath.Base(p))
		}
	}
	return &s, nil
}

// writeSavedRelay stores s atomically: a temp file in the same directory is
// written, flushed, restricted to 0600 and renamed over the target, so a crash
// can never leave a half-written file.
func writeSavedRelay(s savedRelay) error {
	p, err := savedRelayPath()
	if err != nil {
		return err
	}
	dir := filepath.Dir(p)
	if err := os.MkdirAll(dir, 0o700); err != nil { // a directory we create is private; an existing one is left alone
		return err
	}
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	var rnd [6]byte
	_, _ = rand.Read(rnd[:])
	tmp := filepath.Join(dir, "."+savedRelayFile+"."+hex.EncodeToString(rnd[:])+".tmp")
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	cleanup := func() { _ = os.Remove(tmp) }
	if _, err := f.Write(append(data, '\n')); err != nil {
		_ = f.Close()
		cleanup()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		cleanup()
		return err
	}
	if err := f.Close(); err != nil {
		cleanup()
		return err
	}
	if err := os.Chmod(tmp, 0o600); err != nil {
		cleanup()
		return err
	}
	if err := os.Rename(tmp, p); err != nil {
		cleanup()
		return err
	}
	return nil
}

// deleteSavedRelay removes the file; a missing file is fine (idempotent).
func deleteSavedRelay() error {
	p, err := savedRelayPath()
	if err != nil {
		return err
	}
	if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if alt := altSavedRelayPath(); alt != "" {
		if err := os.Remove(alt); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

// getSaved / setSaved guard the in-memory copy (what "one-click remote
// connect" uses; the token never leaves this process).
func (m *Manager) getSaved() *savedRelay {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.saved
}

func (m *Manager) setSaved(s *savedRelay) {
	m.mu.Lock()
	m.saved = s
	m.mu.Unlock()
}

// handleSavedRelay serves GET (metadata only) and DELETE (forget).
func (m *Manager) handleSavedRelay(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		writeJSON(w, http.StatusOK, m.getSaved().meta())
	case http.MethodDelete:
		if err := deleteSavedRelay(); err != nil {
			jsonError(w, http.StatusInternalServerError, "could not remove the saved relay: "+err.Error())
			return
		}
		m.setSaved(nil)
		writeJSON(w, http.StatusOK, savedRelayMeta{})
	default:
		w.Header().Set("Allow", "GET, HEAD, DELETE")
		jsonError(w, http.StatusMethodNotAllowed, "use GET or DELETE")
	}
}

// ptr returns a pointer to a copy of the metadata (Status.SavedRelay).
func (m savedRelayMeta) ptr() *savedRelayMeta { return &m }
