// Package web exposes the embedded Control Panel + Inspector UI.
//
// //go:embed patterns cannot contain "..", so cmd/client cannot embed
// ../../web/index.html directly. Embedding it here (next to the file) and
// importing this package from cmd/client is the standard-library way to do it.
package web

import _ "embed"

// Index is the single-page Control Panel + Live Traffic Inspector.
//
//go:embed index.html
var Index []byte
