# Windows resources for the client

`snaptunnel-windows-amd64.exe` gets its icon, version info ("Snap Tunnel", 1.0.0, ARK7100) and an `asInvoker`
manifest from `cmd/client/rsrc_windows_amd64.syso`. The `_windows_amd64` suffix means `go build` links it only for
Windows/amd64; Linux, macOS and other Windows architectures are not affected.

| File | What it is |
| --- | --- |
| `../app.ico` | The Snap Tunnel logo at 16, 32, 48, 64 and 256 px, made from `docs/images/logo.png` |
| `winres.json` | What goes into the `.syso`: icon, manifest, version info |
| `../rsrc_windows_amd64.syso` | Generated from the two files above; committed so a plain `go build` picks it up |

After changing `app.ico` or `winres.json` (for example the version numbers for a new release), regenerate the `.syso`
from the repository root and commit it:

```sh
go install github.com/tc-hib/go-winres@v0.3.3
go-winres make --in cmd/client/winres/winres.json --out cmd/client/rsrc --arch amd64
```

The release workflow regenerates it the same way and fails if the committed file differs, then checks that the built
`.exe` carries the icon and version info.
