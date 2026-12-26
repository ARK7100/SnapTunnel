//go:build windows

package main

import "context"

// The scripts are fixed strings: nothing from a request is ever interpolated
// into them. The (never shown) TopMost owner form makes the dialog open in
// front of the browser instead of behind it. Output is UTF-8 without BOM so
// non-ASCII paths survive the pipe.
const psPrelude = `$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$owner = New-Object System.Windows.Forms.Form -Property @{ TopMost = $true }
`

const psPickFolder = psPrelude + `$d = New-Object System.Windows.Forms.FolderBrowserDialog
$d.Description = 'Choose the folder to share'
$d.ShowNewFolderButton = $false
if ($d.ShowDialog($owner) -eq [System.Windows.Forms.DialogResult]::OK) { [Console]::Out.Write($d.SelectedPath) }
`

const psPickFile = psPrelude + `$d = New-Object System.Windows.Forms.OpenFileDialog
$d.Title = 'Choose the file to share'
$d.CheckFileExists = $true
$d.Multiselect = $false
if ($d.ShowDialog($owner) -eq [System.Windows.Forms.DialogResult]::OK) { [Console]::Out.Write($d.FileName) }
`

// nativeBrowse shows the Windows folder / file dialog through PowerShell (STA
// is required by System.Windows.Forms). An empty result means the user cancelled.
func nativeBrowse(ctx context.Context, kind string) browseResult {
	script := psPickFolder
	if kind == "file" {
		script = psPickFile
	}
	out, _, err := runDialogCommand(ctx, "powershell.exe", "-STA", "-NoProfile", "-NonInteractive", "-Command", script)
	switch {
	case ctx.Err() != nil:
		return browseResult{Status: "cancelled"}
	case err != nil:
		return browseResult{Status: "error", Message: "could not open the Windows dialog (" + err.Error() + "); type the path instead"}
	case out == "":
		return browseResult{Status: "cancelled"}
	}
	return browseResult{Status: "ok", Path: out}
}
