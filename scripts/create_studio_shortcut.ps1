# Creates a desktop shortcut that opens evault Capture Studio without a console window.
param([string]$Folder = [Environment]::GetFolderPath("Desktop"))
$ErrorActionPreference = "Stop"

$repo = Split-Path $PSScriptRoot
$path = Join-Path $Folder "evault Capture Studio.lnk"
$shortcut = (New-Object -ComObject WScript.Shell).CreateShortcut($path)
$uvw = Get-Command uvw.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
if ($uvw) {
    $shortcut.TargetPath = $uvw.Source
    $shortcut.Arguments = "run --project `"$repo`" evault studio"
} else {
    $shortcut.TargetPath = Join-Path $repo ".venv\Scripts\pythonw.exe"
    $shortcut.Arguments = "-m evault studio"
    if (-not (Test-Path $shortcut.TargetPath)) { throw "Neither uvw nor .venv found. Run 'uv sync' in $repo first." }
}
$shortcut.WorkingDirectory = $repo
$shortcut.Save()
Write-Output "Created: $path"
