<#
.SYNOPSIS
Uninstall bughunt while preserving files the installer did not create.

.DESCRIPTION
Only files recorded in .bughunt-install-manifest are removed. Extra files,
including engagement workspaces created inside the skill directory, are
preserved. If no manifest exists, uninstall refuses to guess.

.EXAMPLE
.\scripts\uninstall.ps1 -OpenCodeUser

.EXAMPLE
.\scripts\uninstall.ps1 -OpenCodeRepo C:\src\my-project

.EXAMPLE
.\scripts\uninstall.ps1 -CodexUser

.EXAMPLE
.\scripts\uninstall.ps1 -CodexRepo C:\src\my-project
#>
[CmdletBinding()]
param(
    [switch]$OpenCodeUser,
    [string]$OpenCodeRepo = "",
    [switch]$CodexUser,
    [string]$CodexRepo = "",
    [switch]$ClaudeUser,
    [string]$ClaudeRepo = "",
    [string]$Destination = ""
)

$ErrorActionPreference = "Stop"

function Fail-Uninstall {
    param([string]$Message)
    [Console]::Error.WriteLine("uninstall.ps1: error: $Message")
    exit 1
}

$selected = 0
if ($OpenCodeUser) { $selected++ }
if ($OpenCodeRepo -ne "") { $selected++ }
if ($CodexUser) { $selected++ }
if ($CodexRepo -ne "") { $selected++ }
if ($ClaudeUser) { $selected++ }
if ($ClaudeRepo -ne "") { $selected++ }
if ($Destination -ne "") { $selected++ }
if ($selected -gt 1) { Fail-Uninstall "choose exactly one target" }
if ($selected -eq 0) { $CodexUser = $true }

if ($OpenCodeUser) {
    $dest = Join-Path $HOME ".config\opencode\skills\bughunt"
}
elseif ($CodexUser) {
    $dest = Join-Path $HOME ".agents\skills\bughunt"
}
elseif ($ClaudeUser) {
    $dest = Join-Path $HOME ".claude\skills\bughunt"
}
elseif ($OpenCodeRepo -ne "" -or $CodexRepo -ne "" -or $ClaudeRepo -ne "") {
    $repoDir = if ($OpenCodeRepo -ne "") { $OpenCodeRepo } elseif ($CodexRepo -ne "") { $CodexRepo } else { $ClaudeRepo }
    if (-not (Test-Path -LiteralPath $repoDir -PathType Container)) {
        Fail-Uninstall "repository directory does not exist: $repoDir"
    }
    $repoDir = (Resolve-Path -LiteralPath $repoDir).Path
    if ($OpenCodeRepo -ne "") {
        $dest = Join-Path $repoDir ".opencode\skills\bughunt"
    }
    elseif ($CodexRepo -ne "") {
        $dest = Join-Path $repoDir ".agents\skills\bughunt"
    }
    else {
        $dest = Join-Path $repoDir ".claude\skills\bughunt"
    }
}
else {
    $dest = $Destination
}

if ([string]::IsNullOrWhiteSpace($dest)) { Fail-Uninstall "destination must not be empty" }
$destFull = [System.IO.Path]::GetFullPath($dest)
$destRoot = [System.IO.Path]::GetPathRoot($destFull).TrimEnd([char[]]@('\', '/'))
$dest = $destFull.TrimEnd([char[]]@('\', '/'))
if ([string]::IsNullOrWhiteSpace($dest) -or $dest -eq $destRoot) { Fail-Uninstall "destination must not be a filesystem root" }
$item = Get-Item -LiteralPath $dest -Force -ErrorAction SilentlyContinue
if ($null -eq $item) {
    Write-Output "bughunt is not installed at $dest"
    exit 1
}
if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
    Fail-Uninstall "destination is a symlink or reparse point; refusing to uninstall through it"
}
if (-not $item.PSIsContainer) {
    Fail-Uninstall "destination is not a directory: $dest"
}
$dest = $item.FullName.TrimEnd([char[]]@('\', '/'))
$manifestPath = Join-Path $dest ".bughunt-install-manifest"
if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) {
    Fail-Uninstall "no install manifest found at $manifestPath; refusing to delete files. Remove the directory manually after reviewing its contents."
}

$removed = 0
foreach ($line in (Get-Content -LiteralPath $manifestPath -Encoding UTF8)) {
    if ([string]::IsNullOrWhiteSpace($line) -or $line.StartsWith("#")) { continue }
    $relative = $line.Trim().Replace('\', '/')
    if ($relative.StartsWith("/") -or $relative -match '(^|/)\.\.(/|$)' -or $relative -notmatch '^[A-Za-z0-9._/-]+$') {
        continue
    }
    $candidate = Join-Path $dest ($relative.Replace('/', '\'))
    if (Test-Path -LiteralPath $candidate -PathType Leaf) {
        Remove-Item -LiteralPath $candidate -Force
        $removed++
    }
}

Remove-Item -LiteralPath $manifestPath -Force -ErrorAction SilentlyContinue

# Remove empty directories bottom-up; preserved files keep their parents.
Get-ChildItem -LiteralPath $dest -Recurse -Directory -Force -ErrorAction SilentlyContinue |
    Sort-Object { $_.FullName.Length } -Descending |
    ForEach-Object {
        if (@(Get-ChildItem -LiteralPath $_.FullName -Force -ErrorAction SilentlyContinue).Count -eq 0) {
            Remove-Item -LiteralPath $_.FullName -Force -ErrorAction SilentlyContinue
        }
    }

$preserved = 0
if (Test-Path -LiteralPath $dest -PathType Container) {
    $remaining = @(Get-ChildItem -LiteralPath $dest -Recurse -File -Force -ErrorAction SilentlyContinue)
    $preserved = $remaining.Count
    if ($preserved -eq 0) {
        Remove-Item -LiteralPath $dest -Force -ErrorAction SilentlyContinue
    }
}

Write-Output "Removed $removed installed file(s) from $dest"
if ($preserved -gt 0) {
    Write-Output "Preserved $preserved non-installed file(s) in $dest"
    Write-Output "Review and delete them manually if no longer needed."
}
else {
    Write-Output "Removed empty installation directory: $dest"
}
