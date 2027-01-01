<#
.SYNOPSIS
Install or update bughunt for OpenCode, Codex, Claude Code, or another compatible client.

.DESCRIPTION
Copies the skill from this repository into a client skill directory. No network
access is performed. An existing installation is only updated when -Update is
provided; files not shipped by bughunt are preserved.

.EXAMPLE
.\scripts\install.ps1 -OpenCodeUser

.EXAMPLE
.\scripts\install.ps1 -OpenCodeRepo C:\src\my-project

.EXAMPLE
.\scripts\install.ps1 -CodexUser

.EXAMPLE
.\scripts\install.ps1 -CodexRepo C:\src\my-project

.EXAMPLE
.\scripts\install.ps1 -OpenCodeUser -Update
#>
[CmdletBinding()]
param(
    [switch]$OpenCodeUser,
    [string]$OpenCodeRepo = "",
    [switch]$CodexUser,
    [string]$CodexRepo = "",
    [switch]$ClaudeUser,
    [string]$ClaudeRepo = "",
    [string]$Destination = "",
    [switch]$Update
)

$ErrorActionPreference = "Stop"

function Fail-Install {
    param([string]$Message)
    [Console]::Error.WriteLine("install.ps1: error: $Message")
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
if ($selected -gt 1) { Fail-Install "choose exactly one target" }
if ($selected -eq 0) { $CodexUser = $true }

$repoRoot = Split-Path -Parent $PSScriptRoot
$skillSrc = Join-Path $repoRoot ".agents\skills\bughunt"
if (-not (Test-Path -LiteralPath (Join-Path $skillSrc "SKILL.md") -PathType Leaf)) {
    Fail-Install "source skill not found at $skillSrc"
}
if (-not (Test-Path -LiteralPath (Join-Path $repoRoot "LICENSE") -PathType Leaf)) {
    Fail-Install "source LICENSE not found at $repoRoot\LICENSE"
}

if ($OpenCodeUser) {
    $dest = Join-Path $HOME ".config\opencode\skills\bughunt"
    $targetKind = "opencode"
}
elseif ($CodexUser) {
    $dest = Join-Path $HOME ".agents\skills\bughunt"
    $targetKind = "codex"
}
elseif ($ClaudeUser) {
    $dest = Join-Path $HOME ".claude\skills\bughunt"
    $targetKind = "claude"
}
elseif ($OpenCodeRepo -ne "" -or $CodexRepo -ne "" -or $ClaudeRepo -ne "") {
    $repoDir = if ($OpenCodeRepo -ne "") { $OpenCodeRepo } elseif ($CodexRepo -ne "") { $CodexRepo } else { $ClaudeRepo }
    if (-not (Test-Path -LiteralPath $repoDir -PathType Container)) {
        Fail-Install "repository directory does not exist: $repoDir"
    }
    $repoDir = (Resolve-Path -LiteralPath $repoDir).Path
    if ($OpenCodeRepo -ne "") {
        $dest = Join-Path $repoDir ".opencode\skills\bughunt"
        $targetKind = "opencode"
    }
    elseif ($CodexRepo -ne "") {
        $dest = Join-Path $repoDir ".agents\skills\bughunt"
        $targetKind = "codex"
    }
    else {
        $dest = Join-Path $repoDir ".claude\skills\bughunt"
        $targetKind = "claude"
    }
}
else {
    $dest = $Destination
    $targetKind = "generic"
}

if ([string]::IsNullOrWhiteSpace($dest)) { Fail-Install "destination must not be empty" }
$destFull = [System.IO.Path]::GetFullPath($dest)
$destRoot = [System.IO.Path]::GetPathRoot($destFull).TrimEnd([char[]]@('\', '/'))
$dest = $destFull.TrimEnd([char[]]@('\', '/'))
if ([string]::IsNullOrWhiteSpace($dest) -or $dest -eq $destRoot) { Fail-Install "destination must not be a filesystem root" }

$existingItem = Get-Item -LiteralPath $dest -Force -ErrorAction SilentlyContinue
if ($null -ne $existingItem) {
    if (($existingItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        Fail-Install "destination is a symlink or reparse point; refusing to install through it: $dest"
    }
    if (-not $existingItem.PSIsContainer) {
        Fail-Install "destination exists and is not a directory: $dest"
    }
    $dest = (Resolve-Path -LiteralPath $dest).Path
}

$skillSrcReal = (Resolve-Path -LiteralPath $skillSrc).Path.TrimEnd([char[]]@('\', '/'))
if ($dest -ieq $skillSrcReal) {
    Write-Output "bughunt is already in the source tree at $dest; no copy needed."
    exit 0
}

$destExists = Test-Path -LiteralPath $dest -PathType Container
if ($destExists -and -not $Update) {
    Fail-Install "existing installation found at $dest; rerun with -Update to refresh shipped files (extra files are preserved)"
}

function Find-Python {
    $candidates = @(
        @{ Exe = "python"; Prefix = @() },
        @{ Exe = "python3"; Prefix = @() },
        @{ Exe = "py"; Prefix = @("-3") }
    )
    foreach ($candidate in $candidates) {
        $command = Get-Command $candidate.Exe -ErrorAction SilentlyContinue
        if ($null -eq $command) { continue }
        try {
            $prefix = @($candidate.Prefix)
            & $command.Source @prefix -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)" 2>$null | Out-Null
            if ($LASTEXITCODE -eq 0) {
                return $candidate
            }
        }
        catch {
            continue
        }
    }
    return $null
}

$python = Find-Python
if ($null -eq $python) {
    Fail-Install "Python 3.11 or newer was not found; install Python and retry"
}
$env:PYTHONDONTWRITEBYTECODE = "1"

function Invoke-Python {
    param([string[]]$PythonArgs)
    $prefix = @($python.Prefix)
    # Send native output to the host so the function returns only the exit code.
    & $python.Exe @prefix @PythonArgs | Out-Host
    return $LASTEXITCODE
}

function Get-ManifestPathList {
    param([string]$Root)
    $prefixLength = $Root.TrimEnd([char[]]@('\', '/')).Length
    $items = Get-ChildItem -LiteralPath $Root -Recurse -File -Force |
        Where-Object { $_.Name -ne ".bughunt-install-manifest" } |
        ForEach-Object {
            $_.FullName.Substring($prefixLength).TrimStart([char[]]@('\', '/')).Replace('\', '/')
        } |
        Sort-Object
    return @($items)
}

function Copy-TreeFiltered {
    param([string]$Source, [string]$Target)
    $sourceFull = (Resolve-Path -LiteralPath $Source).Path
    New-Item -ItemType Directory -Force -Path $Target | Out-Null
    Get-ChildItem -LiteralPath $sourceFull -Recurse -File -Force | ForEach-Object {
        $relative = $_.FullName.Substring($sourceFull.Length).TrimStart([char[]]@('\', '/'))
        if ($relative -match '(^|[\\/])__pycache__([\\/]|$)' -or $_.Extension -eq ".pyc" -or $_.Name -eq ".DS_Store") {
            return
        }
        $targetFile = Join-Path $Target $relative
        New-Item -ItemType Directory -Force -Path (Split-Path -Parent $targetFile) | Out-Null
        Copy-Item -LiteralPath $_.FullName -Destination $targetFile -Force
    }
}

function Copy-TreeAll {
    param([string]$Source, [string]$Target)
    $sourceFull = (Resolve-Path -LiteralPath $Source).Path
    Get-ChildItem -LiteralPath $sourceFull -Recurse -File -Force | ForEach-Object {
        $relative = $_.FullName.Substring($sourceFull.Length).TrimStart([char[]]@('\', '/'))
        $targetFile = Join-Path $Target $relative
        New-Item -ItemType Directory -Force -Path (Split-Path -Parent $targetFile) | Out-Null
        Copy-Item -LiteralPath $_.FullName -Destination $targetFile -Force
    }
}

function Write-Manifest {
    param([string]$Root)
    $lines = New-Object System.Collections.Generic.List[string]
    $lines.Add("# bughunt install manifest v1")
    $lines.Add("# installed_at=" + [DateTime]::UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ"))
    $lines.Add("# source=" + $skillSrcReal)
    $lines.Add("# version=" + $script:version)
    foreach ($item in Get-ManifestPathList -Root $Root) { $lines.Add($item) }
    $manifestPath = Join-Path $Root ".bughunt-install-manifest"
    $encoding = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllLines($manifestPath, $lines.ToArray(), $encoding)
}

$version = "unknown"
$skillText = Get-Content -LiteralPath (Join-Path $skillSrc "SKILL.md") -Encoding UTF8
foreach ($line in $skillText) {
    if ($line -match '^  version:\s*"(.+)"\s*$') {
        $version = $Matches[1]
        break
    }
}

$parent = Split-Path -Parent $dest
if (-not (Test-Path -LiteralPath $parent -PathType Container)) {
    New-Item -ItemType Directory -Force -Path $parent | Out-Null
}
$parent = (Resolve-Path -LiteralPath $parent).Path
$dest = Join-Path $parent (Split-Path -Leaf $dest)

$stageRoot = Join-Path $parent (".bughunt.install." + [guid]::NewGuid().ToString("N"))
$stage = Join-Path $stageRoot "bughunt"
New-Item -ItemType Directory -Force -Path $stage | Out-Null

try {
    Copy-Item -LiteralPath (Join-Path $skillSrc "SKILL.md") -Destination (Join-Path $stage "SKILL.md") -Force
    Copy-Item -LiteralPath (Join-Path $repoRoot "LICENSE") -Destination (Join-Path $stage "LICENSE") -Force
    foreach ($directory in @("agents", "references", "scripts", "assets")) {
        Copy-TreeFiltered -Source (Join-Path $skillSrc $directory) -Target (Join-Path $stage $directory)
    }
    Write-Manifest -Root $stage
    $newList = @(Get-ManifestPathList -Root $stage)

    Write-Output "Validating staged skill ..."
    $validationExit = Invoke-Python -PythonArgs @((Join-Path $repoRoot "scripts\validate_repo.py"), "--installed", $stage)
    if ($validationExit -ne 0) {
        Fail-Install "staged skill failed validation; nothing was installed"
    }

    if (Test-Path -LiteralPath $dest -PathType Container) {
        Write-Output "Updating existing installation at $dest (preserving non-bughunt files) ..."
        $oldManifest = Join-Path $dest ".bughunt-install-manifest"
        if (Test-Path -LiteralPath $oldManifest -PathType Leaf) {
            $oldLines = Get-Content -LiteralPath $oldManifest -Encoding UTF8
            foreach ($line in $oldLines) {
                if ([string]::IsNullOrWhiteSpace($line) -or $line.StartsWith("#")) { continue }
                $relative = $line.Trim().Replace('\', '/')
                if ($relative.StartsWith("/") -or $relative -match '(^|/)\.\.(/|$)' -or $relative -notmatch '^[A-Za-z0-9._/-]+$') {
                    continue
                }
                if ($newList -notcontains $relative) {
                    $candidate = Join-Path $dest ($relative.Replace('/', '\'))
                    if (Test-Path -LiteralPath $candidate -PathType Leaf) {
                        Remove-Item -LiteralPath $candidate -Force
                    }
                }
            }
        }
        else {
            Write-Warning "No previous install manifest found; shipping files will be overwritten, other files preserved."
        }
        Copy-TreeAll -Source $stage -Target $dest
    }
    else {
        Move-Item -LiteralPath $stage -Destination $dest
    }
}
finally {
    if (Test-Path -LiteralPath $stageRoot) {
        Remove-Item -LiteralPath $stageRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}

$fileCount = @(Get-ManifestPathList -Root $dest).Count
Write-Output ""
Write-Output "Installed bughunt skill version $version ($fileCount shipped files) to:"
Write-Output "  $dest"
Write-Output ""
if ($targetKind -eq "opencode") {
    Write-Output "OpenCode activation: @bughunt in a prompt (or let OpenCode load it automatically)."
    Write-Output "OpenCode loads local skills live; run /reload if it does not appear."
}
elseif ($targetKind -eq "codex") {
    Write-Output 'Codex activation: $bughunt'
    Write-Output "Codex normally detects skill changes automatically; restart Codex if the skill does not appear."
}
elseif ($targetKind -eq "claude") {
    Write-Output "Claude Code activation: /bughunt"
    Write-Output "Restart Claude Code if the skill does not appear."
}
else {
    Write-Output "Activate the skill using your client's skill-name syntax plus bughunt."
    Write-Output "Reload or restart the client if the skill does not appear."
}
