#requires -Version 5.1
# Build, check, lint, and test anomalyco/blood-p2p on Windows x64 with Blood 0.0.28.
# Compatible with Windows PowerShell 5.1 and PowerShell 7 (pure ASCII).
# Downloads and SHA-256-verifies the official blood-0.0.28-windows-x86_64.zip
# unless -BloodBin or -BloodZip is supplied. Keeps BLOOD_CACHE_DIR and the
# workspace store outside the checkout and never edits global PATH or registry.
[CmdletBinding()]
param(
    [string]$BloodBin = $env:BLOOD,
    [string]$BloodZip = '',
    [string]$ToolchainDir = '',
    [string]$CacheDir = '',
    [string]$OutDir = '',
    [string]$ClangBin = $env:BLOOD_CC,
    [switch]$SkipCheck,
    [switch]$SkipLint,
    [switch]$SkipTests,
    [switch]$SkipBuild,
    [switch]$Dev,
    [int]$TestTimeoutSec = 180
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Ensure TLS 1.2 is enabled on PowerShell 5.1 without disabling TLS 1.3.
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

$Root = [System.IO.Path]::GetFullPath((Split-Path -Parent $PSScriptRoot))
$WorkspaceFile = Join-Path $Root 'workspace.blood'
if (-not (Test-Path -LiteralPath $WorkspaceFile)) {
    throw "build-windows: workspace.blood not found under $Root"
}

function Read-BloodRev {
    param([string]$Path)
    $map = @{}
    foreach ($raw in [System.IO.File]::ReadAllLines($Path)) {
        $line = $raw.Trim()
        if ($line.Length -eq 0 -or $line.StartsWith('#')) { continue }
        $eq = $line.IndexOf('=')
        if ($eq -le 0) { continue }
        $k = $line.Substring(0, $eq).Trim()
        $v = $line.Substring($eq + 1).Trim()
        $map[$k] = $v
    }
    return $map
}

function Assert-OutsideCheckout {
    param([string]$Candidate, [string]$Label)
    $full = [System.IO.Path]::GetFullPath($Candidate).TrimEnd('\', '/')
    $rootNorm = $Root.TrimEnd('\', '/')
    $prefix = $rootNorm + [System.IO.Path]::DirectorySeparatorChar
    if ($full.Equals($rootNorm, [System.StringComparison]::OrdinalIgnoreCase) -or
        $full.StartsWith($prefix, [System.StringComparison]::OrdinalIgnoreCase)) {
        throw "build-windows: $Label must be outside the checkout ($full)"
    }
}

function Invoke-Native {
    param(
        [string]$Exe,
        [string[]]$Arguments,
        [string]$Label
    )
    $prev = $ErrorActionPreference
    $global:LASTEXITCODE = 0
    $out = @()
    try {
        $ErrorActionPreference = 'Continue'
        $out = @(& $Exe @Arguments 2>&1)
        $rc = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prev
    }
    foreach ($item in $out) {
        Write-Host ([string]$item)
    }
    if ($null -eq $rc -or $rc -ne 0) {
        throw "build-windows: $Label failed with exit code $rc"
    }
}

function Invoke-NativeCapture {
    param(
        [string]$Exe,
        [string[]]$Arguments,
        [string]$Label
    )
    $prev = $ErrorActionPreference
    $global:LASTEXITCODE = 0
    $out = @()
    try {
        $ErrorActionPreference = 'Continue'
        $out = @(& $Exe @Arguments 2>&1)
        $rc = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prev
    }
    if ($null -eq $rc -or $rc -ne 0) {
        foreach ($item in $out) { Write-Host ([string]$item) }
        throw "build-windows: $Label failed with exit code $rc"
    }
    return @($out | ForEach-Object { [string]$_ })
}

function Test-Sha256 {
    param([string]$FilePath, [string]$ExpectedHex)
    $actual = (Get-FileHash -LiteralPath $FilePath -Algorithm SHA256).Hash.ToLowerInvariant()
    $want = $ExpectedHex.Trim().ToLowerInvariant()
    if ($actual -ne $want) {
        throw "build-windows: SHA-256 mismatch for $FilePath (got $actual, expected $want)"
    }
}

function Find-BloodExe {
    param([string]$Dir)
    $binPath = Join-Path (Join-Path $Dir 'bin') 'blood.exe'
    if (Test-Path -LiteralPath $binPath) { return $binPath }
    $rootPath = Join-Path $Dir 'blood.exe'
    if (Test-Path -LiteralPath $rootPath) { return $rootPath }
    $found = Get-ChildItem -LiteralPath $Dir -Recurse -File -Filter 'blood.exe' | Select-Object -First 1
    if ($null -ne $found) { return $found.FullName }
    return ''
}

$RevPath = Join-Path (Join-Path $Root 'scripts') 'blood-rev'
$Rev = Read-BloodRev -Path $RevPath
$BloodRepo = $Rev['BLOOD_REPO']
$BloodTag = $Rev['BLOOD_TAG']
$BloodVer = $BloodTag.TrimStart('v')
$ExpectedZipSha = $Rev['TOOLCHAIN_WINDOWS_X86_64_SHA256']
if ([string]::IsNullOrWhiteSpace($BloodRepo) -or
    [string]::IsNullOrWhiteSpace($BloodTag) -or
    [string]::IsNullOrWhiteSpace($ExpectedZipSha)) {
    throw "build-windows: missing BLOOD_REPO, BLOOD_TAG, or TOOLCHAIN_WINDOWS_X86_64_SHA256 in scripts/blood-rev"
}

$TempBase = if (-not [string]::IsNullOrWhiteSpace($env:RUNNER_TEMP)) { $env:RUNNER_TEMP } else { [System.IO.Path]::GetTempPath() }
if ([string]::IsNullOrWhiteSpace($CacheDir)) {
    if (-not [string]::IsNullOrWhiteSpace($env:BLOOD_CACHE_DIR)) {
        $CacheDir = $env:BLOOD_CACHE_DIR
    } else {
        $CacheDir = Join-Path $TempBase 'blood-p2p-cache'
    }
}
$CacheDir = [System.IO.Path]::GetFullPath($CacheDir)
Assert-OutsideCheckout -Candidate $CacheDir -Label 'CacheDir (BLOOD_CACHE_DIR)'

if ([string]::IsNullOrWhiteSpace($ToolchainDir)) {
    $ToolchainDir = Join-Path (Join-Path $TempBase 'blood-toolchain') "$BloodTag-windows-x86_64"
}
$ToolchainDir = [System.IO.Path]::GetFullPath($ToolchainDir)

if ([string]::IsNullOrWhiteSpace($OutDir)) {
    $OutDir = Join-Path $Root '.build'
}
$OutDir = [System.IO.Path]::GetFullPath($OutDir)

# Locate Clang (LLVM 16+ with lld-link).
if ([string]::IsNullOrWhiteSpace($ClangBin)) {
    $cmd = Get-Command clang.exe -ErrorAction SilentlyContinue
    if ($null -ne $cmd) {
        $ClangBin = $cmd.Source
    } else {
        $defaultClang = 'C:\Program Files\LLVM\bin\clang.exe'
        if (Test-Path -LiteralPath $defaultClang) {
            $ClangBin = $defaultClang
        }
    }
}
if ([string]::IsNullOrWhiteSpace($ClangBin) -or -not (Test-Path -LiteralPath $ClangBin)) {
    throw 'build-windows: clang.exe not found; install LLVM 16+ or set BLOOD_CC / -ClangBin'
}
$ClangBin = [System.IO.Path]::GetFullPath($ClangBin)
$ClangDir = Split-Path -Parent $ClangBin
$env:BLOOD_CC = $ClangBin
$env:PATH = "$ClangDir;$env:PATH"

# Locate or install pinned Blood compiler.
if ([string]::IsNullOrWhiteSpace($BloodBin)) {
    $existing = ''
    if (Test-Path -LiteralPath $ToolchainDir) {
        $existing = Find-BloodExe -Dir $ToolchainDir
    }
    if (-not [string]::IsNullOrWhiteSpace($existing)) {
        $BloodBin = $existing
    } else {
        $zipName = "blood-$BloodVer-windows-x86_64.zip"
        $stage = Join-Path $TempBase ("blood-p2p-dl-" + [System.Guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Force -Path $stage | Out-Null
        try {
            $zipPath = ''
            if (-not [string]::IsNullOrWhiteSpace($BloodZip)) {
                if (-not (Test-Path -LiteralPath $BloodZip)) {
                    throw "build-windows: -BloodZip not found: $BloodZip"
                }
                $zipPath = [System.IO.Path]::GetFullPath($BloodZip)
            } else {
                $zipPath = Join-Path $stage $zipName
                $url = "https://github.com/$BloodRepo/releases/download/$BloodTag/$zipName"
                Write-Host "==> downloading $url"
                $prevProg = $ProgressPreference
                try {
                    $ProgressPreference = 'SilentlyContinue'
                    Invoke-WebRequest -Uri $url -OutFile $zipPath -UseBasicParsing
                } finally {
                    $ProgressPreference = $prevProg
                }
            }
            Write-Host "==> verifying SHA-256 of $zipName"
            Test-Sha256 -FilePath $zipPath -ExpectedHex $ExpectedZipSha

            $extractDir = Join-Path $stage 'extract'
            New-Item -ItemType Directory -Force -Path $extractDir | Out-Null
            Expand-Archive -LiteralPath $zipPath -DestinationPath $extractDir -Force

            if (Test-Path -LiteralPath $ToolchainDir) {
                Remove-Item -LiteralPath $ToolchainDir -Recurse -Force
            }
            $parentTc = Split-Path -Parent $ToolchainDir
            New-Item -ItemType Directory -Force -Path $parentTc | Out-Null
            Move-Item -LiteralPath $extractDir -Destination $ToolchainDir
        } finally {
            if (Test-Path -LiteralPath $stage) {
                Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue
            }
        }
        $BloodBin = Find-BloodExe -Dir $ToolchainDir
        if ([string]::IsNullOrWhiteSpace($BloodBin)) {
            throw "build-windows: blood.exe not found after extracting $zipName"
        }
    }
} else {
    if (-not (Test-Path -LiteralPath $BloodBin)) {
        throw "build-windows: -BloodBin not found: $BloodBin"
    }
    $BloodBin = [System.IO.Path]::GetFullPath($BloodBin)
}

$DbDir = Join-Path $CacheDir 'store'
$PkgCacheDir = Join-Path (Join-Path $CacheDir 'v1') 'pkgs'
New-Item -ItemType Directory -Force -Path $CacheDir | Out-Null
New-Item -ItemType Directory -Force -Path $PkgCacheDir | Out-Null
$env:BLOOD_CACHE_DIR = $CacheDir
$env:BLOOD_PKG_CACHE = $PkgCacheDir
$env:BLOOD_DEV_JIT = '0'
if ([string]::IsNullOrWhiteSpace($env:SOURCE_DATE_EPOCH)) {
    $env:SOURCE_DATE_EPOCH = '1700000000'
}

$verLines = @(Invoke-NativeCapture -Exe $BloodBin -Arguments @('--version') -Label 'blood --version')
$verFirst = $verLines | Select-Object -First 1
Write-Host "==> blood: $verFirst"

$clangLines = @(Invoke-NativeCapture -Exe $ClangBin -Arguments @('--version') -Label 'clang --version')
$clangFirst = $clangLines | Select-Object -First 1
Write-Host "==> clang: $clangFirst"

$AllPkgs = @(
    'pkg/p2p_core',
    'pkg/p2p_stun',
    'pkg/p2p_dtls',
    'pkg/p2p_sctp',
    'pkg/p2p_ice',
    'pkg/p2p_relay',
    'pkg/p2p_conn',
    'pkg/p2p_pair',
    'pkg/p2p_verify',
    'pkg/p2p_io',
    'pkg/p2p_endpoint',
    'pkg/p2p_probe',
    'pkg/p2p_ffi',
    'pkg/p2p_relay_srv'
)

Push-Location -LiteralPath $Root
try {
    Write-Host '==> pkg fetch'
    Invoke-Native -Exe $BloodBin -Arguments @('--no-color', 'pkg', 'fetch') -Label 'blood pkg fetch'

    if (-not $SkipCheck) {
        Write-Host '==> check --all-errors'
        Invoke-Native -Exe $BloodBin -Arguments @('--db', $DbDir, '--no-color', 'check', '--all-errors') -Label 'blood check'
    }

    if (-not $SkipLint) {
        Write-Host '==> lint (all 16 packages)'
        foreach ($p in ($AllPkgs + @('pkg/p2p_ffi_core', 'pkg/p2p_ffi_wasm'))) {
            Invoke-Native -Exe $BloodBin -Arguments @('--db', $DbDir, '--no-color', 'lint', $p) -Label "blood lint $p"
        }
    }

    if (-not $SkipTests) {
        Write-Host '==> test (native, scrubbed, uncached)'
        $prevScrub = $env:BLOOD_RT_SCRUB
        $prevNoCache = $env:BLOOD_RT_NOCACHE
        try {
            $env:BLOOD_RT_SCRUB = '1'
            $env:BLOOD_RT_NOCACHE = '1'
            foreach ($p in $AllPkgs) {
                Write-Host "--- $p ---"
                Invoke-Native -Exe $BloodBin -Arguments @(
                    '--db', $DbDir, '--no-color', 'test', '--engine', 'native',
                    '--timeout', ([string]$TestTimeoutSec), $p
                ) -Label "blood test $p"
            }
        } finally {
            $env:BLOOD_RT_SCRUB = $prevScrub
            $env:BLOOD_RT_NOCACHE = $prevNoCache
        }
    }

    if (-not $SkipBuild) {
        New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
        $profileFlag = if ($Dev) { '--dev' } else { '--release' }
        $peerOut = Join-Path $OutDir 'p2p-peer.exe'
        $probeOut = Join-Path $OutDir 'p2p-probe.exe'
        $relayOut = Join-Path $OutDir 'p2p-relay.exe'
        $dllOut = Join-Path $OutDir 'blood_p2p.dll'
        $hdrOut = Join-Path $OutDir 'blood_p2p.h'

        Write-Host "==> build p2p-peer.exe ($profileFlag)"
        Invoke-Native -Exe $BloodBin -Arguments @('--db', $DbDir, '--no-color', 'build', 'p2p_io.main', $profileFlag, '-o', $peerOut) -Label 'build p2p-peer.exe'

        Write-Host "==> build p2p-probe.exe ($profileFlag)"
        Invoke-Native -Exe $BloodBin -Arguments @('--db', $DbDir, '--no-color', 'build', 'p2p_probe.main', $profileFlag, '-o', $probeOut) -Label 'build p2p-probe.exe'

        Write-Host "==> build p2p-relay.exe ($profileFlag)"
        Invoke-Native -Exe $BloodBin -Arguments @('--db', $DbDir, '--no-color', 'build', 'p2p_relay_srv.main', $profileFlag, '-o', $relayOut) -Label 'build p2p-relay.exe'

        Write-Host "==> build blood_p2p.dll + blood_p2p.h ($profileFlag)"
        Invoke-Native -Exe $BloodBin -Arguments @('--db', $DbDir, '--no-color', 'build', 'p2p_ffi.main', '--emit', 'cdylib', $profileFlag, '--emit-header', $hdrOut, '-o', $dllOut) -Label 'build blood_p2p.dll'

        Write-Host "==> built artifacts in $OutDir"
        Get-ChildItem -LiteralPath $OutDir | Where-Object { $_.Name -in @('p2p-peer.exe', 'p2p-probe.exe', 'p2p-relay.exe', 'blood_p2p.dll', 'blood_p2p.lib', 'blood_p2p.h') } | ForEach-Object {
            Write-Host ("  {0} ({1} bytes)" -f $_.Name, $_.Length)
        }
    }
} finally {
    Pop-Location
}
