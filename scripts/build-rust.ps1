[CmdletBinding()]
param(
    [string]$Target = "aarch64-unknown-linux-musl",
    [string]$ArchFamily = "",
    [ValidateSet("debug", "release")][string]$Profile = "release",
    [string]$Linker = "",
    [switch]$SkipHost
)

$ErrorActionPreference = "Stop"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
if (-not $ArchFamily) {
    if ($Target -like "aarch64*") { $ArchFamily = "aarch64" }
    elseif ($Target -like "x86_64*") { $ArchFamily = "x86_64" }
    elseif ($Target -like "armv7*") { $ArchFamily = "armv7" }
    else { throw "Unsupported target: $Target" }
}
$cargo = Get-Command cargo -ErrorAction Stop
$rustup = Get-Command rustup -ErrorAction SilentlyContinue
if (-not $SkipHost) {
    & $cargo.Source build --manifest-path (Join-Path $RepoRoot "Cargo.toml") --release -p shumd --bins
    if ($LASTEXITCODE -ne 0) { throw "Native host build failed" }
    if ($env:OS -eq "Windows_NT") {
        $hostOut = Join-Path $RepoRoot "dist\host"
        New-Item -ItemType Directory -Path $hostOut -Force | Out-Null
        foreach ($name in @("shumd", "shumctl")) {
            $hostBinary = Join-Path $RepoRoot "target\release\$name.exe"
            if (-not (Test-Path -LiteralPath $hostBinary)) { throw "Expected host executable was not produced: $hostBinary" }
            Copy-Item -LiteralPath $hostBinary -Destination $hostOut -Force
        }
    }
}
if ($rustup) {
    & rustup target add $Target
    if ($LASTEXITCODE -ne 0) { throw "rustup target add $Target failed" }
}

# Windows hosts have no aarch64 musl C toolchain, and ring/rustls need one for
# their assembly/C shims. Prefer cargo-zigbuild, which supplies zig as both the
# C compiler and the linker, and keep zig's caches inside the repository so the
# build does not depend on a writable %LOCALAPPDATA%\zig.
$useZigbuild = $false
if ($env:OS -eq "Windows_NT" -and $Target -like "*linux-musl*") {
    $zigbuild = Get-Command cargo-zigbuild -ErrorAction SilentlyContinue
    $zig = Get-Command zig -ErrorAction SilentlyContinue
    if ($zigbuild -and $zig) {
        $useZigbuild = $true
        $env:ZIG_GLOBAL_CACHE_DIR = Join-Path $RepoRoot "target\zig-cache\global"
        $env:ZIG_LOCAL_CACHE_DIR = Join-Path $RepoRoot "target\zig-cache\local"
        New-Item -ItemType Directory -Force -Path $env:ZIG_GLOBAL_CACHE_DIR, $env:ZIG_LOCAL_CACHE_DIR | Out-Null
        Write-Host "Cross-building $Target with cargo-zigbuild (zig $(& $zig.Source version))"
    } else {
        Write-Warning "cargo-zigbuild/zig not found; falling back to cargo with the configured C linker"
    }
}

if ($Linker) { Set-Item "env:CARGO_TARGET_$($Target.ToUpperInvariant().Replace('-', '_'))_LINKER" $Linker }
$cargoArgs = @("build", "--manifest-path", (Join-Path $RepoRoot "Cargo.toml"), "--target", $Target, "-p", "shumd", "--bin", "shumd")
if ($Profile -eq "release") { $cargoArgs += "--release" }
if ($useZigbuild) {
    $cargoArgs[0] = "zigbuild"
}
& $cargo.Source @cargoArgs
if ($LASTEXITCODE -ne 0) { throw "Cargo cross-build failed for $Target" }

$outDir = Join-Path $RepoRoot "dist\$ArchFamily"
New-Item -ItemType Directory -Path $outDir -Force | Out-Null
$profileDir = if ($Profile -eq "release") { "release" } else { "debug" }
$binary = Join-Path $RepoRoot "target\$Target\$profileDir\shumd"
if (-not (Test-Path -LiteralPath $binary)) { throw "Expected binary was not produced: $binary" }
Copy-Item -LiteralPath $binary -Destination (Join-Path $outDir "shumd") -Force
[System.IO.File]::WriteAllText((Join-Path $outDir "shumctl"), "#!/bin/sh`nexec /usr/bin/shumd ctl `"`$@`"`n", [System.Text.UTF8Encoding]::new($false))
Write-Host "Multicall shumd + shumctl wrapper staged in $outDir"
