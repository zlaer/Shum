[CmdletBinding()]
param(
    [string]$Target = "aarch64-unknown-linux-musl",
    [ValidateSet("debug", "release")][string]$Profile = "release",
    [string]$Linker = ""
)

$ErrorActionPreference = "Stop"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$cargo = Get-Command cargo -ErrorAction Stop
$rustup = Get-Command rustup -ErrorAction SilentlyContinue
& $cargo.Source build --manifest-path (Join-Path $RepoRoot "Cargo.toml") --release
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
if ($rustup) {
    & rustup target add $Target
    if ($LASTEXITCODE -ne 0) { throw "rustup target add $Target failed" }
}

# Windows hosts have no aarch64 musl C toolchain, and ring/rustls need one for
# their assembly/C shims. Prefer cargo-zigbuild, which supplies zig as both the
# C compiler and the linker, and keep zig's caches inside the repository so the
# build does not depend on a writable %LOCALAPPDATA%\zig.
$useZigbuild = $false
if ($env:OS -eq "Windows_NT" -and $Target -like "*linux-musl") {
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

if ($Linker) { $env:CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER = $Linker }
$cargoArgs = @("build", "--manifest-path", (Join-Path $RepoRoot "Cargo.toml"), "--target", $Target)
if ($Profile -eq "release") { $cargoArgs += "--release" }
if ($useZigbuild) {
    $cargoArgs[0] = "zigbuild"
}
& $cargo.Source @cargoArgs
if ($LASTEXITCODE -ne 0) { throw "Cargo cross-build failed for $Target" }

$outDir = Join-Path $RepoRoot "dist\aarch64"
New-Item -ItemType Directory -Path $outDir -Force | Out-Null
$profileDir = if ($Profile -eq "release") { "release" } else { "debug" }
foreach ($name in @("shumd", "shumctl")) {
    $binary = Join-Path $RepoRoot "target\$Target\$profileDir\$name"
    if (-not (Test-Path -LiteralPath $binary)) { throw "Expected binary was not produced: $binary" }
    Copy-Item -LiteralPath $binary -Destination (Join-Path $outDir $name) -Force
}
Write-Host "Rust binaries copied to $outDir"
