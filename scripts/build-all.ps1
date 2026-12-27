[CmdletBinding()]
param(
    [string]$Target = "",
    [string]$Arch = "aarch64_cortex-a53",
    [string]$Version = "",
    [string]$NfqwsTarget = "",
    [string]$Linker = "",
    [string]$ApkTool = "",
    [switch]$SkipBuild
)

$ErrorActionPreference = "Stop"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
if (-not $Version) {
    $Version = (Get-Content -LiteralPath (Join-Path $RepoRoot "VERSION") -Raw).Trim()
}
switch -Regex ($Arch) {
    '^aarch64_(generic|cortex-a(53|72|76))$' {
        $ArchFamily = "aarch64"
        $expected = "aarch64-unknown-linux-musl"
        $native = "aarch64-linux-musl"
    }
    '^x86_64$' {
        $ArchFamily = "x86_64"
        $expected = "x86_64-unknown-linux-musl"
        $native = "x86_64-linux-musl"
    }
    '^arm_cortex-a7_neon-vfpv4$' {
        $ArchFamily = "armv7"
        $expected = "armv7-unknown-linux-musleabihf"
        $native = "arm-linux-musleabihf"
    }
    default { throw "Unsupported Arch: $Arch" }
}
if (-not $Target) { $Target = $expected }
if (-not $NfqwsTarget) { $NfqwsTarget = $native }
if ($Target -ne $expected -or $NfqwsTarget -ne $native) { throw "Target mismatch for $Arch" }
$distRoot = Join-Path $RepoRoot "dist"
$dist = Join-Path $distRoot $ArchFamily
if ($SkipBuild) {
    # Use isolated outputs for prebuilt binaries so a local test cannot replace release files.
    $distRoot = Join-Path $RepoRoot "target\packages\$Version"
    $dist = Join-Path $distRoot $Arch
    $null = New-Item -ItemType Directory -Path $dist -Force
    Copy-Item -LiteralPath (Join-Path $RepoRoot "target\$Target\release\shumd") -Destination $dist -Force
    [System.IO.File]::WriteAllText((Join-Path $dist "shumctl"), "#!/bin/sh`nexec /usr/bin/shumd ctl `"`$@`"`n", [System.Text.UTF8Encoding]::new($false))
    $assets = Join-Path $RepoRoot "target\native\$ArchFamily"
    Copy-Item -LiteralPath (Join-Path $assets "nfqws2") -Destination $dist -Force
} else {
    & (Join-Path $PSScriptRoot "build-rust.ps1") -Target $Target -ArchFamily $ArchFamily -Profile release -Linker $Linker -SkipHost
    if ($LASTEXITCODE -ne 0) { throw "Rust build failed" }
    python (Join-Path $PSScriptRoot "build-nfqws2.py") --target $NfqwsTarget --out-dir $dist
    if ($LASTEXITCODE -ne 0) { throw "nfqws2 build failed" }
    $assets = $dist
}

$stageRoot = Join-Path $RepoRoot ("target\staging\" + [guid]::NewGuid().ToString("N"))
$stage = Join-Path $stageRoot "shum"
$null = New-Item -ItemType Directory -Path $stage -Force
foreach ($dir in @("usr\bin", "usr\share\shum", "etc\config", "etc\init.d", "etc\hotplug.d\firewall", "etc\shum\lists")) {
    $null = New-Item -ItemType Directory -Path (Join-Path $stage $dir) -Force
}
Copy-Item -LiteralPath (Join-Path $dist "shumd") -Destination (Join-Path $stage "usr\bin\shumd") -Force
Copy-Item -LiteralPath (Join-Path $dist "shumctl") -Destination (Join-Path $stage "usr\bin\shumctl") -Force
Copy-Item -LiteralPath (Join-Path $dist "nfqws2") -Destination (Join-Path $stage "usr\bin\nfqws2") -Force
Copy-Item -LiteralPath (Join-Path $RepoRoot "openwrt\shum\files\shum-update") -Destination (Join-Path $stage "usr\bin\shum-update") -Force
Copy-Item -LiteralPath (Join-Path $RepoRoot "VERSION") -Destination (Join-Path $stage "usr\share\shum\VERSION") -Force
Copy-Item -LiteralPath (Join-Path $assets "lua") -Destination (Join-Path $stage "usr\share\shum\lua") -Recurse -Force
Copy-Item -LiteralPath (Join-Path $assets "bin") -Destination (Join-Path $stage "usr\share\shum\bin") -Recurse -Force
Copy-Item -LiteralPath (Join-Path $RepoRoot "openwrt\shum\files\shum.config") -Destination (Join-Path $stage "etc\config\shum") -Force
Copy-Item -LiteralPath (Join-Path $RepoRoot "openwrt\shum\files\shum.init") -Destination (Join-Path $stage "etc\init.d\shum") -Force
Copy-Item -LiteralPath (Join-Path $RepoRoot "openwrt\shum\files\90-shum") -Destination (Join-Path $stage "etc\hotplug.d\firewall\90-shum") -Force

$luciStage = Join-Path $stageRoot "luci-app-shum"
$null = New-Item -ItemType Directory -Path $luciStage -Force
foreach ($dir in @("www\luci-static\resources\view\shum", "usr\share\luci\menu.d", "usr\share\rpcd\acl.d", "usr\libexec\rpcd")) {
    $null = New-Item -ItemType Directory -Path (Join-Path $luciStage $dir) -Force
}
$luciRoot = Join-Path $RepoRoot "openwrt\luci-app-shum\root\usr"
Get-ChildItem -LiteralPath (Join-Path $RepoRoot "openwrt\luci-app-shum\htdocs\luci-static\resources\view\shum") -Filter "*.js" -File | Copy-Item -Destination (Join-Path $luciStage "www\luci-static\resources\view\shum") -Force
Copy-Item -LiteralPath (Join-Path $luciRoot "share\luci\menu.d\luci-app-shum.json") -Destination (Join-Path $luciStage "usr\share\luci\menu.d") -Force
Copy-Item -LiteralPath (Join-Path $luciRoot "share\rpcd\acl.d\luci-app-shum.json") -Destination (Join-Path $luciStage "usr\share\rpcd\acl.d") -Force
Copy-Item -LiteralPath (Join-Path $luciRoot "libexec\rpcd\luci.shum") -Destination (Join-Path $luciStage "usr\libexec\rpcd") -Force

$env:SOURCE_DATE_EPOCH = if ($env:SOURCE_DATE_EPOCH) { $env:SOURCE_DATE_EPOCH } else { "1700000000" }
$ipk = Join-Path $dist "shum-$Version-$Arch.ipk"
$luciIpk = Join-Path $dist "luci-app-shum-$Version-$Arch.ipk"
python (Join-Path $PSScriptRoot "pack-ipk.py") --root $stage --output $ipk --name shum --version $Version --arch $Arch --depends nftables --depends kmod-nft-queue --depends kmod-nft-nat
if ($LASTEXITCODE -ne 0) { throw "IPK packaging failed" }
python (Join-Path $PSScriptRoot "pack-ipk.py") --root $luciStage --output $luciIpk --name luci-app-shum --version $Version --arch all --description "LuCI control panel for Shum" --depends shum --depends luci-base --depends rpcd-mod-ucode --depends ucode
if ($LASTEXITCODE -ne 0) { throw "LuCI IPK packaging failed" }

$apkCommand = if ($ApkTool) { $ApkTool } else { (Get-Command apk -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty Source) }
$packages = @($ipk, $luciIpk)
$apkArgs = @()
if ($apkCommand) { $apkArgs = @("--apk-tool", $apkCommand) }
python (Join-Path $PSScriptRoot "pack-apk.py") --root $stage --output (Join-Path $dist "shum-$Version-$Arch.apk") --name shum --version $Version --arch $Arch --depends nftables --depends kmod-nft-queue --depends kmod-nft-nat @apkArgs
if ($LASTEXITCODE -ne 0) { throw "APK packaging failed" }
python (Join-Path $PSScriptRoot "pack-apk.py") --root $luciStage --output (Join-Path $dist "luci-app-shum-$Version-all.apk") --name luci-app-shum --version $Version --arch noarch --description "LuCI control panel for Shum" --depends shum --depends luci-base --depends rpcd-mod-ucode --depends ucode @apkArgs
if ($LASTEXITCODE -ne 0) { throw "LuCI APK packaging failed" }
$packages += @((Join-Path $dist "shum-$Version-$Arch.apk"), (Join-Path $dist "luci-app-shum-$Version-all.apk"))

Push-Location $RepoRoot
try {
    $hashes = @()
    foreach ($path in @($packages + @((Join-Path $dist "shumd"), (Join-Path $dist "shumctl"), (Join-Path $dist "nfqws2")))) {
        $hash = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
        $relative = $path.Substring($distRoot.Length).TrimStart('\', '/').Replace('\', '/')
        $hashes += "$hash  $relative"
    }
    if (-not $SkipBuild) {
        Set-Content -LiteralPath (Join-Path $distRoot "SHA256SUMS") -Value $hashes -Encoding ascii
    }
    Set-Content -LiteralPath (Join-Path $dist "SHA256SUMS") -Value ($hashes | ForEach-Object { $_ -replace "^([0-9a-f]{64})  [^/]+/", '$1  ' }) -Encoding ascii
} finally { Pop-Location }
Write-Host "Packages created in $dist"
