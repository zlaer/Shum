[CmdletBinding()]
param(
    [switch]$UseLuaJIT,
    [string]$Target = "aarch64-linux-musl",
    [string]$OutDir = ""
)

$ErrorActionPreference = "Stop"

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
if ([string]::IsNullOrWhiteSpace($OutDir)) {
    $OutDir = Join-Path $RepoRoot "dist\aarch64"
}

$BuildRoot = Join-Path $RepoRoot "target\nfqws2-build"
$DlDir = Join-Path $BuildRoot "dl"
$SrcDir = Join-Path $BuildRoot "src"
$ObjDir = Join-Path $BuildRoot "obj\$Target"
$StageDir = Join-Path $BuildRoot "stage\$Target"
$StageInc = Join-Path $StageDir "include"
$StageLib = Join-Path $StageDir "lib"

foreach ($d in @($DlDir, $SrcDir, $ObjDir, $StageInc, (Join-Path $StageInc "sys"), $StageLib, $OutDir)) {
    New-Item -ItemType Directory -Path $d -Force | Out-Null
}

function Invoke-Checked {
    param(
        [string]$Exe,
        [string[]]$ArgList
    )
    & $Exe @ArgList
    if ($LASTEXITCODE -ne 0) {
        throw "Command failed (exit $LASTEXITCODE): $Exe $($ArgList -join ' ')"
    }
}

function Get-VerifiedTarball {
    param(
        [string]$Filename,
        [string]$Url,
        [string]$ExpectedSha256
    )
    $dest = Join-Path $DlDir $Filename
    $needDownload = $true
    if (Test-Path $dest) {
        $actual = (Get-FileHash -Path $dest -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actual -eq $ExpectedSha256.ToLowerInvariant()) {
            $needDownload = $false
        } else {
            Write-Warning "Cached $Filename SHA256 mismatch ($actual != $ExpectedSha256); re-downloading."
            Remove-Item -Force $dest
        }
    }
    if ($needDownload) {
        Write-Host "Downloading $Url -> $dest"
        if (Get-Command curl.exe -ErrorAction SilentlyContinue) {
            Invoke-Checked "curl.exe" @("-fsSL", "-L", "-o", $dest, $Url)
        } else {
            Invoke-WebRequest -Uri $Url -OutFile $dest -UseBasicParsing
        }
        $actual = (Get-FileHash -Path $dest -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actual -ne $ExpectedSha256.ToLowerInvariant()) {
            Remove-Item -Force $dest -ErrorAction SilentlyContinue
            throw "SHA256 verification failed for $Filename`: got $actual, expected $ExpectedSha256"
        }
    }
    return $dest
}

function Expand-TarballOnce {
    param(
        [string]$Tarball,
        [string]$ExpectedDirName
    )
    $targetDir = Join-Path $SrcDir $ExpectedDirName
    if (-not (Test-Path $targetDir)) {
        Write-Host "Extracting $Tarball"
        Invoke-Checked "tar.exe" @("-xf", $Tarball, "-C", $SrcDir)
        if (-not (Test-Path $targetDir)) {
            throw "Expected extracted directory not found: $targetDir"
        }
    }
    return $targetDir
}

function Compile-StaticLib {
    param(
        [string]$LibName,
        [string[]]$Sources,
        [string[]]$CFlags
    )
    $libOut = Join-Path $StageLib "lib$LibName.a"
    $libObjDir = Join-Path $ObjDir $LibName
    New-Item -ItemType Directory -Path $libObjDir -Force | Out-Null

    $objs = [System.Collections.Generic.List[string]]::new()
    foreach ($src in $Sources) {
        $base = [System.IO.Path]::GetFileNameWithoutExtension($src)
        $parentName = Split-Path (Split-Path $src -Parent) -Leaf
        $obj = Join-Path $libObjDir "${parentName}_${base}.o"
        $objs.Add($obj)
        if (-not (Test-Path $obj) -or ((Get-Item $src).LastWriteTimeUtc -gt (Get-Item $obj).LastWriteTimeUtc)) {
            $args = @("-target", $Target, "-Os", "-flto=thin", "-fno-unwind-tables", "-fno-asynchronous-unwind-tables", "-ffunction-sections", "-fdata-sections", "-c", $src, "-o", $obj) + $CFlags
            Invoke-Checked "zig" (@("cc") + $args)
        }
    }

    if (Test-Path $libOut) { Remove-Item -Force $libOut }
    Invoke-Checked "zig" (@("ar", "rcs", $libOut) + $objs.ToArray())
    return $libOut
}

# Locate zig lib_dir for BSD sys/queue.h
$zigEnvOut = (& zig env) -join "`n"
if ($LASTEXITCODE -ne 0) {
    throw "zig not found or 'zig env' failed"
}
if ($zigEnvOut -match '\.lib_dir\s*=\s*"([^"]+)"') {
    $zigLibDir = $Matches[1] -replace '\\\\', '\'
} else {
    throw "Could not parse .lib_dir from 'zig env'"
}
$zigQueueHeader = Join-Path $zigLibDir "libc\include\generic-glibc\sys\queue.h"
if (-not (Test-Path $zigQueueHeader)) {
    throw "Cannot locate zig generic-glibc sys/queue.h at $zigQueueHeader"
}

# Stage compatibility headers
Set-Content -Path (Join-Path $StageInc "config.h") -Value "#pragma once`n" -Encoding Ascii
Copy-Item -Path $zigQueueHeader -Destination (Join-Path $StageInc "sys\queue.h") -Force
Set-Content -Path (Join-Path $StageInc "sys\capability.h") -Value @"
#pragma once
#include <linux/capability.h>
int capget(cap_user_header_t hdrp, cap_user_data_t datap);
int capset(cap_user_header_t hdrp, const cap_user_data_t datap);
"@ -Encoding Ascii

# Download & extract verified upstream tarballs
$zlibTar = Get-VerifiedTarball "zlib-1.3.1.tar.gz" "https://zlib.net/fossils/zlib-1.3.1.tar.gz" "9a93b2b7dfdac77ceba5a558a580e74667dd6fede4585b91eefb60f03b72df23"
$mnlTar  = Get-VerifiedTarball "libmnl-1.0.5.tar.bz2" "https://www.netfilter.org/pub/libmnl/libmnl-1.0.5.tar.bz2" "274b9b919ef3152bfb3da3a13c950dd60d6e2bcd54230ffeca298d03b40d0525"
$nfnlTar = Get-VerifiedTarball "libnfnetlink-1.0.2.tar.bz2" "https://www.netfilter.org/pub/libnfnetlink/libnfnetlink-1.0.2.tar.bz2" "b064c7c3d426efb4786e60a8e6859b82ee2f2c5e49ffeea640cfe4fe33cbc376"
$nfqTar  = Get-VerifiedTarball "libnetfilter_queue-1.0.5.tar.bz2" "https://www.netfilter.org/pub/libnetfilter_queue/libnetfilter_queue-1.0.5.tar.bz2" "f9ff3c11305d6e03d81405957bdc11aea18e0d315c3e3f48da53a24ba251b9f5"

$zlibDir = Expand-TarballOnce $zlibTar "zlib-1.3.1"
$mnlDir  = Expand-TarballOnce $mnlTar "libmnl-1.0.5"
$nfnlDir = Expand-TarballOnce $nfnlTar "libnfnetlink-1.0.2"
$nfqDir  = Expand-TarballOnce $nfqTar "libnetfilter_queue-1.0.5"

# 1. zlib
$zlibSources = @(
    "adler32.c","compress.c","crc32.c","deflate.c","gzclose.c","gzlib.c",
    "gzread.c","gzwrite.c","infback.c","inffast.c","inflate.c","inftrees.c",
    "trees.c","uncompr.c","zutil.c"
) | ForEach-Object { Join-Path $zlibDir $_ }
$libZ = Compile-StaticLib "z" $zlibSources @("-DHAVE_UNISTD_H", "-D_LARGEFILE64_SOURCE=1", "-I$zlibDir")

# 2. libmnl
$mnlSources = @("attr.c","callback.c","nlmsg.c","socket.c") | ForEach-Object { Join-Path $mnlDir "src\$_" }
$libMnl = Compile-StaticLib "mnl" $mnlSources @("-I$StageInc", "-I$(Join-Path $mnlDir 'include')")

# 3. libnfnetlink
$nfnlSources = @("libnfnetlink.c","iftable.c","rtnl.c") | ForEach-Object { Join-Path $nfnlDir "src\$_" }
$libNfnl = Compile-StaticLib "nfnetlink" $nfnlSources @("-I$StageInc", "-I$(Join-Path $nfnlDir 'include')")

# 4. libnetfilter_queue
$nfqSources = @(
    "src\libnetfilter_queue.c","src\nlmsg.c",
    "src\extra\checksum.c","src\extra\ipv4.c","src\extra\ipv6.c",
    "src\extra\pktbuff.c","src\extra\tcp.c","src\extra\udp.c"
) | ForEach-Object { Join-Path $nfqDir $_ }
$libNfq = Compile-StaticLib "netfilter_queue" $nfqSources @(
    "-I$StageInc",
    "-I$(Join-Path $nfqDir 'include')",
    "-I$(Join-Path $nfqDir 'src')",
    "-I$(Join-Path $mnlDir 'include')",
    "-I$(Join-Path $nfnlDir 'include')"
)

# 5. Lua (PUC Lua 5.4.7 default, or optional LuaJIT 2.1)
$luaFlavor = if ($UseLuaJIT) { "luajit" } else { "lua54" }
$extraLuaInc = @()
$extraLuaDefs = @()
$extraLinkLibs = @()

if ($UseLuaJIT) {
    $ljTar = Get-VerifiedTarball "luajit2-2.1-20250826.tar.gz" "https://github.com/openresty/luajit2/archive/refs/tags/v2.1-20250826.tar.gz" "5a49743ad6ce4b7f19aac71b55a08052c1feb62750f051982082c12bf62f39c0"
    $ljDir = Expand-TarballOnce $ljTar "luajit2-2.1-20250826"
    $ljSrc = Join-Path $ljDir "src"
    $ljBuild = Join-Path $ObjDir "luajit-gen"
    New-Item -ItemType Directory -Path (Join-Path $ljBuild "host") -Force | Out-Null

    $minilua = Join-Path $ljBuild "minilua.exe"
    if (-not (Test-Path $minilua)) {
        Invoke-Checked "zig" @("cc", "-O2", (Join-Path $ljSrc "host\minilua.c"), "-o", $minilua)
    }
    $luajitH = Join-Path $ljBuild "luajit.h"
    Invoke-Checked $minilua @((Join-Path $ljSrc "host\genversion.lua"), (Join-Path $ljSrc "luajit_rolling.h"), (Join-Path $ljDir ".relver"), $luajitH)
    $archH = Join-Path $ljBuild "buildvm_arch.h"
    Invoke-Checked $minilua @((Join-Path $ljSrc "..\dynasm\dynasm.lua"), "-D", "ENDIAN_LE", "-D", "P64", "-D", "JIT", "-D", "DUALNUM", "-D", "FPU", "-D", "HFABI", "-D", "VER=80", "-o", $archH, (Join-Path $ljSrc "vm_arm64.dasc"))

    $buildvm = Join-Path $ljBuild "buildvm.exe"
    $buildvmSources = Get-ChildItem (Join-Path $ljSrc "host") -Filter "buildvm*.c" | Select-Object -ExpandProperty FullName
    Invoke-Checked "zig" (@("cc", "-O2", "-DLUAJIT_DISABLE_FFI", "-DLUAJIT_OS=LUAJIT_OS_LINUX", "-DLUAJIT_TARGET=LUAJIT_ARCH_ARM64", "-DLJ_ARCH_HASFPU=1", "-DLJ_ABI_SOFTFP=0", "-I$ljBuild", "-I$ljSrc", "-o", $buildvm) + $buildvmSources)

    $ljVmS = Join-Path $ljBuild "lj_vm.S"
    Invoke-Checked $buildvm @("-m", "elfasm", "-o", $ljVmS)
    Invoke-Checked $buildvm @("-m", "bcdef", "-o", (Join-Path $ljBuild "lj_bcdef.h"), (Join-Path $ljSrc "lib_base.c"), (Join-Path $ljSrc "lib_math.c"), (Join-Path $ljSrc "lib_bit.c"), (Join-Path $ljSrc "lib_string.c"), (Join-Path $ljSrc "lib_table.c"), (Join-Path $ljSrc "lib_io.c"), (Join-Path $ljSrc "lib_os.c"), (Join-Path $ljSrc "lib_package.c"), (Join-Path $ljSrc "lib_debug.c"), (Join-Path $ljSrc "lib_jit.c"), (Join-Path $ljSrc "lib_ffi.c"), (Join-Path $ljSrc "lib_buffer.c"))
    Invoke-Checked $buildvm @("-m", "ffdef", "-o", (Join-Path $ljBuild "lj_ffdef.h"), (Join-Path $ljSrc "lib_base.c"), (Join-Path $ljSrc "lib_math.c"), (Join-Path $ljSrc "lib_bit.c"), (Join-Path $ljSrc "lib_string.c"), (Join-Path $ljSrc "lib_table.c"), (Join-Path $ljSrc "lib_io.c"), (Join-Path $ljSrc "lib_os.c"), (Join-Path $ljSrc "lib_package.c"), (Join-Path $ljSrc "lib_debug.c"), (Join-Path $ljSrc "lib_jit.c"), (Join-Path $ljSrc "lib_ffi.c"), (Join-Path $ljSrc "lib_buffer.c"))
    Invoke-Checked $buildvm @("-m", "libdef", "-o", (Join-Path $ljBuild "lj_libdef.h"), (Join-Path $ljSrc "lib_base.c"), (Join-Path $ljSrc "lib_math.c"), (Join-Path $ljSrc "lib_bit.c"), (Join-Path $ljSrc "lib_string.c"), (Join-Path $ljSrc "lib_table.c"), (Join-Path $ljSrc "lib_io.c"), (Join-Path $ljSrc "lib_os.c"), (Join-Path $ljSrc "lib_package.c"), (Join-Path $ljSrc "lib_debug.c"), (Join-Path $ljSrc "lib_jit.c"), (Join-Path $ljSrc "lib_ffi.c"), (Join-Path $ljSrc "lib_buffer.c"))
    Invoke-Checked $buildvm @("-m", "recdef", "-o", (Join-Path $ljBuild "lj_recdef.h"), (Join-Path $ljSrc "lib_base.c"), (Join-Path $ljSrc "lib_math.c"), (Join-Path $ljSrc "lib_bit.c"), (Join-Path $ljSrc "lib_string.c"), (Join-Path $ljSrc "lib_table.c"), (Join-Path $ljSrc "lib_io.c"), (Join-Path $ljSrc "lib_os.c"), (Join-Path $ljSrc "lib_package.c"), (Join-Path $ljSrc "lib_debug.c"), (Join-Path $ljSrc "lib_jit.c"), (Join-Path $ljSrc "lib_ffi.c"), (Join-Path $ljSrc "lib_buffer.c"))
    Invoke-Checked $buildvm @("-m", "folddef", "-o", (Join-Path $ljBuild "lj_folddef.h"), (Join-Path $ljSrc "lj_opt_fold.c"))

    $libLua = Compile-StaticLib $luaFlavor @($ljVmS, (Join-Path $ljSrc "ljamalg.c"), (Join-Path $ljSrc "lj_str_hash.c")) @(
        "-DLUAJIT_DISABLE_FFI", "-I$ljBuild", "-I$ljSrc"
    )
    $extraLuaInc = @("-I$ljBuild", "-I$ljSrc")
    $extraLuaDefs = @("-DLUAJIT")
    $extraLinkLibs = @("-lunwind")
} else {
    $luaTar = Get-VerifiedTarball "lua-5.4.7.tar.gz" "https://www.lua.org/ftp/lua-5.4.7.tar.gz" "9fbf5e28ef86c69858f6d3d34eccc32e911c1a28b4120ff3e84aaa70cfbf1e30"
    $luaDir = Expand-TarballOnce $luaTar "lua-5.4.7"
    $luaSrc = Join-Path $luaDir "src"
    $luaSources = Get-ChildItem $luaSrc -Filter "*.c" |
        Where-Object { $_.Name -notin @("lua.c", "luac.c", "onelua.c") } |
        Select-Object -ExpandProperty FullName
    $libLua = Compile-StaticLib $luaFlavor $luaSources @("-DLUA_USE_POSIX", "-I$luaSrc")
    $extraLuaInc = @("-I$luaSrc")
}

# 6. Compile nfqws2
$nfq2Dir = Join-Path $RepoRoot "vendor\zapret2\nfq2"
$nfq2Sources = [System.Collections.Generic.List[string]]::new()
Get-ChildItem $nfq2Dir -Filter "*.c" | Where-Object { $_.Name -ne "win.c" } | ForEach-Object { $nfq2Sources.Add($_.FullName) }
Get-ChildItem (Join-Path $nfq2Dir "crypto") -Filter "*.c" | ForEach-Object { $nfq2Sources.Add($_.FullName) }

$nfq2ObjDir = Join-Path $ObjDir "nfq2-$luaFlavor"
New-Item -ItemType Directory -Path $nfq2ObjDir -Force | Out-Null

$nfq2CFlags = @(
    "-target", $Target,
    "-std=gnu99", "-Os", "-flto=thin", "-fno-unwind-tables", "-fno-asynchronous-unwind-tables", "-ffunction-sections", "-fdata-sections",
    "-Wno-date-time",
    "-DZAPRET_GH_VER=v1.0.8",
    "-DZAPRET_GH_HASH=33d0b9b",
    "-I$StageInc",
    "-I$nfq2Dir",
    "-I$zlibDir",
    "-I$(Join-Path $mnlDir 'include')",
    "-I$(Join-Path $nfnlDir 'include')",
    "-I$(Join-Path $nfqDir 'include')"
) + $extraLuaInc + $extraLuaDefs

$nfq2Objs = [System.Collections.Generic.List[string]]::new()
foreach ($src in $nfq2Sources) {
    $base = [System.IO.Path]::GetFileNameWithoutExtension($src)
    $parentName = Split-Path (Split-Path $src -Parent) -Leaf
    $obj = Join-Path $nfq2ObjDir "${parentName}_${base}.o"
    $nfq2Objs.Add($obj)
    if (-not (Test-Path $obj) -or ((Get-Item $src).LastWriteTimeUtc -gt (Get-Item $obj).LastWriteTimeUtc)) {
        Invoke-Checked "zig" (@("cc") + $nfq2CFlags + @("-c", $src, "-o", $obj))
    }
}

$outBin = Join-Path $OutDir "nfqws2"
$linkArgs = @("cc", "-target", $Target, "-static", "-s", "-flto=thin", "-Wl,--gc-sections") +
    $nfq2Objs.ToArray() +
    @($libLua, $libNfq, $libNfnl, $libMnl, $libZ, "-lm") +
    $extraLinkLibs +
    @("-o", $outBin)
Invoke-Checked "zig" $linkArgs

# 7. Stage Lua scripts and fake .bin assets into dist/aarch64/
$outLua = Join-Path $OutDir "lua"
$outBinDir = Join-Path $OutDir "bin"
New-Item -ItemType Directory -Path $outLua -Force | Out-Null
New-Item -ItemType Directory -Path $outBinDir -Force | Out-Null

foreach ($luaFile in @("zapret-lib.lua", "zapret-antidpi.lua", "zapret-auto.lua", "zapret-obfs.lua")) {
    Copy-Item -Path (Join-Path $RepoRoot "vendor\zapret2\lua\$luaFile") -Destination (Join-Path $outLua $luaFile) -Force
}
Copy-Item -Path (Join-Path $RepoRoot "lua\shum-extras.lua") -Destination (Join-Path $outLua "shum-extras.lua") -Force
Copy-Item -Path (Join-Path $RepoRoot "vendor\zapret-discord-youtube\bin\*.bin") -Destination $outBinDir -Force

# 8. Verify static AArch64 ELF64 header
$bytes = [System.IO.File]::ReadAllBytes($outBin)
if ($bytes.Length -lt 64) {
    throw "Output binary $outBin is unexpectedly small ($($bytes.Length) bytes)"
}
if ($bytes[0] -ne 0x7F -or $bytes[1] -ne 0x45 -or $bytes[2] -ne 0x4C -or $bytes[3] -ne 0x46) {
    throw "Output $outBin is not an ELF binary"
}
$eiClass = $bytes[4]      # 2 = ELF64
$eiData = $bytes[5]       # 1 = little-endian
$eType = [System.BitConverter]::ToUInt16($bytes, 16)    # 2 = ET_EXEC
$eMachine = [System.BitConverter]::ToUInt16($bytes, 18) # 0xB7 = EM_AARCH64
$ePhOff = [System.BitConverter]::ToUInt64($bytes, 32)
$ePhEntSize = [System.BitConverter]::ToUInt16($bytes, 54)
$ePhNum = [System.BitConverter]::ToUInt16($bytes, 56)

if ($eiClass -ne 2 -or $eiData -ne 1 -or $eType -ne 2 -or $eMachine -ne 0xB7) {
    throw ("Unexpected ELF header on {0}: class={1} data={2} type={3} machine=0x{4:X}" -f $outBin, $eiClass, $eiData, $eType, $eMachine)
}

$hasInterp = $false
$hasDynamic = $false
for ($i = 0; $i -lt $ePhNum; $i++) {
    $off = [int]($ePhOff + ($i * $ePhEntSize))
    $pType = [System.BitConverter]::ToUInt32($bytes, $off)
    if ($pType -eq 3) { $hasInterp = $true }
    if ($pType -eq 2) { $hasDynamic = $true }
}
if ($hasInterp -or $hasDynamic) {
    throw "Output $outBin is not statically linked (PT_INTERP=$hasInterp, PT_DYNAMIC=$hasDynamic)"
}

$binHash = (Get-FileHash -Path $outBin -Algorithm SHA256).Hash.ToLowerInvariant()
Write-Host ("Built static AArch64 ELF64 executable: {0} ({1} bytes, sha256={2})" -f $outBin, $bytes.Length, $binHash)
Write-Host ("Staged Lua files: {0}; bin files: {1}" -f (Get-ChildItem $outLua).Count, (Get-ChildItem $outBinDir).Count)
