param(
    [Parameter(Position = 0)]
    [ValidateSet('check', 'build', 'release', 'run', 'test', 'smoke', 'package', 'clean')]
    [string]$Action = 'build',
    [string[]]$ExtraArgs = @()
)

$ErrorActionPreference = 'Stop'
$ProjectRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$BuildDir = Join-Path $ProjectRoot '.build'
$DistDir = Join-Path $ProjectRoot 'dist'
$ZipName = '2024080903010_徐海洋_ForensicTool.zip'
$ZipPath = Join-Path $ProjectRoot $ZipName

$rawSlot = [Environment]::GetEnvironmentVariable('SEA_TOOL_BUILD_SLOT', 'Process')
$BuildSlot = if ([string]::IsNullOrWhiteSpace($rawSlot)) {
    ''
} else {
    $sanitized = [regex]::Replace($rawSlot.Trim(), '[^A-Za-z0-9_-]', '_')
    if ([string]::IsNullOrEmpty($sanitized)) { 'default' } else { $sanitized }
}

if ($Action -eq 'clean') {
    if ($BuildSlot -ne '') {
        $slotDir = Join-Path $BuildDir ("slot-$BuildSlot")
        if (Test-Path -LiteralPath $slotDir) { Remove-Item -LiteralPath $slotDir -Recurse -Force }
        Write-Host "Cleaned build slot artifacts: $slotDir"
        return
    }
    if (Test-Path -LiteralPath $BuildDir) { Remove-Item -LiteralPath $BuildDir -Recurse -Force }
    if (Test-Path -LiteralPath $DistDir) { Remove-Item -LiteralPath $DistDir -Recurse -Force }
    if (Test-Path -LiteralPath (Join-Path $ProjectRoot 'target')) {
        Remove-Item -LiteralPath (Join-Path $ProjectRoot 'target') -Recurse -Force
    }
    Write-Host 'Cleaned build artifacts.'
    return
}

function Invoke-WithBuildEnv {
    param([Parameter(Mandatory)][scriptblock]$Body)

    $hasMsvc = [bool](Get-Command cl.exe -ErrorAction SilentlyContinue)
    $hasMingw = Test-Path -LiteralPath 'C:\mingw64\bin\x86_64-w64-mingw32-gcc.exe'

    if ($hasMsvc -and -not $hasMingw) {
        Push-Location $ProjectRoot
        try {
            & $Body $ProjectRoot (Join-Path $ProjectRoot 'target')
        } finally {
            Pop-Location
        }
        return
    }

    if (-not $hasMingw) {
        throw 'Neither MSVC cl.exe nor C:\mingw64\bin\x86_64-w64-mingw32-gcc.exe was found.'
    }

    $slotHostDir = if ($BuildSlot -ne '') {
        Join-Path $BuildDir ("slot-$BuildSlot")
    } else {
        $BuildDir
    }
    New-Item -ItemType Directory -Path $slotHostDir -Force | Out-Null

    $alias = $null
    $candidates = @('R', 'Q', 'S', 'T', 'U', 'V', 'W', 'X', 'Y', 'Z', 'O', 'P', 'N', 'M')
    $usedDrives = [Environment]::GetLogicalDrives()
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        foreach ($drive in $candidates) {
            if ($usedDrives -contains ($drive + ':\')) { continue }
            $tryAlias = $drive + ':'
            & subst.exe $tryAlias $ProjectRoot 2>$null | Out-Null
            if ($LASTEXITCODE -eq 0) {
                $alias = $tryAlias
                break
            }
        }
    } finally {
        $ErrorActionPreference = $prevEap
    }
    if (-not $alias) {
        throw 'No free drive letter available for temporary subst mapping.'
    }

    $saved = @{}
    $vars = @(
        'PATH',
        'CARGO_TARGET_DIR',
        'RUSTUP_TOOLCHAIN',
        'CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER',
        'SEA_TOOL_LINK_ROOT',
        'SEA_TOOL_LINK_ALIAS',
        'SEA_TOOL_GNU_LINKER',
        'SEA_TOOL_RSP_DIR'
    )
    foreach ($name in $vars) {
        $saved[$name] = [Environment]::GetEnvironmentVariable($name, 'Process')
    }

    Push-Location ($alias + '\')
    try {
        $env:PATH = 'C:\mingw64\bin;' + $env:PATH
        $env:RUSTUP_TOOLCHAIN = '1.94.0-x86_64-pc-windows-gnu'
        $slotAliasDir = if ($BuildSlot -ne '') {
            $alias + "\.build\slot-$BuildSlot"
        } else {
            $alias + '\.build'
        }
        $targetDir = $slotAliasDir + '\cargo-gnu'
        $env:CARGO_TARGET_DIR = $targetDir
        $env:SEA_TOOL_LINK_ROOT = $ProjectRoot
        $env:SEA_TOOL_LINK_ALIAS = $alias
        $env:SEA_TOOL_GNU_LINKER = 'C:\mingw64\bin\x86_64-w64-mingw32-gcc.exe'
        $env:SEA_TOOL_RSP_DIR = $slotAliasDir

        $adapterExe = $slotAliasDir + '\gnu-linker.exe'
        $adapterSrc = $alias + '\scripts\gnu_linker.rs'
        $adapterSrcHost = Join-Path $ProjectRoot 'scripts\gnu_linker.rs'
        $needAdapter = -not (Test-Path -LiteralPath $adapterExe)
        if (-not $needAdapter) {
            $needAdapter = (Get-Item -LiteralPath $adapterSrcHost).LastWriteTimeUtc -gt (Get-Item -LiteralPath $adapterExe).LastWriteTimeUtc
        }
        if ($needAdapter) {
            $adapterTmp = $slotAliasDir + "\gnu-linker.$PID.exe"
            & rustup.exe run $env:RUSTUP_TOOLCHAIN rustc --edition=2021 $adapterSrc -O -o $adapterTmp
            if ($LASTEXITCODE -ne 0) {
                if (Test-Path -LiteralPath $adapterTmp) { Remove-Item -LiteralPath $adapterTmp -Force -ErrorAction SilentlyContinue }
                throw 'Failed to compile scripts/gnu_linker.rs'
            }
            Move-Item -LiteralPath $adapterTmp -Destination $adapterExe -Force
        }

        $env:CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER = $adapterExe
        & $Body ($alias + '\') $targetDir
    } finally {
        Pop-Location
        foreach ($name in $saved.Keys) {
            if ($null -eq $saved[$name]) {
                Remove-Item -LiteralPath ('Env:' + $name) -ErrorAction SilentlyContinue
            } else {
                [Environment]::SetEnvironmentVariable($name, $saved[$name], 'Process')
            }
        }
        & subst.exe $alias /D
    }
}

Invoke-WithBuildEnv {
    param([string]$WorkRoot, [string]$TargetDir)

    switch ($Action) {
        'check' {
            & cargo check --all-targets @ExtraArgs
            if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        }
        'build' {
            & cargo build @ExtraArgs
            if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        }
        'release' {
            & cargo build --release --bin SeaTool --bin seatool-mcp @ExtraArgs
            if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
            New-Item -ItemType Directory -Path $DistDir -Force | Out-Null
            $binSrc = Join-Path $TargetDir 'release\SeaTool.exe'
            $binDst = Join-Path $DistDir 'SeaTool.exe'
            Copy-Item -LiteralPath $binSrc -Destination $binDst -Force
            $mcpSrc = Join-Path $TargetDir 'release\seatool-mcp.exe'
            $mcpDst = Join-Path $DistDir 'seatool-mcp.exe'
            Copy-Item -LiteralPath $mcpSrc -Destination $mcpDst -Force
            Write-Host "Built standalone executables: $binDst, $mcpDst"
        }
        'run' {
            & cargo run @ExtraArgs
            if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        }
        'test' {
            & cargo test @ExtraArgs
            if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        }
        'smoke' {
            & cargo build --release --bin SeaTool --bin seatool-mcp
            if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
            New-Item -ItemType Directory -Path $DistDir -Force | Out-Null
            $binSrc = Join-Path $TargetDir 'release\SeaTool.exe'
            $binDst = Join-Path $DistDir 'SeaTool.exe'
            Copy-Item -LiteralPath $binSrc -Destination $binDst -Force
            $mcpSrc = Join-Path $TargetDir 'release\seatool-mcp.exe'
            $mcpDst = Join-Path $DistDir 'seatool-mcp.exe'
            Copy-Item -LiteralPath $mcpSrc -Destination $mcpDst -Force
            & $binDst --smoke-check
            if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
            Write-Host 'Smoke check passed.'
        }
        'package' {
            & cargo test
            if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
            & cargo build --release --bin SeaTool --bin seatool-mcp
            if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
            New-Item -ItemType Directory -Path $DistDir -Force | Out-Null
            Copy-Item -LiteralPath (Join-Path $TargetDir 'release\SeaTool.exe') -Destination (Join-Path $DistDir 'SeaTool.exe') -Force
            Copy-Item -LiteralPath (Join-Path $TargetDir 'release\seatool-mcp.exe') -Destination (Join-Path $DistDir 'seatool-mcp.exe') -Force

            $pyCode = @'
import os, sys, zipfile

root = sys.argv[1]
zip_path = sys.argv[2]
include_files = ['Cargo.toml', 'Cargo.lock', 'build.rs', 'Makefile', 'README.md', '.gitignore']
include_dirs = ['src', 'ui', 'tests', 'scripts']

if os.path.exists(zip_path):
    os.remove(zip_path)

with zipfile.ZipFile(zip_path, 'w', compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
    for rel in include_files:
        full = os.path.join(root, rel)
        if os.path.isfile(full):
            zf.write(full, f'SeaTool/{rel}')
    for d in include_dirs:
        dpath = os.path.join(root, d)
        for cur, _, files in os.walk(dpath):
            for fname in sorted(files):
                full = os.path.join(cur, fname)
                rel = os.path.relpath(full, root).replace(os.sep, '/')
                zf.write(full, f'SeaTool/{rel}')

with zipfile.ZipFile(zip_path, 'r') as zf:
    bad = zf.testzip()
    if bad is not None:
        raise RuntimeError(f'Corrupt zip entry: {bad}')
    print(f'Packaged {len(zf.namelist())} files into {zip_path}')
'@
            & python -c $pyCode $ProjectRoot $ZipPath
            if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        }
    }
}
