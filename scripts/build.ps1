$Action = 'build'
[string[]]$ExtraArgs = @()
$validActions = @('check', 'build', 'release', 'run', 'test', 'smoke', 'package', 'clean')
$rawCli = @($args)
if ($rawCli.Count -gt 0) {
    $argIdx = 0
    $firstArg = [string]$rawCli[0]
    if ($firstArg -ieq '-Action' -and $rawCli.Count -ge 2) {
        $Action = [string]$rawCli[1]
        $argIdx = 2
    } elseif ($firstArg -imatch '^-Action:(.+)$') {
        $Action = $Matches[1]
        $argIdx = 1
    } elseif (-not $firstArg.StartsWith('-')) {
        $Action = $firstArg
        $argIdx = 1
    }
    if ($validActions -notcontains $Action) {
        throw "Unsupported Action '$Action'. Expected one of: $($validActions -join ', ')."
    }
    if ($argIdx -lt $rawCli.Count) {
        $ExtraArgs = [string[]]@($rawCli[$argIdx..($rawCli.Count - 1)])
    }
}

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

if ($Action -eq 'package' -and $PSVersionTable.PSVersion.Major -lt 7) {
    $modernHost = Get-Command pwsh.exe -ErrorAction SilentlyContinue
    if ($modernHost) {
        & $modernHost.Source -NoProfile -File $PSCommandPath @rawCli
        exit $LASTEXITCODE
    }
}

if ($Action -eq 'clean') {
    if ($BuildSlot -ne '') {
        $slotDir = Join-Path $BuildDir ("slot-$BuildSlot")
        if (Test-Path -LiteralPath $slotDir) { Remove-Item -LiteralPath $slotDir -Recurse -Force }
        Write-Host "Cleaned build slot artifacts: $slotDir"
        return
    }
    if (Test-Path -LiteralPath $BuildDir) { Remove-Item -LiteralPath $BuildDir -Recurse -Force }
    foreach ($name in @('SeaTool.exe', 'seatool-mcp.exe', 'SeaTool-Windows-x64.zip')) {
        $binary = Join-Path $DistDir $name
        if (Test-Path -LiteralPath $binary -PathType Leaf) { Remove-Item -LiteralPath $binary -Force }
    }
    if (Test-Path -LiteralPath (Join-Path $ProjectRoot 'target')) {
        Remove-Item -LiteralPath (Join-Path $ProjectRoot 'target') -Recurse -Force
    }
    Write-Host 'Cleaned build artifacts.'
    return
}

function Find-MingwGcc {
    $explicit = @(
        'C:\mingw64\bin\x86_64-w64-mingw32-gcc.exe',
        'C:\msys64\ucrt64\bin\x86_64-w64-mingw32-gcc.exe',
        'C:\msys64\mingw64\bin\x86_64-w64-mingw32-gcc.exe'
    )
    foreach ($cand in $explicit) {
        if (Test-Path -LiteralPath $cand) {
            return $cand
        }
    }
    $onPath = Get-Command x86_64-w64-mingw32-gcc.exe -ErrorAction SilentlyContinue
    if ($onPath -and (Test-Path -LiteralPath $onPath.Source)) {
        return $onPath.Source
    }
    return $null
}

function Test-MsvcAvailable {
    if (Get-Command cl.exe -ErrorAction SilentlyContinue) {
        return $true
    }
    $vswhereCandidates = @(
        (Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'),
        (Join-Path $env:ProgramFiles 'Microsoft Visual Studio\Installer\vswhere.exe')
    )
    foreach ($vswhere in $vswhereCandidates) {
        if (-not [string]::IsNullOrWhiteSpace($vswhere) -and (Test-Path -LiteralPath $vswhere)) {
            $inst = & $vswhere -latest -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath 2>$null
            if ($LASTEXITCODE -eq 0 -and -not [string]::IsNullOrWhiteSpace($inst)) {
                return $true
            }
        }
    }
    return $false
}

function Resolve-GnuToolchain {
    $list = & rustup.exe toolchain list 2>$null
    $installed = @()
    foreach ($line in $list) {
        $name = ($line -split '\s+')[0].Trim()
        if ($name -like '*x86_64-pc-windows-gnu*') {
            $installed += $name
        }
    }
    if ($installed -contains '1.94.0-x86_64-pc-windows-gnu') {
        return '1.94.0-x86_64-pc-windows-gnu'
    }
    if ($installed.Count -gt 0) {
        return $installed[0]
    }
    throw 'No x86_64-pc-windows-gnu toolchain installed via rustup (e.g. rustup toolchain install stable-x86_64-pc-windows-gnu).'
}

function New-VerifiedZip {
    param(
        [Parameter(Mandatory)][string]$RootDir,
        [Parameter(Mandatory)][string[]]$RelativePaths,
        [Parameter(Mandatory)][string]$DestZip,
        [string]$Prefix = ''
    )

    Add-Type -AssemblyName System.IO.Compression
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $level = [System.IO.Compression.CompressionLevel]::Optimal
    if ([Enum]::IsDefined([System.IO.Compression.CompressionLevel], 'SmallestSize')) {
        $level = [System.IO.Compression.CompressionLevel]::SmallestSize
    }
    $tempZip = "$DestZip.$([Guid]::NewGuid().ToString('N')).tmp"
    try {
        $zip = [System.IO.Compression.ZipFile]::Open($tempZip, [System.IO.Compression.ZipArchiveMode]::Create)
        try {
            foreach ($rel in $RelativePaths) {
                $file = Join-Path $RootDir $rel
                $entry = $Prefix + $rel.Replace('\', '/')
                [System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, $file, $entry, $level) | Out-Null
            }
        } finally {
            $zip.Dispose()
        }

        $zip = [System.IO.Compression.ZipFile]::OpenRead($tempZip)
        try {
            if ($zip.Entries.Count -ne $RelativePaths.Count) { throw "Unexpected archive entry count" }
            $sha = [Security.Cryptography.SHA256]::Create()
            try {
                foreach ($rel in $RelativePaths) {
                    $entry = $zip.GetEntry($Prefix + $rel.Replace('\', '/'))
                    $stream = $entry.Open()
                    try { $actual = [Convert]::ToBase64String($sha.ComputeHash($stream)) }
                    finally { $stream.Dispose() }
                    $file = [IO.File]::OpenRead((Join-Path $RootDir $rel))
                    try { $expected = [Convert]::ToBase64String($sha.ComputeHash($file)) }
                    finally { $file.Dispose() }
                    if ($actual -cne $expected) { throw "Archive verification failed for $rel" }
                }
            } finally {
                $sha.Dispose()
            }
        } finally {
            $zip.Dispose()
        }
        Move-Item -LiteralPath $tempZip -Destination $DestZip -Force
        Write-Host "Packaged $($RelativePaths.Count) files into $DestZip"
    } finally {
        if (Test-Path -LiteralPath $tempZip) { Remove-Item -LiteralPath $tempZip -Force }
    }
}

function Publish-Archives {
    $sourcePaths = @(& git -C $ProjectRoot -c core.quotepath=false ls-files -- Cargo.toml Cargo.lock build.rs Makefile src ui scripts 'tests/*.rs' tests/mcp_multi_source_evaluation.xml)
    if ($LASTEXITCODE -ne 0 -or $sourcePaths.Count -eq 0) { throw 'Cannot enumerate tracked source files.' }
    New-VerifiedZip -RootDir $ProjectRoot -RelativePaths $sourcePaths -DestZip $ZipPath -Prefix 'SeaTool/'
    # dist is also a live workspace. Only publish the two release executables.
    New-VerifiedZip -RootDir $DistDir -RelativePaths @('SeaTool.exe', 'seatool-mcp.exe') -DestZip (Join-Path $DistDir 'SeaTool-Windows-x64.zip')
}

function Copy-DistBinary {
    param(
        [Parameter(Mandatory)][string]$Source,
        [Parameter(Mandatory)][string]$Destination
    )

    $destDir = [IO.Path]::GetDirectoryName($Destination)
    New-Item -ItemType Directory -Path $destDir -Force | Out-Null

    $staleDir = Join-Path $BuildDir 'stale-bins'
    if (Test-Path -LiteralPath $staleDir) {
        Get-ChildItem -LiteralPath $staleDir -File -ErrorAction SilentlyContinue | ForEach-Object {
            Remove-Item -LiteralPath $_.FullName -Force -ErrorAction SilentlyContinue
        }
    }

    try {
        Copy-Item -LiteralPath $Source -Destination $Destination -Force -ErrorAction Stop
    } catch [System.IO.IOException], [System.UnauthorizedAccessException] {
        if (-not (Test-Path -LiteralPath $Destination)) {
            throw
        }
        New-Item -ItemType Directory -Path $staleDir -Force | Out-Null
        $leaf = [IO.Path]::GetFileName($Destination)
        $stalePath = Join-Path $staleDir ("{0}.{1}.old" -f $leaf, [Guid]::NewGuid().ToString('N'))
        [System.IO.File]::Move($Destination, $stalePath)
        Copy-Item -LiteralPath $Source -Destination $Destination -Force -ErrorAction Stop
    }
}

function Publish-DistBinaries {
    param([Parameter(Mandatory)][string]$TargetDir)

    $binDst = Join-Path $DistDir 'SeaTool.exe'
    $mcpDst = Join-Path $DistDir 'seatool-mcp.exe'
    Copy-DistBinary -Source (Join-Path $TargetDir 'release\SeaTool.exe') -Destination $binDst
    Copy-DistBinary -Source (Join-Path $TargetDir 'release\seatool-mcp.exe') -Destination $mcpDst
    return @($binDst, $mcpDst)
}

function Invoke-WithBuildEnv {
    param([Parameter(Mandatory)][scriptblock]$Body)

    $mingwGcc = Find-MingwGcc
    $hasMingw = -not [string]::IsNullOrWhiteSpace($mingwGcc)
    $hasMsvc = Test-MsvcAvailable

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
        throw 'Neither MSVC Build Tools (cl.exe / vswhere VC Tools) nor x86_64-w64-mingw32-gcc.exe was found.'
    }

    $mingwBinDir = [IO.Path]::GetDirectoryName($mingwGcc)
    $gnuToolchain = Resolve-GnuToolchain

    $slotHostDir = if ($BuildSlot -ne '') {
        Join-Path $BuildDir ("slot-$BuildSlot")
    } else {
        $BuildDir
    }
    New-Item -ItemType Directory -Path $slotHostDir -Force | Out-Null

    $needsSubst = ($ProjectRoot -match '[^\x20-\x7E]')
    $alias = $null
    if ($needsSubst) {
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
        'SEA_TOOL_GNU_LLD_DIR',
        'SEA_TOOL_RSP_DIR'
    )
    foreach ($name in $vars) {
        $saved[$name] = [Environment]::GetEnvironmentVariable($name, 'Process')
    }

    $workRoot = if ($alias) { $alias + '\' } else { $ProjectRoot }
    Push-Location $workRoot
    try {
        $env:PATH = $mingwBinDir + ';' + $env:PATH
        $env:RUSTUP_TOOLCHAIN = $gnuToolchain
        $slotWorkDir = if ($alias) {
            if ($BuildSlot -ne '') {
                $alias + "\.build\slot-$BuildSlot"
            } else {
                $alias + '\.build'
            }
        } else {
            $slotHostDir
        }
        $targetDir = Join-Path $slotWorkDir 'cargo-gnu'
        $env:CARGO_TARGET_DIR = $targetDir
        if ($alias) {
            $env:SEA_TOOL_LINK_ROOT = $ProjectRoot
            $env:SEA_TOOL_LINK_ALIAS = $alias
        } else {
            Remove-Item -LiteralPath 'Env:SEA_TOOL_LINK_ROOT' -ErrorAction SilentlyContinue
            Remove-Item -LiteralPath 'Env:SEA_TOOL_LINK_ALIAS' -ErrorAction SilentlyContinue
        }
        $env:SEA_TOOL_GNU_LINKER = $mingwGcc
        $env:SEA_TOOL_RSP_DIR = $slotWorkDir

        $sysroot = (& rustup.exe run $gnuToolchain rustc --print sysroot 2>$null).Trim()
        $gccLdDir = if (-not [string]::IsNullOrWhiteSpace($sysroot)) {
            Join-Path $sysroot 'lib\rustlib\x86_64-pc-windows-gnu\bin\gcc-ld'
        } else {
            ''
        }
        if (-not [string]::IsNullOrWhiteSpace($gccLdDir) -and (Test-Path -LiteralPath (Join-Path $gccLdDir 'ld.lld.exe')) -and ($env:SEA_TOOL_DISABLE_LLD -ne '1')) {
            $env:SEA_TOOL_GNU_LLD_DIR = $gccLdDir
        } else {
            Remove-Item -LiteralPath 'Env:SEA_TOOL_GNU_LLD_DIR' -ErrorAction SilentlyContinue
        }

        $adapterExe = Join-Path $slotWorkDir 'gnu-linker.exe'
        $adapterSrc = if ($alias) { $alias + '\scripts\gnu_linker.rs' } else { Join-Path $ProjectRoot 'scripts\gnu_linker.rs' }
        $adapterSrcHost = Join-Path $ProjectRoot 'scripts\gnu_linker.rs'
        $needAdapter = -not (Test-Path -LiteralPath $adapterExe)
        if (-not $needAdapter) {
            $needAdapter = (Get-Item -LiteralPath $adapterSrcHost).LastWriteTimeUtc -gt (Get-Item -LiteralPath $adapterExe).LastWriteTimeUtc
        }
        if ($needAdapter) {
            $adapterTmp = Join-Path $slotWorkDir ("gnu-linker.$PID.exe")
            & rustup.exe run $env:RUSTUP_TOOLCHAIN rustc --edition=2021 $adapterSrc -O -o $adapterTmp
            if ($LASTEXITCODE -ne 0) {
                if (Test-Path -LiteralPath $adapterTmp) { Remove-Item -LiteralPath $adapterTmp -Force -ErrorAction SilentlyContinue }
                throw 'Failed to compile scripts/gnu_linker.rs'
            }
            Move-Item -LiteralPath $adapterTmp -Destination $adapterExe -Force
        }

        $env:CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER = $adapterExe
        & $Body $workRoot $targetDir
    } finally {
        Pop-Location
        foreach ($name in $saved.Keys) {
            if ($null -eq $saved[$name]) {
                Remove-Item -LiteralPath ('Env:' + $name) -ErrorAction SilentlyContinue
            } else {
                [Environment]::SetEnvironmentVariable($name, $saved[$name], 'Process')
            }
        }
        if ($alias) {
            & subst.exe $alias /D
        }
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
            $published = Publish-DistBinaries -TargetDir $TargetDir
            Write-Host "Built standalone executables: $($published[0]), $($published[1])"
        }
        'run' {
            $runArgs = @($ExtraArgs)
            if ($runArgs.Count -gt 0 -and -not ($runArgs -contains '--')) {
                $cargoNoArg = @('--release', '-r', '--all-features', '--no-default-features', '--offline', '--locked', '--frozen', '-q', '--quiet', '-v', '--verbose')
                $cargoWithArg = @('--features', '-F', '-p', '--package', '--profile', '--target')
                $splitIdx = 0
                while ($splitIdx -lt $runArgs.Count) {
                    $tok = $runArgs[$splitIdx]
                    if ($cargoNoArg -contains $tok) {
                        $splitIdx++
                    } elseif ($cargoWithArg -contains $tok) {
                        $splitIdx += 2
                    } else {
                        break
                    }
                }
                if ($splitIdx -lt $runArgs.Count) {
                    $prefix = if ($splitIdx -gt 0) { @($runArgs[0..($splitIdx - 1)]) } else { @() }
                    $suffix = @($runArgs[$splitIdx..($runArgs.Count - 1)])
                    $runArgs = $prefix + @('--') + $suffix
                }
            }
            & cargo run --bin SeaTool @runArgs
            if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        }
        'test' {
            & cargo test @ExtraArgs
            if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        }
        'smoke' {
            & cargo build --release --bin SeaTool --bin seatool-mcp @ExtraArgs
            if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
            $smokeProc = Start-Process -WindowStyle Hidden -FilePath (Join-Path $TargetDir 'release\SeaTool.exe') -ArgumentList '--smoke-check' -Wait -PassThru
            if ($smokeProc.ExitCode -ne 0) { exit $smokeProc.ExitCode }
            Write-Host 'Smoke check passed.'
        }
        'package' {
            & cargo test @ExtraArgs
            if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
            & cargo build --release --bin SeaTool --bin seatool-mcp @ExtraArgs
            if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
            $null = Publish-DistBinaries -TargetDir $TargetDir
            Publish-Archives
        }
    }
}
