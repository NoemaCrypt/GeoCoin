param(
    [Parameter(Mandatory = $true)]
    [string]$BundleDir
)

$ErrorActionPreference = "Stop"

if (!(Test-Path $BundleDir)) {
    throw "Bundle directory not found: $BundleDir"
}

$forbiddenPatterns = @(
    '^Qt5.*\.dll$',
    '^libcrypto.*\.dll$',
    '^libssl.*\.dll$',
    '^libcurl.*\.dll$',
    '^GeographicLib.*\.dll$',
    '^zlib.*\.dll$',
    '^zstd.*\.dll$',
    '^bz2.*\.dll$',
    '^libpng.*\.dll$',
    '^pcre2.*\.dll$',
    '^double-conversion.*\.dll$',
    '^glib.*\.dll$',
    '^harfbuzz.*\.dll$',
    '^freetype.*\.dll$',
    '^brotli.*\.dll$',
    '^vcruntime.*\.dll$',
    '^msvcp.*\.dll$'
)

function Find-Dumpbin {
    $cmd = Get-Command dumpbin.exe -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($cmd -and $cmd.Source) {
        return $cmd.Source
    }

    $vswhereCandidates = New-Object System.Collections.Generic.List[string]
    $vswhereCmd = Get-Command vswhere.exe -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($vswhereCmd -and $vswhereCmd.Source) {
        $vswhereCandidates.Add($vswhereCmd.Source) | Out-Null
    }
    if (![string]::IsNullOrWhiteSpace(${env:ProgramFiles(x86)})) {
        $vswhereCandidates.Add((Join-Path ${env:ProgramFiles(x86)} "Microsoft Visual Studio\Installer\vswhere.exe")) | Out-Null
    }

    foreach ($vswhere in $vswhereCandidates) {
        if (!(Test-Path $vswhere)) {
            continue
        }
        foreach ($pattern in @(
            "VC\Tools\MSVC\**\bin\Hostx64\x64\dumpbin.exe",
            "VC\Tools\MSVC\**\bin\**\dumpbin.exe"
        )) {
            $prevErrorAction = $ErrorActionPreference
            try {
                $ErrorActionPreference = "Continue"
                $found = @(& $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -find $pattern 2>$null |
                    Where-Object { ![string]::IsNullOrWhiteSpace($_) -and (Test-Path $_) })
            } finally {
                $ErrorActionPreference = $prevErrorAction
            }
            if ($LASTEXITCODE -eq 0 -and $found.Count -gt 0) {
                return $found[0]
            }
        }
    }

    return $null
}

function Find-PeInspector {
    $dumpbin = Find-Dumpbin
    if ($dumpbin) {
        return @{ Kind = "dumpbin"; Path = $dumpbin }
    }

    $llvmCmd = Get-Command -Name llvm-objdump.exe, llvm-objdump, llvm-readobj.exe, llvm-readobj `
        -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($llvmCmd -and $llvmCmd.Source) {
        $kind = if ((Split-Path $llvmCmd.Source -Leaf) -match "^llvm-readobj(\.exe)?$") {
            "llvm-readobj"
        } else {
            "llvm-objdump"
        }
        return @{ Kind = $kind; Path = $llvmCmd.Source }
    }

    return $null
}

function Get-ImportsWithDumpbin([string]$DumpbinPath, [string]$ExePath) {
    $prevErrorAction = $ErrorActionPreference
    try {
        $ErrorActionPreference = "Continue"
        $text = & $DumpbinPath /DEPENDENTS $ExePath 2>$null
        $exitCode = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prevErrorAction
    }
    if ($exitCode -ne 0) {
        return $null
    }
    $found = @($text | Where-Object { $_ -match '^\s*[^ ]+\.dll\s*$' } | ForEach-Object { $_.Trim() })
    return ,$found
}

function Get-ImportsWithLlvm([string]$ToolPath, [string]$Kind, [string]$ExePath) {
    $prevErrorAction = $ErrorActionPreference
    try {
        $ErrorActionPreference = "Continue"
        $text = if ($Kind -eq "llvm-readobj") {
            & $ToolPath --coff-imports $ExePath 2>$null
        } else {
            & $ToolPath -p $ExePath 2>$null
        }
        $exitCode = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prevErrorAction
    }
    if ($exitCode -ne 0) {
        return $null
    }
    $found = @($text | Select-String -Pattern '[A-Za-z0-9_.+-]+\.dll' -AllMatches |
        ForEach-Object { $_.Matches.Value } | Sort-Object -Unique)
    return ,$found
}

$inspector = Find-PeInspector
if ($null -eq $inspector) {
    Write-Error -ErrorAction Continue "[static-imports] FAIL: no PE import inspector found (install dumpbin.exe via Visual Studio/PATH or llvm-objdump/llvm-readobj on PATH)"
    exit 1
}

$executables = @(Get-ChildItem -Path $BundleDir -Recurse -File |
    Where-Object { $_.Extension -in @('.exe', '.dll') })
$allForbidden = New-Object System.Collections.Generic.List[string]
$inspectionFailures = New-Object System.Collections.Generic.List[string]
$inspectedCount = 0

foreach ($exe in $executables) {
    # The bundled OpenCL ICD loader is an OS-provided redistributable: its
    # VC-runtime imports (msvcp_win.dll) are satisfied by Windows itself on
    # Windows 10/11, so it is exempt from the static-CRT import scan.
    if ($exe.Name -ieq 'OpenCL.dll') { continue }
    $imports = if ($inspector.Kind -eq "dumpbin") {
        Get-ImportsWithDumpbin $inspector.Path $exe.FullName
    } else {
        Get-ImportsWithLlvm $inspector.Path $inspector.Kind $exe.FullName
    }
    if ($null -eq $imports) {
        $inspectionFailures.Add("Failed to inspect PE imports for $($exe.FullName) using $($inspector.Path)")
        continue
    }
    $inspectedCount++

    foreach ($import in $imports) {
        foreach ($pattern in $forbiddenPatterns) {
            if ($import -match $pattern) {
                $allForbidden.Add("$($exe.Name) imports $import")
            }
        }
    }
}

if ($inspectionFailures.Count -gt 0) {
    $inspectionFailures | ForEach-Object { Write-Error -ErrorAction Continue $_ }
    exit 1
}

if ($inspectedCount -eq 0) {
    Write-Error -ErrorAction Continue "[static-imports] FAIL: no non-exempt .exe or .dll binaries found to inspect in $BundleDir"
    exit 1
}

if ($allForbidden.Count -gt 0) {
    $allForbidden | ForEach-Object { Write-Error -ErrorAction Continue $_ }
    exit 1
}

Write-Host "[static-imports] OK: inspected $inspectedCount PE binaries; no forbidden project/runtime DLL imports found in $BundleDir"

exit 0
