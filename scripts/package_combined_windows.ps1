param(
    [string]$GeoBuildDir = '',
    [string]$LibGeoBuildDir = '',
    [string]$ReleaseDir = '',
    [switch]$WithInstaller
)

$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
if (!$ReleaseDir) { $ReleaseDir = Join-Path $root 'out/portable' }
$stage = Join-Path $root ('out/packaging/windows-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force -Path $stage | Out-Null
$profiles = [ordered]@{'user'='Portable';'admin'='Admin';'sdk'='SDK'}
foreach ($profile in $profiles.GetEnumerator()) {
    & (Join-Path $PSScriptRoot 'package_portable_windows.ps1') -StageOnly `
        -GeoBuildDir $GeoBuildDir -LibGeoBuildDir $LibGeoBuildDir -BundleProfile $profile.Key `
        -OutputDir (Join-Path $stage $profile.Value)
    if ($LASTEXITCODE) { throw "Could not stage $($profile.Key)." }
}
$sha = (& git -C $root rev-parse HEAD).Trim()
if ($LASTEXITCODE) { throw 'Cannot resolve source commit.' }
& python (Join-Path $PSScriptRoot 'check_release_sdk.py') (Join-Path $stage 'SDK')
if ($LASTEXITCODE) { throw 'Packaged SDK smoke failed.' }
& python (Join-Path $PSScriptRoot 'package_combined_release.py') --stage $stage --source-commit $sha `
    --platform windows-x64-static --output (Join-Path $ReleaseDir 'GeoCoin-windows-x64-static.zip')
if ($LASTEXITCODE) { throw 'Combined Windows archive failed.' }
if ($WithInstaller) {
    & (Join-Path $PSScriptRoot 'build_windows_installer.ps1') -PortableDir (Join-Path $stage 'Portable') `
        -OutputPath (Join-Path $ReleaseDir 'GeoCoin-windows-x64-Setup.exe')
}
