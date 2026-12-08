param(
    [Parameter(Mandatory)][string]$PortableDir,
    [Parameter(Mandatory)][string]$OutputPath
)

$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$portable = (Resolve-Path -LiteralPath $PortableDir).Path.TrimEnd('\')
$output = [IO.Path]::GetFullPath($OutputPath)
if ([IO.Path]::GetExtension($output) -ne '.exe' -or
    $output.StartsWith($portable + '\', [StringComparison]::OrdinalIgnoreCase)) {
    throw 'The output must be an EXE outside the portable payload.'
}
& python (Join-Path $PSScriptRoot 'release_bundle.py') check --platform windows --profile user --output $portable
if ($LASTEXITCODE) { throw 'Invalid installer payload.' }

Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem
$build = Join-Path $root ('out/windows-installer/' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force -Path $build, (Split-Path $output -Parent) | Out-Null
$payload = Join-Path $build 'Portable.zip'
$archive = [IO.Compression.ZipFile]::Open($payload, [IO.Compression.ZipArchiveMode]::Create)
try {
    foreach ($file in Get-ChildItem -LiteralPath $portable -Recurse -File) {
        $relative = $file.FullName.Substring($portable.Length + 1).Replace('\', '/')
        [void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($archive, $file.FullName, $relative)
    }
    [void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($archive, (Join-Path $root 'LICENSE'), 'LICENSE.txt')
} finally {
    $archive.Dispose()
}

$versionLine = Select-String -LiteralPath (Join-Path $root 'CMakeLists.txt') -Pattern '^project\(GeoCoin VERSION (\d+\.\d+\.\d+) '
if (!$versionLine) { throw 'Could not read the GeoCoin version.' }
$version = $versionLine.Matches[0].Groups[1].Value
$publish = Join-Path $build 'publish'
& dotnet build (Join-Path $root 'installer/windows/GeoCoin.Setup.csproj') -c Release -o $publish `
    --artifacts-path (Join-Path $build 'obj') "-p:GeoCoinPayload=$payload" "-p:Version=$version"
if ($LASTEXITCODE) { throw 'C# installer build failed.' }
$exe = Join-Path $publish 'GeoCoin-Setup.exe'
$test = Start-Process -FilePath $exe -ArgumentList '--self-test' -Wait -PassThru -WindowStyle Hidden `
    -RedirectStandardError (Join-Path $build 'self-test.stderr')
if ($test.ExitCode) {
    Get-Content -LiteralPath (Join-Path $build 'self-test.stderr')
    throw 'Installer sandbox self-test failed; installer was not published.'
}
Copy-Item -LiteralPath $exe -Destination $output -Force
Write-Host "Installer: $output (sandbox installation, update and shortcuts verified)"
