<#
.SYNOPSIS
    Turns the Bazel BRDF Explorer Windows ZIP into a verified portable release ZIP.

.DESCRIPTION
    Extracts //:brdf_windows_portable, adds the Visual C++ runtime next to
    brdf.exe (app-local deployment), checks that the package is complete and that
    every DLL imported by a packaged binary is part of the package or of Windows,
    and writes the ZIP and <zip>.sha256.

    Works with Windows PowerShell 5.1 and PowerShell 7.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$BazelZip,

    [Parameter(Mandatory = $true)]
    [string]$Output,

    # Directories with the Visual C++ runtime DLLs. Default: Microsoft.VC*.CRT
    # (and Microsoft.VC*.OpenMP, if present) of the redistributable of BAZEL_VC.
    [string[]]$VCRuntimeDir = @()
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0

# Visual C++ runtime DLLs: System32 has them only where a redistributable is installed.
$VCRuntimePattern = '^(msvcp|vcruntime|vcomp|concrt|vccorlib|vcamp|mfc)\d'
$RequiredFiles = @(
    'brdf.exe',
    'Qt6Core.dll',
    'Qt6Gui.dll',
    'Qt6OpenGL.dll',
    'Qt6Widgets.dll',
    'platforms\qwindows.dll',
    'vcruntime140.dll',
    'msvcp140.dll',
    'brdfs\disney.brdf',
    'data\teapot.obj',
    'images\verasansmono.png',
    'probes\beach.penv',
    'shaderTemplates\brdftemplatesphere.frag',
    'LICENSE',
    'LICENSE-BINARY',
    'README.md'
)

function Get-VCRuntimeDir {
    if (-not $env:BAZEL_VC) {
        throw 'BAZEL_VC is not set; pass -VCRuntimeDir.'
    }
    $versionFile = Join-Path $env:BAZEL_VC 'Auxiliary\Build\Microsoft.VCRedistVersion.default.txt'
    if (-not (Test-Path -LiteralPath $versionFile)) {
        throw "$versionFile not found; pass -VCRuntimeDir."
    }
    $redistVersion = (Get-Content -LiteralPath $versionFile -TotalCount 1).Trim()
    $redistX64 = Join-Path $env:BAZEL_VC "Redist\MSVC\$redistVersion\x64"
    $crt = @(Get-ChildItem -LiteralPath $redistX64 -Directory -Filter 'Microsoft.VC*.CRT' | Sort-Object Name)
    if ($crt.Count -eq 0) {
        throw "$redistX64 has no Microsoft.VC*.CRT directory."
    }
    $dirs = @($crt[-1].FullName)
    $openMP = @(Get-ChildItem -LiteralPath $redistX64 -Directory -Filter 'Microsoft.VC*.OpenMP' | Sort-Object Name)
    if ($openMP.Count -gt 0) {
        $dirs += $openMP[-1].FullName
    }
    return $dirs
}

# DLLs in the import and delay-import tables of a PE file (Name, Delayed).
function Get-PEImport([string]$Path) {
    $stream = [IO.File]::OpenRead($Path)
    try {
        $reader = New-Object IO.BinaryReader($stream)
        if ($stream.Length -lt 64 -or $reader.ReadUInt16() -ne 0x5A4D) {
            return @()
        }
        $stream.Position = 0x3C
        $pe = $reader.ReadInt32()
        if ($pe -lt 0 -or $pe + 24 -gt $stream.Length) {
            return @()
        }
        $stream.Position = $pe
        if ($reader.ReadUInt32() -ne 0x4550) {
            return @()
        }
        $stream.Position = $pe + 6
        $sectionCount = $reader.ReadUInt16()
        $stream.Position = $pe + 20
        $optionalHeaderSize = $reader.ReadUInt16()
        $optionalHeader = $pe + 24
        $stream.Position = $optionalHeader
        $magic = $reader.ReadUInt16()
        $dataDirectories = $optionalHeader + $(if ($magic -eq 0x20B) { 112 } else { 96 })
        $stream.Position = $dataDirectories - 4
        $dataDirectoryCount = $reader.ReadUInt32()

        $sections = @()
        for ($i = 0; $i -lt $sectionCount; $i++) {
            $stream.Position = $optionalHeader + $optionalHeaderSize + 40 * $i + 8
            $virtualSize = $reader.ReadUInt32()
            $virtualAddress = $reader.ReadUInt32()
            $rawSize = $reader.ReadUInt32()
            $rawPointer = $reader.ReadUInt32()
            $sections += , @($virtualAddress, [Math]::Max($virtualSize, $rawSize), $rawPointer)
        }

        $toOffset = {
            param([long]$rva)
            foreach ($section in $sections) {
                if ($rva -ge $section[0] -and $rva -lt $section[0] + $section[1]) {
                    return $rva - $section[0] + $section[2]
                }
            }
            return -1
        }

        $imports = New-Object Collections.Generic.List[object]
        # Import directory (index 1, 20-byte descriptors, name RVA at +12) and
        # delay-import directory (index 13, 32-byte descriptors, name RVA at +4).
        foreach ($table in @(@(1, 20, 12, $false), @(13, 32, 4, $true))) {
            $index, $descriptorSize, $nameField, $delayed = $table
            if ($index -ge $dataDirectoryCount) {
                continue
            }
            $stream.Position = $dataDirectories + 8 * $index
            $tableOffset = & $toOffset $reader.ReadUInt32()
            if ($tableOffset -lt 0) {
                continue
            }
            for ($d = 0; $d -lt 4096; $d++) {
                $stream.Position = $tableOffset + $descriptorSize * $d + $nameField
                $nameOffset = & $toOffset $reader.ReadUInt32()
                if ($nameOffset -le 0) {
                    break
                }
                $stream.Position = $nameOffset
                $name = New-Object Text.StringBuilder
                while ($name.Length -lt 260) {
                    $byte = $stream.ReadByte()
                    if ($byte -le 0) {
                        break
                    }
                    [void]$name.Append([char]$byte)
                }
                $imports.Add([pscustomobject]@{ Name = $name.ToString(); Delayed = $delayed })
            }
        }
        return $imports.ToArray()
    } finally {
        $stream.Dispose()
    }
}

$bazelZipPath = (Resolve-Path -LiteralPath $BazelZip).ProviderPath
$zip = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Output)
$outputDir = Split-Path -Parent $zip
New-Item -ItemType Directory -Force -Path $outputDir | Out-Null
$stage = Join-Path $outputDir ([IO.Path]::GetFileNameWithoutExtension($zip))
foreach ($path in @($stage, $zip, "$zip.sha256")) {
    if (Test-Path -LiteralPath $path) {
        Remove-Item -LiteralPath $path -Recurse -Force
    }
}

Write-Host "Extracting $bazelZipPath"
Expand-Archive -LiteralPath $bazelZipPath -DestinationPath $stage
# Bazel outputs are read-only; the extracted copies must be writable for cleanup.
Get-ChildItem -LiteralPath $stage -Recurse -File | ForEach-Object { $_.IsReadOnly = $false }

if ($VCRuntimeDir.Count -eq 0) {
    $VCRuntimeDir = Get-VCRuntimeDir
}
Write-Host 'Adding the Visual C++ runtime'
foreach ($dir in $VCRuntimeDir) {
    $dlls = @(Get-ChildItem -LiteralPath $dir -Filter '*.dll')
    if ($dlls.Count -eq 0) {
        throw "$dir contains no DLLs."
    }
    foreach ($dll in $dlls) {
        Copy-Item -LiteralPath $dll.FullName -Destination $stage -Force
        Write-Host ("  {0} {1}" -f $dll.Name, $dll.VersionInfo.FileVersion)
    }
}

$missingFiles = @($RequiredFiles | Where-Object { -not (Test-Path -LiteralPath (Join-Path $stage $_) -PathType Leaf) })
if ($missingFiles.Count -gt 0) {
    throw ("Package is incomplete:`n  " + ($missingFiles -join "`n  "))
}

Write-Host 'Checking the DLL imports of all binaries'
$systemDir = [Environment]::SystemDirectory
$binaries = @(Get-ChildItem -LiteralPath $stage -Recurse -File | Where-Object { @('.exe', '.dll') -contains $_.Extension.ToLowerInvariant() })
$missingImports = @()
foreach ($binary in $binaries) {
    $relativePath = $binary.FullName.Substring($stage.Length + 1)
    foreach ($import in @(Get-PEImport $binary.FullName)) {
        $dll = $import.Name
        $name = $dll.ToLowerInvariant()
        if ($name.StartsWith('api-ms-') -or $name.StartsWith('ext-ms-')) {
            continue
        }
        if ((Test-Path -LiteralPath (Join-Path $binary.DirectoryName $dll)) -or
            (Test-Path -LiteralPath (Join-Path $stage $dll))) {
            continue
        }
        if ($name -notmatch $VCRuntimePattern -and $systemDir -and (Test-Path -LiteralPath (Join-Path $systemDir $dll))) {
            continue
        }
        $missingImports += '{0} imports {1}' -f $relativePath, $dll
    }
}
if ($missingImports.Count -gt 0) {
    throw ("DLLs that are neither in the package nor part of Windows:`n  " + ($missingImports -join "`n  "))
}
Write-Host "  $($binaries.Count) binaries, all imports resolved"

Write-Host "Writing $zip"
$entries = @(Get-ChildItem -LiteralPath $stage -Force | ForEach-Object { $_.Name })
if ($env:SystemRoot) {
    & (Join-Path $env:SystemRoot 'System32\tar.exe') -a -c -f $zip -C $stage @entries
    if ($LASTEXITCODE -ne 0) {
        throw "tar failed with exit code $LASTEXITCODE."
    }
} else {
    Compress-Archive -Path (Join-Path $stage '*') -DestinationPath $zip
}
Remove-Item -LiteralPath $stage -Recurse -Force

$hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $zip).Hash.ToLowerInvariant()
[IO.File]::WriteAllText("$zip.sha256", "$hash *$(Split-Path -Leaf $zip)`n")
Write-Host ('{0}: {1:N0} MB, SHA-256 {2}' -f (Split-Path -Leaf $zip), ((Get-Item -LiteralPath $zip).Length / 1MB), $hash)
