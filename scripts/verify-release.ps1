<#
.SYNOPSIS
    Verify fs-toolkit release artifacts: SHA256 checksums and archive contents.

.DESCRIPTION
    Reads a release directory (or any folder containing .sha256 files), checks
    each checksum, and optionally verifies that the archive contains the expected
    README translations and LICENSE.

.EXAMPLE
    .\scripts\verify-release.ps1 -Path .\artifacts

.EXAMPLE
    .\scripts\verify-release.ps1 -Path .\artifacts -CheckContents
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)] [string] $Path,
    [switch] $CheckContents
)

$ErrorActionPreference = 'Stop'
$dir = Resolve-Path $Path
$ok = $true

$checksums = Get-ChildItem -Path $dir -Filter '*.sha256' -File
if ($checksums.Count -eq 0) {
    Write-Host "No .sha256 files found in $dir" -ForegroundColor Yellow
    exit 1
}

foreach ($sumFile in $checksums) {
    $line = (Get-Content $sumFile.FullName -Raw).Trim()
    if ($line -match '^([0-9a-fA-F]{64})\s+\*?(.+)$') {
        $expected = $Matches[1].ToLowerInvariant()
        $targetName = $Matches[2]
    }
    elseif ($line -match '^([0-9a-fA-F]{64})$') {
        $expected = $Matches[1].ToLowerInvariant()
        $targetName = $sumFile.BaseName
    }
    else {
        Write-Host "FAIL $($sumFile.Name): malformed checksum line" -ForegroundColor Red
        $ok = $false
        continue
    }

    $target = Join-Path $dir $targetName
    if (-not (Test-Path $target)) {
        Write-Host "FAIL ${targetName}: file not found" -ForegroundColor Red
        $ok = $false
        continue
    }

    $actual = (Get-FileHash -Algorithm SHA256 -Path $target).Hash.ToLowerInvariant()
    if ($actual -eq $expected) {
        Write-Host "PASS $targetName (SHA256 ok)" -ForegroundColor Green
    }
    else {
        Write-Host "FAIL $targetName (expected $expected, got $actual)" -ForegroundColor Red
        $ok = $false
        continue
    }

    if ($CheckContents -and $targetName -match '\.(zip|tar\.gz)$') {
        $names = @()
        try {
            if ($targetName -like '*.zip') {
                Add-Type -AssemblyName System.IO.Compression.FileSystem
                $archive = [System.IO.Compression.ZipFile]::OpenRead($target)
                try { $names = @($archive.Entries | ForEach-Object { $_.FullName }) }
                finally { $archive.Dispose() }
            }
            else {
                # tar.gz listing via bsdtar/tar when available
                $tar = Get-Command tar -ErrorAction SilentlyContinue
                if ($tar) { $names = @(& $tar.Source -tzf $target 2>$null) }
            }
        }
        catch {
            Write-Host "WARN ${targetName}: cannot list archive contents ($($_.Exception.Message))" -ForegroundColor Yellow
            continue
        }

        $required = @('README.md', 'README_zh.md', 'README_ru.md', 'LICENSE', 'CHANGELOG.md')
        $missing = @($required | Where-Object { $name -notmatch "/$_$" -and $_ -notin $names })
        if ($missing.Count -gt 0) {
            Write-Host "FAIL ${targetName}: missing $(($missing) -join ', ')" -ForegroundColor Red
            $ok = $false
        }
        else {
            Write-Host "PASS $targetName (contents ok)" -ForegroundColor Green
        }
    }
}

if ($ok) { Write-Host 'OK: all release artifacts verified' -ForegroundColor Green }
else { Write-Host 'FAILED: artifact verification failed' -ForegroundColor Red; exit 1 }
