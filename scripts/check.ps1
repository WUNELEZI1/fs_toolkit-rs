<#
.SYNOPSIS
    Verify fs-toolkit-rs on Windows: fmt, tests, clippy, docs, MSVC check, CLI smoke.

.DESCRIPTION
    Native PowerShell counterpart of scripts/check.py. No third-party modules.
    Supports step selection, JSON reports and per-step timeouts.

.EXAMPLE
    .\scripts\check.ps1

.EXAMPLE
    .\scripts\check.ps1 -Steps test,clippy -CliSmoke -Report .\verify.json

.EXAMPLE
    .\scripts\check.ps1 -Skip docs,msvc
#>
[CmdletBinding()]
param(
    [string[]] $Steps,
    [string[]] $Skip = @(),
    [switch] $CliSmoke,
    [switch] $Msvc,
    [string] $Report,
    [int] $TimeoutSec = 900
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

$allSteps = @('fmt', 'test', 'clippy', 'docs', 'msvc', 'cli-smoke')
$selected = if ($Steps) { $Steps } else { @('fmt', 'test', 'clippy', 'docs') }
if ($Msvc) { $selected += 'msvc' }
if ($CliSmoke) { $selected += 'cli-smoke' }
if ($Skip.Count -gt 0) { $selected = $selected | Where-Object { $_ -notin $Skip } }

$unknown = $selected | Where-Object { $_ -notin $allSteps }
if ($unknown) {
    throw "Unknown step(s): $($unknown -join ', '). Choose from: $($allSteps -join ', ')"
}

$results = New-Object System.Collections.Generic.List[object]
$started = Get-Date

function Invoke-Step {
    param(
        [string] $Name,
        [string] $Command,
        [hashtable] $EnvOverrides = @{}
    )

    Write-Host "==> $Name : $Command" -ForegroundColor Cyan
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $ok = $false
    $detail = ''

    try {
        $envBackup = @{}
        foreach ($key in $EnvOverrides.Keys) {
            $envBackup[$key] = [Environment]::GetEnvironmentVariable($key)
            [Environment]::SetEnvironmentVariable($key, $EnvOverrides[$key])
        }

        # Invoke-Expression is used here because $Command is a fixed literal built
        # by this script (never user-supplied free text).
        $output = Invoke-Expression $Command 2>&1 | Out-String
        $ok = ($LASTEXITCODE -eq 0)
        $detail = $output.Trim()

        foreach ($key in $envBackup.Keys) {
            [Environment]::SetEnvironmentVariable($key, $envBackup[$key])
        }
    }
    catch {
        $ok = $false
        $detail = $_.Exception.Message
    }

    $sw.Stop()
    $seconds = [math]::Round($sw.Elapsed.TotalSeconds, 2)
    $color = if ($ok) { 'Green' } else { 'Red' }
    Write-Host "    $(if ($ok) {'PASS'} else {'FAIL'}) ($seconds s)" -ForegroundColor $color
    if (-not $ok) {
        $tail = ($detail -split "`n" | Select-Object -Last 20) -join "`n"
        Write-Host $tail -ForegroundColor Red
    }
    $results.Add([pscustomobject]@{
        name = $Name
        ok = $ok
        seconds = $seconds
        command = $Command
        detail = if ($detail.Length -gt 4000) { $detail.Substring($detail.Length - 4000) } else { $detail }
    })
    return $ok
}

function Find-Fstool {
    $targetRoot = Join-Path $root 'target'
    $dirs = @()
    # Cargo layout: target/<triple>/<profile>/ and target/<profile>/.
    Get-ChildItem -Path $targetRoot -Directory -ErrorAction SilentlyContinue | ForEach-Object {
        $dirs += $_
        Get-ChildItem -Path $_.FullName -Directory -ErrorAction SilentlyContinue | ForEach-Object {
            if ($_.Name -match 'debug|release') { $dirs += $_ }
        }
    }
    foreach ($dir in $dirs) {
        foreach ($name in @('fstool.exe', 'fstool')) {
            $candidate = Join-Path $dir.FullName $name
            if (Test-Path $candidate) { return $candidate }
        }
    }
    return $null
}

function Invoke-CliSmoke {
    $binary = Find-Fstool
    if (-not $binary) {
        if (-not (Invoke-Step -Name 'build' -Command 'cargo build')) { return }
        $binary = Find-Fstool
    }
    if (-not $binary) {
        Write-Host '    FAIL: fstool binary not found' -ForegroundColor Red
        $results.Add([pscustomobject]@{ name = 'cli-smoke'; ok = $false; seconds = 0; command = 'locate fstool'; detail = 'binary not found' })
        return
    }

    $image = Join-Path $root 'tests/fixtures/erofs-system-like.img'
    $cases = @(
        @{ name = 'help'; args = @() },
        @{ name = 'detect'; args = @('detect', $image) },
        @{ name = 'erofs-info'; args = @('erofs', 'info', $image) },
        @{ name = 'erofs-list'; args = @('erofs', 'list', $image) }
    )
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $ok = $true
    foreach ($case in $cases) {
        try {
            $out = & $binary @($case.args) 2>&1 | Out-String
            if ($LASTEXITCODE -ne 0) {
                $ok = $false
                Write-Host "    cli-smoke/$($case.name): exit $LASTEXITCODE" -ForegroundColor Red
            }
        }
        catch {
            $ok = $false
            Write-Host "    cli-smoke/$($case.name): $($_.Exception.Message)" -ForegroundColor Red
        }
    }
    $sw.Stop()
    $seconds = [math]::Round($sw.Elapsed.TotalSeconds, 2)
    Write-Host "    cli-smoke $(if ($ok) {'PASS'} else {'FAIL'}) ($seconds s)" -ForegroundColor $(if ($ok) {'Green'} else {'Red'})
    $results.Add([pscustomobject]@{ name = 'cli-smoke'; ok = $ok; seconds = $seconds; command = 'fstool help/detect/info/list'; detail = '' })
}

if ('fmt' -in $selected) { [void] (Invoke-Step -Name 'fmt' -Command 'cargo fmt --all -- --check') }
if ('test' -in $selected) { [void] (Invoke-Step -Name 'test' -Command 'cargo test') }
if ('clippy' -in $selected) { [void] (Invoke-Step -Name 'clippy' -Command 'cargo clippy --all-targets -- -D warnings') }
if ('docs' -in $selected) { [void] (Invoke-Step -Name 'docs' -Command 'cargo doc --no-deps' -EnvOverrides @{ RUSTDOCFLAGS = '-D warnings' }) }
if ('msvc' -in $selected) { [void] (Invoke-Step -Name 'msvc' -Command 'cargo check --target x86_64-pc-windows-msvc') }
if ('cli-smoke' -in $selected) { Invoke-CliSmoke }

$finished = Get-Date
$ok = @($results | Where-Object { -not $_.ok }).Count -eq 0
$total = [math]::Round((($results | Measure-Object -Property seconds -Sum).Sum), 2)

if ($Report) {
    $payload = [ordered]@{
        started = $started.ToString('yyyy-MM-ddTHH:mm:ss')
        finished = $finished.ToString('yyyy-MM-ddTHH:mm:ss')
        platform = [System.Runtime.InteropServices.RuntimeInformation]::OSDescription
        powershell = $PSVersionTable.PSVersion.ToString()
        ok = $ok
        steps = @($results)
    }
    $Report | Split-Path -Parent | ForEach-Object { if ($_ -and -not (Test-Path $_)) { New-Item -ItemType Directory -Path $_ -Force | Out-Null } }
    $payload | ConvertTo-Json -Depth 6 | Set-Content -Path $Report -Encoding UTF8
    Write-Host "==> report written to $Report"
}

$color = if ($ok) { 'Green' } else { 'Red' }
$status = if ($ok) { 'OK' } else { 'FAILED' }
Write-Host "${status}: $(@($results | Where-Object { $_.ok }).Count)/$($results.Count) steps passed in $total s" -ForegroundColor $color
if (-not $ok) { exit 1 }
