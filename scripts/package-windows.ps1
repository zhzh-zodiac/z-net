#Requires -Version 5.1
<#
.SYNOPSIS
  Build a portable z-net bundle for Windows x64.

.DESCRIPTION
  Builds znetd.exe, znet-cli.exe and z-net.exe in release mode and
  stages the Flutter Release directory plus the two CLIs and wintun.dll into
  a single folder that can be zipped and shipped.

.PARAMETER WintunDll
  Path to wintun.dll. When omitted, wintun.dll is looked up next to the repo
  root, in the Flutter Windows runner folder, and in the output directory.

.PARAMETER OutDir
  Output directory, relative to the repo root unless absolute.
  Defaults to dist\z-net-windows-x64.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File scripts\package-windows.ps1 -WintunDll C:\deps\wintun.dll
#>
[CmdletBinding()]
param(
  [string]$WintunDll = '',
  [string]$OutDir = 'dist\z-net-windows-x64'
)

$ErrorActionPreference = 'Stop'

$RepoRoot = Split-Path -Parent $PSScriptRoot
$FlutterRelease = Join-Path $RepoRoot 'apps\flutter\build\windows\x64\runner\Release'

Push-Location $RepoRoot
try {
  Write-Host '==> cargo build --release (znetd, znet-cli)'
  cargo build --release -p znet-daemon -p znet-cli
  if ($LASTEXITCODE -ne 0) { throw 'cargo build failed' }

  Write-Host '==> flutter build windows --release'
  Push-Location (Join-Path $RepoRoot 'apps\flutter')
  try {
    flutter build windows --release
    if ($LASTEXITCODE -ne 0) { throw 'flutter build failed' }
  }
  finally { Pop-Location }

  if (-not (Test-Path $FlutterRelease)) {
    throw "Flutter release directory not found: $FlutterRelease"
  }

  $out = if ([System.IO.Path]::IsPathRooted($OutDir)) {
    $OutDir
  } else {
    Join-Path $RepoRoot $OutDir
  }

  $serviceWasRunning = $false
  $svc = Get-Service -Name ZNetDaemon -ErrorAction SilentlyContinue
  if ($svc -and $svc.Status -ne 'Stopped') {
    $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
      throw 'ZNetDaemon service is running and locks the output directory. Re-run this script from an Administrator PowerShell.'
    }
    Write-Host '==> stopping ZNetDaemon service'
    & sc.exe stop ZNetDaemon | Out-Null
    $svc.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30))
    $serviceWasRunning = $true
  }

  $runningUi = Get-Process -Name z-net -ErrorAction SilentlyContinue
  if ($runningUi) {
    Write-Host '==> stopping running z-net.exe'
    $runningUi | Stop-Process -Force
    Start-Sleep -Milliseconds 500
  }

  try {
    if (-not $WintunDll) {
      $candidates = @(
        (Join-Path $RepoRoot 'wintun.dll'),
        (Join-Path $RepoRoot 'apps\flutter\windows\runner\wintun.dll'),
        (Join-Path $out 'wintun.dll')
      )
      $WintunDll = $candidates | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
    }
    $stagedWintun = $null
    if ($WintunDll -and (Test-Path -LiteralPath $WintunDll)) {
      $resolvedWintun = (Resolve-Path -LiteralPath $WintunDll).Path
      if ($resolvedWintun.StartsWith($out, [System.StringComparison]::OrdinalIgnoreCase)) {
        $stagedWintun = Join-Path $env:TEMP ("znet-wintun-" + [guid]::NewGuid().ToString('N') + '.dll')
        Copy-Item -LiteralPath $resolvedWintun -Destination $stagedWintun -Force
        $WintunDll = $stagedWintun
      }
    }

    if (Test-Path $out) {
      Remove-Item -LiteralPath $out -Recurse -Force
    }
    New-Item -ItemType Directory -Path $out -Force | Out-Null

    Copy-Item -Path (Join-Path $FlutterRelease '*') -Destination $out -Recurse -Force
    Copy-Item -Path (Join-Path $RepoRoot 'target\release\znetd.exe') -Destination $out -Force
    Copy-Item -Path (Join-Path $RepoRoot 'target\release\znet-cli.exe') -Destination $out -Force
    foreach ($resetScript in @('reset-network-windows.ps1', 'reset-network-windows.bat')) {
      $resetPath = Join-Path $PSScriptRoot $resetScript
      if (Test-Path -LiteralPath $resetPath) {
        Copy-Item -LiteralPath $resetPath -Destination (Join-Path $out $resetScript) -Force
      }
    }
    foreach ($etBin in @('easytier-core.exe', 'easytier-cli.exe', 'Packet.dll')) {
      $etCandidates = @(
        (Join-Path $RepoRoot $etBin),
        (Join-Path $RepoRoot (Join-Path 'easytier' $etBin))
      )
      $foundEt = $etCandidates | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
      if ($foundEt) {
        Copy-Item -LiteralPath $foundEt -Destination (Join-Path $out $etBin) -Force
        Write-Host "==> $etBin <- $foundEt"
      }
    }

    if ($WintunDll -and (Test-Path -LiteralPath $WintunDll)) {
      $dest = Join-Path $out 'wintun.dll'
      if ((Resolve-Path -LiteralPath $WintunDll).Path -ne $dest) {
        Copy-Item -LiteralPath $WintunDll -Destination $dest -Force
      }
      Write-Host "==> wintun.dll <- $WintunDll"
      if ($stagedWintun -and (Test-Path -LiteralPath $stagedWintun)) {
        Remove-Item -LiteralPath $stagedWintun -Force -ErrorAction SilentlyContinue
      }
    } else {
      throw 'wintun.dll not found. Pass -WintunDll <path>.'
    }
  }
  finally {
    if ($serviceWasRunning) {
      Write-Host '==> starting ZNetDaemon service'
      & sc.exe start ZNetDaemon | Out-Null
      (Get-Service -Name ZNetDaemon).WaitForStatus('Running', [TimeSpan]::FromSeconds(30))
    }
  }

  Write-Host ''
  Write-Host "Output: $out"
}
finally {
  Pop-Location
}
