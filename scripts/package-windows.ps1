#Requires -Version 5.1
<#
.SYNOPSIS
  Build a portable z-net bundle for Windows x64.

.DESCRIPTION
  Builds znetd.exe, znet-cli.exe and znet_flutter.exe in release mode and
  stages the Flutter Release directory plus the two CLIs and wintun.dll into
  a single folder that can be zipped and shipped.

.PARAMETER WintunDll
  Path to wintun.dll. When omitted, wintun.dll is looked up next to the repo
  root, in the Flutter Windows runner folder, and in the output directory.

.PARAMETER OutDir
  Output directory, relative to the repo root unless absolute.
  Defaults to dist\z-net-windows-x64.

.PARAMETER EasyTierDir
  Directory containing easytier-core.exe and easytier-cli.exe. When omitted, the
  script looks in D:\tools\easytier, the repo root and finally on PATH.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File scripts\package-windows.ps1 -WintunDll C:\deps\wintun.dll
#>
[CmdletBinding()]
param(
  [string]$WintunDll = '',
  [string]$OutDir = 'dist\z-net-windows-x64',
  [string]$EasyTierDir = ''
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
  if (Test-Path $out) {
    Remove-Item -LiteralPath $out -Recurse -Force
  }
  New-Item -ItemType Directory -Path $out -Force | Out-Null

  Copy-Item -Path (Join-Path $FlutterRelease '*') -Destination $out -Recurse -Force
  Copy-Item -Path (Join-Path $RepoRoot 'target\release\znetd.exe') -Destination $out -Force
  Copy-Item -Path (Join-Path $RepoRoot 'target\release\znet-cli.exe') -Destination $out -Force

  if (-not $WintunDll) {
    $candidates = @(
      (Join-Path $RepoRoot 'wintun.dll'),
      (Join-Path $RepoRoot 'apps\flutter\windows\runner\wintun.dll'),
      (Join-Path $out 'wintun.dll')
    )
    $WintunDll = $candidates | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
  }
  if ($WintunDll -and (Test-Path -LiteralPath $WintunDll)) {
    $dest = Join-Path $out 'wintun.dll'
    if ((Resolve-Path -LiteralPath $WintunDll).Path -ne $dest) {
      Copy-Item -LiteralPath $WintunDll -Destination $dest -Force
    }
    Write-Host "==> wintun.dll <- $WintunDll"
  } else {
    Write-Warning 'wintun.dll not found; real TUN mode will be unavailable. Pass -WintunDll <path>.'
  }

  function Resolve-EasyTierBinary([string]$Name) {
    $candidates = @()
    if ($EasyTierDir) { $candidates += (Join-Path $EasyTierDir $Name) }
    $candidates += (Join-Path 'D:\tools\easytier' $Name)
    $candidates += (Join-Path $RepoRoot $Name)
    if ($env:LOCALAPPDATA) {
      $wingetMatches = Get-ChildItem -Path (Join-Path $env:LOCALAPPDATA 'Microsoft\WinGet\Packages\EasyTier.EasyTier_*') -Filter $Name -Recurse -ErrorAction SilentlyContinue
      foreach ($m in $wingetMatches) { $candidates += $m.FullName }
    }
    foreach ($candidate in $candidates) {
      if (Test-Path -LiteralPath $candidate) { return $candidate }
    }
    $command = Get-Command $Name -ErrorAction SilentlyContinue
    if ($command) { return $command.Source }
    return $null
  }

  $resolvedEtDir = $null
  foreach ($exe in @('easytier-core.exe', 'easytier-cli.exe')) {
    $source = Resolve-EasyTierBinary $exe
    if (-not $source) {
      Write-Warning "$exe not found; EasyTier Mesh networking will be unavailable. Pass -EasyTierDir <path>."
      continue
    }
    if (-not $resolvedEtDir) { $resolvedEtDir = Split-Path -Parent $source }
    $dest = Join-Path $out $exe
    if ((Resolve-Path -LiteralPath $source).Path -ne $dest) {
      Copy-Item -LiteralPath $source -Destination $dest -Force
    }
    Write-Host "==> $exe <- $source"
  }

  # Copy EasyTier companion DLLs (e.g. Packet.dll) so easytier-core.exe does not fail with 0xC0000135.
  if ($resolvedEtDir -and (Test-Path -LiteralPath $resolvedEtDir)) {
    foreach ($dll in (Get-ChildItem -Path $resolvedEtDir -Filter '*.dll' -ErrorAction SilentlyContinue)) {
      $dest = Join-Path $out $dll.Name
      if ($dll.Name -ieq 'wintun.dll' -and (Test-Path -LiteralPath $dest)) { continue }
      if ((Resolve-Path -LiteralPath $dll.FullName).Path -ne $dest) {
        Copy-Item -LiteralPath $dll.FullName -Destination $dest -Force
      }
      Write-Host "==> $($dll.Name) <- $($dll.FullName)"
    }
  }

  Write-Host ''
  Write-Host "Output: $out"
}
finally {
  Pop-Location
}