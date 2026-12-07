#Requires -Version 5.1
<#
.SYNOPSIS
  z-net Windows emergency network reset script.

.DESCRIPTION
  Stops ZNetDaemon / znetd / easytier-core, removes all z-net-managed NRPT DNS
  rules, removes residual takeover routes (0.0.0.0/1, 128.0.0.0/1,
  198.18.0.0/15, 10.144.144.0/24), and flushes the Windows DNS cache.
  Automatically elevates via UAC if not already running as Administrator.
  Your z-net configuration (nodes, subscriptions, mesh settings) is preserved.
#>
[CmdletBinding()]
param()

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  Write-Host 'Requesting Administrator privileges (UAC)...'
  $argsList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"")
  $proc = Start-Process powershell.exe -Verb RunAs -PassThru -Wait -ArgumentList $argsList
  exit $proc.ExitCode
}

$ErrorActionPreference = 'Continue'

Write-Host '==> [1/4] Stopping z-net service and EasyTier processes...'
Stop-Service -Name ZNetDaemon -Force -ErrorAction SilentlyContinue
Get-Process -Name znetd, easytier-core -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue

Write-Host '==> [2/4] Removing z-net NRPT DNS rules...'
Get-DnsClientNrptRule -ErrorAction SilentlyContinue |
  Where-Object { $_.Comment -eq 'z-net-managed' } |
  ForEach-Object { Remove-DnsClientNrptRule -Name $_.Name -Force -ErrorAction SilentlyContinue }

Write-Host '==> [3/4] Removing residual takeover routes...'
& route delete 0.0.0.0 mask 128.0.0.0 2>$null | Out-Null
& route delete 128.0.0.0 mask 128.0.0.0 2>$null | Out-Null
& route delete 198.18.0.0 mask 255.254.0.0 2>$null | Out-Null
& route delete 10.144.144.0 mask 255.255.255.0 2>$null | Out-Null

Write-Host '==> [4/4] Flushing Windows DNS cache...'
& ipconfig /flushdns | Out-Null

Write-Host ''
Write-Host 'z-net emergency network reset completed. Direct internet access should now be restored.'
Write-Host 'Your z-net configuration files were NOT deleted.'
