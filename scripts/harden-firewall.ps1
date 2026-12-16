# Run from an elevated (Administrator) PowerShell:  powershell -ExecutionPolicy Bypass -File scripts\harden-firewall.ps1
# Limits Vertex Sentry's inbound exposure to the local office subnet. Undo: scripts\harden-firewall.ps1 -Undo
param([switch]$Undo)
$ErrorActionPreference = 'Stop'
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Error 'Run this from an Administrator PowerShell.'; exit 1
}
if ($Undo) {
    Set-NetFirewallRule -DisplayName 'Python' -RemoteAddress Any
    Remove-NetFirewallRule -DisplayName 'Vertex Sentry HTTPS (office)' -ErrorAction SilentlyContinue
    Enable-NetFirewallRule -DisplayName 'Pulse Network Monitor QA' -ErrorAction SilentlyContinue
    Write-Host 'Reverted.'; exit 0
}
# 1. python.exe rules: only the local subnet may reach the DNS forwarder and the sensor listeners.
Set-NetFirewallRule -DisplayName 'Python' -RemoteAddress LocalSubnet
# 2. HTTPS dashboard for the office, local subnet only.
if (-not (Get-NetFirewallRule -DisplayName 'Vertex Sentry HTTPS (office)' -ErrorAction SilentlyContinue)) {
    New-NetFirewallRule -DisplayName 'Vertex Sentry HTTPS (office)' -Direction Inbound -Action Allow `
        -Protocol TCP -LocalPort 3443 -RemoteAddress LocalSubnet -Profile Any | Out-Null
}
# 3. Plain HTTP on 3000 is loopback-only once HTTPS is on, so the open rule is no longer needed.
Disable-NetFirewallRule -DisplayName 'Pulse Network Monitor QA' -ErrorAction SilentlyContinue
Get-NetFirewallRule -DisplayName 'Python','Vertex Sentry HTTPS (office)','Pulse Network Monitor QA' |
    ForEach-Object { '{0} | enabled={1} | remote={2}' -f $_.DisplayName, $_.Enabled, (($_ | Get-NetFirewallAddressFilter).RemoteAddress -join ',') }
