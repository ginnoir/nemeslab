#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Returns the target to a clean pre-attack state without reverting the VM snapshot:
  stops IIS, clears Temporary ASP.NET Files, FREB output and the Sysmon archive, starts IIS.
  A snapshot revert is still the cleanest option; use this for quick re-runs.
  Logs (W3C, HTTPERR, evtx) are left in place on purpose: runs are sliced by time.
#>
$ErrorActionPreference = 'Continue'
iisreset /stop | Out-Null
foreach ($fw in 'Framework64', 'Framework') {
    $t = "$env:WINDIR\Microsoft.NET\$fw\v4.0.30319\Temporary ASP.NET Files"
    if (Test-Path $t) { Get-ChildItem $t -Force | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue }
}
Get-ChildItem 'C:\NemesLab\freb' -Recurse -File -ErrorAction SilentlyContinue | Where-Object Name -ne 'freb.xsl' | Remove-Item -Force
if (Test-Path 'C:\NemesLabSysmonArchive') {
    $empty = Join-Path $env:TEMP 'nemeslab-empty'
    New-Item -ItemType Directory -Force -Path $empty | Out-Null
    robocopy $empty 'C:\NemesLabSysmonArchive' /MIR /B /NFL /NDL /NJH /NJS | Out-Null
}
iisreset /start | Out-Null
Write-Host "[+] Lab reset." -ForegroundColor Green
