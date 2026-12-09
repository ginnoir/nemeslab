#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Starts the per-run captures: ETW (IIS, ASP.NET, HTTP.sys, CLR loader/exceptions, kernel
  process) and a full-packet capture with pktmon, then baselines Temporary ASP.NET Files.

.DESCRIPTION
  Run it right before the attacker side runs attacker\run_scenarios.py, then run
  Stop-AndCollect.ps1. Each run gets its own folder C:\NemesLab\runs\<RunId>.
  Keep the lab on plain HTTP: the pcap is then readable by Suricata/Zeek without TLS keys.

.PARAMETER RunId
  Name of the run (default: UTC timestamp).
.PARAMETER Ports
  TCP ports to capture (default: the lab sites 80, 8081-8086).
#>
[CmdletBinding()]
param(
    [string]$RunId = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ'),
    [int[]]$Ports = @(80, 8081, 8082, 8083, 8084, 8085, 8086)
)
$ErrorActionPreference = 'Stop'
$run = "C:\NemesLab\runs\$RunId"
New-Item -ItemType Directory -Force -Path $run, "$run\etw", "$run\pcap" | Out-Null
Set-Content 'C:\NemesLab\current-run.txt' $RunId

# ------------------------------------------------------------------------------ ETW ---
$session = 'NemesLab'
logman stop $session -ets 2>$null | Out-Null
$providers = @(
    # name (for the record)                  guid                                     keywords            level
    @('ASP.NET Events',                     '{AFF081FE-0247-4275-9C4E-021F3DC1DA35}', '0xFFFFFFFF',       5),
    @('IIS: WWW Server',                    '{3A2A4E84-4C21-4981-AE10-3FDA0D9B0F83}', '0xFFFFFFFE',       5),
    @('Microsoft-Windows-IIS-Logging',      '{7E8AD27F-B271-4EA2-A783-A47BDE29143B}', '0xFFFFFFFF',       5),
    @('Microsoft-Windows-HttpService',      '{DD5EF90A-6398-47A4-AD34-4DCECDEF795F}', '0xFFFFFFFFFFFFFFFF', 5),
    # CLR: Loader (0x8) + Exception (0x8000) + Type (0x80000)? keep to Loader+Exception for size
    @('Microsoft-Windows-DotNETRuntime',    '{E13C0D23-CCBC-4E12-931B-D9CC2EEE27E4}', '0x8008',           5),
    @('Microsoft-Windows-Kernel-Process',   '{22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}', '0x50',             4)
)
logman create trace $session -ets -o "$run\etw\nemeslab.etl" -mode Circular -max 2048 -nb 64 512 -bs 1024 | Out-Null
foreach ($p in $providers) {
    logman update trace $session -ets -p $p[1] $p[2] $p[3] | Out-Null
    Write-Host ("    ETW + {0}" -f $p[0])
}

# ---------------------------------------------------------------------------- pktmon ---
pktmon stop 2>$null | Out-Null
pktmon filter remove | Out-Null
foreach ($port in $Ports) { pktmon filter add "nemeslab-$port" -t TCP -p $port | Out-Null }
pktmon start --capture --pkt-size 0 --file-name "$run\pcap\capture.etl" | Out-Null
Write-Host "    pktmon capturing TCP $($Ports -join ',')"

# --------------------------------------------------------- Temporary ASP.NET Files baseline ---
$tmpRoots = @(
    "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files",
    "$env:WINDIR\Microsoft.NET\Framework\v4.0.30319\Temporary ASP.NET Files"
) | Where-Object { Test-Path $_ }
$baseline = foreach ($r in $tmpRoots) {
    Get-ChildItem $r -Recurse -File -Force -ErrorAction SilentlyContinue | ForEach-Object {
        [pscustomobject]@{ Path = $_.FullName; Length = $_.Length; LastWriteUtc = $_.LastWriteTimeUtc.ToString('o') }
    }
}
$baseline | Export-Csv "$run\tempaspnet-baseline.csv" -NoTypeInformation

# Event-log high-water marks, so the collector can export only this run's records.
$marks = @{}
foreach ($log in 'Application', 'System', 'Security', 'Microsoft-Windows-Sysmon/Operational',
                 'Microsoft-IIS-Logging/Logs', 'Microsoft-IIS-Configuration/Operational',
                 'Microsoft-Windows-PowerShell/Operational') {
    try { $marks[$log] = (Get-WinEvent -LogName $log -MaxEvents 1 -ErrorAction Stop).RecordId } catch { $marks[$log] = 0 }
}
[pscustomobject]@{ runId = $RunId; startUtc = (Get-Date).ToUniversalTime().ToString('o'); eventMarks = $marks } |
    ConvertTo-Json -Depth 3 | Set-Content "$run\run-start.json" -Encoding utf8

Write-Host "[+] Capturing for run $RunId. Now run attacker\run_scenarios.py, then Stop-AndCollect.ps1." -ForegroundColor Green
