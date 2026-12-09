#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Stops the captures and gathers every artifact of the run into one folder + zip.

.DESCRIPTION
  Collected into C:\NemesLab\runs\<RunId>\ :
    iis\             W3C logs for every site (log buffer flushed first)
    httperr\         HTTP.sys error logs
    freb\            Failed Request Tracing XML (+ freb.xsl to open them in a browser)
    evtx\            this run's records from Application, System, Security, Sysmon,
                     IIS-Logging/Logs, IIS-Configuration, PowerShell (full channel exports too)
    etw\             nemeslab.etl (+ a .csv rendering via tracerpt)
    pcap\            capture.etl and capture.pcapng (pktmon etl2pcap)
    tempaspnet\      NEW/CHANGED files in Temporary ASP.NET Files since Start-Capture
                     (App_Web_*.dll, *.compiled, hash\hash.web ...), with SHA-256
    sysmon-archive\  generated .vb/.cmdline the FileDelete rule saved before ASP.NET deleted them
    memory\          optional w3wp.exe full dump (-ProcDumpPath)
    state\           System.Web.dll version, hotfixes, loaded modules of each w3wp.exe,
                     app pools, applicationHost.config, running processes
    manifest.csv     path + SHA-256 + size of everything above

.PARAMETER ProcDumpPath
  Path to procdump64.exe. If given, every w3wp.exe gets a full memory dump (the injected
  assembly lives in that process).
#>
[CmdletBinding()]
param([string]$ProcDumpPath)
$ErrorActionPreference = 'Continue'
$RunId = (Get-Content 'C:\NemesLab\current-run.txt' -ErrorAction Stop).Trim()
$run = "C:\NemesLab\runs\$RunId"
$start = Get-Content "$run\run-start.json" -Raw | ConvertFrom-Json
Write-Host "[*] Collecting run $RunId" -ForegroundColor Cyan
foreach ($d in 'iis', 'httperr', 'freb', 'evtx', 'tempaspnet', 'sysmon-archive', 'memory', 'state') {
    New-Item -ItemType Directory -Force -Path "$run\$d" | Out-Null
}

# ------------------------------------------------------------------ live state first ---
# Modules of each worker BEFORE anything restarts it: App_Web_*.dll shows up mapped here.
Get-CimInstance Win32_Process -Filter "Name='w3wp.exe'" | ForEach-Object {
    $procId = $_.ProcessId
    $cmd = $_.CommandLine
    try {
        (Get-Process -Id $procId).Modules | Select-Object @{n='Pid';e={$procId}}, @{n='WorkerCmd';e={$cmd}}, ModuleName, FileName, Size
    } catch { }
} | Export-Csv "$run\state\w3wp-modules.csv" -NoTypeInformation
Get-CimInstance Win32_Process | Select-Object ProcessId, ParentProcessId, Name, CommandLine, CreationDate |
    Export-Csv "$run\state\processes.csv" -NoTypeInformation

if ($ProcDumpPath) {
    Get-Process w3wp -ErrorAction SilentlyContinue | ForEach-Object {
        & $ProcDumpPath -accepteula -ma $_.Id "$run\memory\w3wp_$($_.Id).dmp" | Out-Null
    }
}

# --------------------------------------------------------------------- stop captures ---
logman stop NemesLab -ets | Out-Null
pktmon stop | Out-Null
pktmon etl2pcap "$run\pcap\capture.etl" --out "$run\pcap\capture.pcapng" | Out-Null
pktmon filter remove | Out-Null
tracerpt "$run\etw\nemeslab.etl" -o "$run\etw\nemeslab.csv" -of CSV -y 2>$null | Out-Null

# ------------------------------------------------------------------------- IIS logs ---
netsh http flush logbuffer | Out-Null
Start-Sleep -Seconds 2
Import-Module WebAdministration
foreach ($site in Get-Website) {
    $dir = [Environment]::ExpandEnvironmentVariables($site.logFile.directory)
    $src = Join-Path $dir "W3SVC$($site.id)"
    if (Test-Path $src) {
        $dst = "$run\iis\W3SVC$($site.id)_$($site.name -replace '[^\w-]','_')"
        New-Item -ItemType Directory -Force -Path $dst | Out-Null
        Get-ChildItem $src -File | Where-Object LastWriteTimeUtc -ge ([datetime]$start.startUtc).AddHours(-1) |
            Copy-Item -Destination $dst
    }
}
Copy-Item "$env:WINDIR\System32\LogFiles\HTTPERR\*" "$run\httperr" -ErrorAction SilentlyContinue

# ----------------------------------------------------------------------------- FREB ---
Get-ChildItem 'C:\NemesLab\freb' -Recurse -File -ErrorAction SilentlyContinue |
    Where-Object LastWriteTimeUtc -ge ([datetime]$start.startUtc) | ForEach-Object {
        $rel = $_.FullName.Substring('C:\NemesLab\freb'.Length).TrimStart('\')
        $dst = Join-Path "$run\freb" $rel
        New-Item -ItemType Directory -Force -Path (Split-Path $dst) | Out-Null
        Copy-Item $_.FullName $dst
    }
Get-ChildItem 'C:\NemesLab\freb' -Recurse -Filter 'freb.xsl' | Select-Object -First 1 | Copy-Item -Destination "$run\freb"

# ----------------------------------------------------------------------------- evtx ---
foreach ($p in $start.eventMarks.PSObject.Properties) {
    $log = $p.Name; $mark = [int64]$p.Value
    $safe = $log -replace '[\\/ ]', '_'
    # Records of this run only, plus a full export of the channel for context.
    wevtutil epl "$log" "$run\evtx\$safe.run.evtx" "/q:*[System[EventRecordID>$mark]]" /ow:true 2>$null
    wevtutil epl "$log" "$run\evtx\$safe.full.evtx" /ow:true 2>$null
}
# Quick-look extract of the ASP.NET web events (1309 errors, 1305/1003/1004 lifetime).
Get-WinEvent -FilterHashtable @{ LogName = 'Application'; StartTime = [datetime]$start.startUtc } -ErrorAction SilentlyContinue |
    Where-Object { $_.ProviderName -like 'ASP.NET*' } |
    Select-Object TimeCreated, Id, LevelDisplayName, ProviderName, Message |
    Export-Csv "$run\evtx\aspnet-events.csv" -NoTypeInformation

# ------------------------------------------------------ Temporary ASP.NET Files delta ---
$baseline = @{}
Import-Csv "$run\tempaspnet-baseline.csv" | ForEach-Object { $baseline[$_.Path] = $_.LastWriteUtc }
$tmpRoots = @(
    "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files",
    "$env:WINDIR\Microsoft.NET\Framework\v4.0.30319\Temporary ASP.NET Files"
) | Where-Object { Test-Path $_ }
foreach ($r in $tmpRoots) {
    $tag = if ($r -match 'Framework64') { 'Framework64' } else { 'Framework' }
    Get-ChildItem $r -Recurse -File -Force -ErrorAction SilentlyContinue | Where-Object {
        -not $baseline.ContainsKey($_.FullName) -or $baseline[$_.FullName] -ne $_.LastWriteTimeUtc.ToString('o')
    } | ForEach-Object {
        $dst = Join-Path "$run\tempaspnet\$tag" $_.FullName.Substring($r.Length).TrimStart('\')
        New-Item -ItemType Directory -Force -Path (Split-Path $dst) | Out-Null
        Copy-Item $_.FullName $dst -ErrorAction SilentlyContinue   # in-use DLLs: shadow copies are readable
    }
}

# ------------------------------------------------------------------ Sysmon archive ---
if (Test-Path 'C:\NemesLabSysmonArchive') {
    robocopy 'C:\NemesLabSysmonArchive' "$run\sysmon-archive" /E /B /NFL /NDL /NJH /NJS | Out-Null
}

# ---------------------------------------------------------------------------- state ---
$sw = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\System.Web.dll'
[pscustomobject]@{
    systemWeb64 = (Get-Item $sw -ErrorAction SilentlyContinue).VersionInfo.FileVersion
    systemWeb32 = (Get-Item ($sw -replace 'Framework64', 'Framework') -ErrorAction SilentlyContinue).VersionInfo.FileVersion
    hotfixes    = @(Get-HotFix | ForEach-Object HotFixID)
    collectedUtc = (Get-Date).ToUniversalTime().ToString('o')
} | ConvertTo-Json | Set-Content "$run\state\patch-state.json" -Encoding utf8
Copy-Item "$env:WINDIR\System32\inetsrv\config\applicationHost.config" "$run\state\" -ErrorAction SilentlyContinue
Get-ChildItem 'IIS:\AppPools' | Select-Object Name, State, managedRuntimeVersion, managedPipelineMode, enable32BitAppOnWin64 |
    Export-Csv "$run\state\apppools.csv" -NoTypeInformation
Get-ChildItem "$env:WINDIR\WinSxS" -Directory -Filter '*netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.*' |
    Select-Object Name, LastWriteTimeUtc | Export-Csv "$run\state\winsxs-webadmin.csv" -NoTypeInformation

# ------------------------------------------------------------------------- manifest ---
Get-ChildItem $run -Recurse -File | Where-Object Name -ne 'manifest.csv' | ForEach-Object {
    [pscustomobject]@{ Path = $_.FullName.Substring($run.Length + 1); Bytes = $_.Length
                       SHA256 = (Get-FileHash $_.FullName -Algorithm SHA256).Hash }
} | Export-Csv "$run\manifest.csv" -NoTypeInformation

$zip = "C:\NemesLab\runs\$RunId.zip"
Compress-Archive -Path "$run\*" -DestinationPath $zip -Force -ErrorAction SilentlyContinue
if (-not (Test-Path $zip)) { Write-Warning "Compress-Archive failed (files > 2 GB, e.g. memory dumps?). The folder $run is complete." }
Write-Host "[+] Run $RunId collected: $run  ($zip)" -ForegroundColor Green
Write-Host "    Restore a clean snapshot (or run Reset-Lab.ps1) before the next run: the PoC page" -ForegroundColor Green
Write-Host "    stays compiled in Temporary ASP.NET Files until the app restarts." -ForegroundColor Green
