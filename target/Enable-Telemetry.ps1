#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Turns on every log source that can record a NemesIIS (CVE-2026-142748) attempt.

.DESCRIPTION
  Layer                    What gets switched on
  -----------------------  ----------------------------------------------------------------
  IIS W3C                  every standard field + custom fields: UNENCODED_URL (the raw URL as
                           received, before ASP.NET strips the (X(..)) cookieless token and before
                           decoding), HTTP_URL, X-Forwarded-For, and the response headers
                           X-NemesIIS / X-Marker / X-AspNet-Version / Content-Length.
                           Target File+ETW, so the Microsoft-IIS-Logging/Logs evtx channel fills too.
  HTTP.sys                 HTTPERR logging (requests http.sys rejects: patched-build 400s,
                           "Invalid URL", segment > 260 chars).
  FREB                     Failed Request Tracing on EVERY status 100-999, all areas, Verbose:
                           full URL, module pipeline, ASP.NET compilation, response headers.
  ASP.NET health mon.      Adds Application Lifetime events (compilation start/end, app start)
                           to the Application log next to the default 1309 error events.
  Windows audit            4688 process creation with command line, 4689 exit.
  PowerShell               ScriptBlock + Module logging (post-exploitation hand-off).
  Event channels           IIS-Configuration/Operational, IIS-Logging/Logs, WMI, TaskScheduler.
  Sysmon (optional)        target\sysmon-nemesiis.xml (process, file create, FileDelete archive of
                           the generated .vb source, image load of App_Web_*.dll, network, DNS).

.PARAMETER SysmonPath
  Path to Sysmon64.exe (from Sysinternals). If given, Sysmon is installed with the lab config.
.PARAMETER SkipHealthMonitoring
  Do not edit the machine-level root web.config files.
#>
[CmdletBinding()]
param(
    [string]$SysmonPath,
    [switch]$SkipHealthMonitoring
)
$ErrorActionPreference = 'Stop'
Import-Module WebAdministration
$lab = 'C:\NemesLab'
New-Item -ItemType Directory -Force -Path $lab | Out-Null
$appHost = 'MACHINE/WEBROOT/APPHOST'

# --------------------------------------------------------------------------- IIS W3C ---
Write-Host "[*] IIS W3C logging: all fields + custom fields, File+ETW" -ForegroundColor Cyan
$flags = 'Date,Time,ClientIP,UserName,SiteName,ComputerName,ServerIP,Method,UriStem,UriQuery,' +
         'HttpStatus,Win32Status,BytesSent,BytesRecv,TimeTaken,ServerPort,UserAgent,Cookie,' +
         'Referer,ProtocolVersion,Host,HttpSubStatus'
$custom = @(
    @{ logFieldName = 'x-unencoded-url';   sourceName = 'UNENCODED_URL';   sourceType = 'ServerVariable' },
    @{ logFieldName = 'x-http-url';        sourceName = 'HTTP_URL';        sourceType = 'ServerVariable' },
    @{ logFieldName = 'x-forwarded-for';   sourceName = 'X-Forwarded-For'; sourceType = 'RequestHeader'  },
    @{ logFieldName = 'x-resp-nemesiis';   sourceName = 'X-NemesIIS';      sourceType = 'ResponseHeader' },
    @{ logFieldName = 'x-resp-marker';     sourceName = 'X-Marker';        sourceType = 'ResponseHeader' },
    @{ logFieldName = 'x-resp-aspnetver';  sourceName = 'X-AspNet-Version'; sourceType = 'ResponseHeader' },
    @{ logFieldName = 'x-resp-length';     sourceName = 'Content-Length';  sourceType = 'ResponseHeader' }
)
$targets = @("system.applicationHost/sites/siteDefaults/logFile") +
           (Get-Website | ForEach-Object { "system.applicationHost/sites/site[@name='$($_.Name)']/logFile" })
foreach ($f in $targets) {
    Set-WebConfigurationProperty -PSPath $appHost -Filter $f -Name logFormat      -Value 'W3C'
    Set-WebConfigurationProperty -PSPath $appHost -Filter $f -Name logExtFileFlags -Value $flags
    Set-WebConfigurationProperty -PSPath $appHost -Filter $f -Name logTargetW3C   -Value 'File,ETW'
    Set-WebConfigurationProperty -PSPath $appHost -Filter $f -Name period         -Value 'Hourly'
    Clear-WebConfiguration -PSPath $appHost -Filter "$f/customFields" -ErrorAction SilentlyContinue
    Set-WebConfigurationProperty -PSPath $appHost -Filter "$f/customFields" -Name maxCustomFieldLength -Value 8192 -ErrorAction SilentlyContinue
    foreach ($c in $custom) {
        Add-WebConfigurationProperty -PSPath $appHost -Filter "$f/customFields" -Name '.' -Value $c
    }
}
# UTF-8 logging (default on IIS 7.5+, set explicitly): U+2028 and the curly quotes land as UTF-8.
Set-WebConfigurationProperty -PSPath $appHost -Filter 'system.applicationHost/log' -Name 'centralLogFileMode' -Value 'Site'
& "$env:WINDIR\System32\inetsrv\appcmd.exe" set config -section:system.applicationHost/log /logInUTF8:"True" /commit:apphost | Out-Null

# ------------------------------------------------------------------------- HTTP.sys ---
Write-Host "[*] HTTPERR logging" -ForegroundColor Cyan
$http = 'HKLM:\SYSTEM\CurrentControlSet\Services\HTTP\Parameters'
New-ItemProperty -Path $http -Name EnableErrorLogging -PropertyType DWord -Value 1 -Force | Out-Null
New-ItemProperty -Path $http -Name ErrorLogFileTruncateSize -PropertyType DWord -Value 0x40000000 -Force | Out-Null

# ----------------------------------------------------------------------------- FREB ---
Write-Host "[*] Failed Request Tracing: all sites, status 100-999, Verbose" -ForegroundColor Cyan
# Every registered trace provider with every one of its areas (read from the server, so a
# provider that is not installed is never referenced).
$providers = Get-WebConfiguration -PSPath $appHost -Filter 'system.webServer/tracing/traceProviderDefinitions/add' |
    ForEach-Object {
        $areas = ($_.areas.Collection | ForEach-Object { $_.name }) -join ','
        @{ provider = $_.name; areas = $areas; verbosity = 'Verbose' }
    }
$tfr = 'system.webServer/tracing/traceFailedRequests'
foreach ($site in Get-Website) {
    $n = $site.Name
    $s = "system.applicationHost/sites/site[@name='$n']/traceFailedRequestsLogging"
    Set-WebConfigurationProperty -PSPath $appHost -Filter $s -Name enabled     -Value $true
    Set-WebConfigurationProperty -PSPath $appHost -Filter $s -Name maxLogFiles -Value 5000
    Set-WebConfigurationProperty -PSPath $appHost -Filter $s -Name directory   -Value "$lab\freb"
    # The rule goes into applicationHost.config <location path="site">, never a site web.config:
    # adding a web.config to the stock site would change the case under test.
    Clear-WebConfiguration -PSPath $appHost -Location $n -Filter $tfr -ErrorAction SilentlyContinue
    Add-WebConfigurationProperty -PSPath $appHost -Location $n -Filter $tfr -Name '.' -Value @{ path = '*' }
    foreach ($p in $providers) {
        Add-WebConfigurationProperty -PSPath $appHost -Location $n -Filter "$tfr/add[@path='*']/traceAreas" -Name '.' -Value $p
    }
    Set-WebConfigurationProperty -PSPath $appHost -Location $n -Filter "$tfr/add[@path='*']/failureDefinitions" -Name statusCodes -Value '100-999'
    Set-WebConfigurationProperty -PSPath $appHost -Location $n -Filter "$tfr/add[@path='*']/failureDefinitions" -Name verbosity   -Value 'Ignore'
}
New-Item -ItemType Directory -Force -Path "$lab\freb" | Out-Null

# -------------------------------------------------------------- ASP.NET health monitoring ---
if (-not $SkipHealthMonitoring) {
    Write-Host "[*] ASP.NET health monitoring: + Application Lifetime events (root web.config)" -ForegroundColor Cyan
    foreach ($fw in 'Framework', 'Framework64') {
        $cfg = Join-Path $env:WINDIR "Microsoft.NET\$fw\v4.0.30319\Config\web.config"
        if (-not (Test-Path $cfg)) { continue }
        if (-not (Test-Path "$cfg.nemeslab.bak")) { Copy-Item $cfg "$cfg.nemeslab.bak" }
        [xml]$x = Get-Content $cfg -Raw
        $rules = $x.SelectSingleNode('/configuration/system.web/healthMonitoring/rules')
        if ($rules -and -not $rules.SelectSingleNode("add[@name='NemesLab Lifetime']")) {
            foreach ($r in @(@{n='NemesLab Lifetime'; e='Application Lifetime Events'},
                             @{n='NemesLab All Errors'; e='All Errors'})) {
                $node = $x.CreateElement('add')
                $node.SetAttribute('name', $r.n)
                $node.SetAttribute('eventName', $r.e)
                $node.SetAttribute('provider', 'EventLogProvider')
                $node.SetAttribute('profile', 'Default')
                $node.SetAttribute('minInstances', '1')
                $node.SetAttribute('maxLimit', 'Infinite')
                $node.SetAttribute('minInterval', '00:00:00')
                [void]$rules.AppendChild($node)
            }
            $x.Save($cfg)
            Write-Host "    patched $cfg (backup: $cfg.nemeslab.bak)"
        }
    }
}

# --------------------------------------------------------------------- Windows audit ---
Write-Host "[*] Process creation auditing (4688 + command line)" -ForegroundColor Cyan
auditpol /set /subcategory:"Process Creation" /success:enable /failure:enable | Out-Null
auditpol /set /subcategory:"Process Termination" /success:enable | Out-Null
$audit = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit'
New-Item -Path $audit -Force | Out-Null
New-ItemProperty -Path $audit -Name ProcessCreationIncludeCmdLine_Enabled -PropertyType DWord -Value 1 -Force | Out-Null
wevtutil sl Security /ms:1073741824 | Out-Null

Write-Host "[*] PowerShell ScriptBlock + Module logging" -ForegroundColor Cyan
$ps = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell'
New-Item -Path "$ps\ScriptBlockLogging" -Force | Out-Null
New-ItemProperty -Path "$ps\ScriptBlockLogging" -Name EnableScriptBlockLogging -PropertyType DWord -Value 1 -Force | Out-Null
New-Item -Path "$ps\ModuleLogging\ModuleNames" -Force | Out-Null
New-ItemProperty -Path "$ps\ModuleLogging" -Name EnableModuleLogging -PropertyType DWord -Value 1 -Force | Out-Null
New-ItemProperty -Path "$ps\ModuleLogging\ModuleNames" -Name '*' -PropertyType String -Value '*' -Force | Out-Null

# -------------------------------------------------------------------- Event channels ---
Write-Host "[*] Enabling event channels" -ForegroundColor Cyan
foreach ($ch in 'Microsoft-IIS-Configuration/Operational', 'Microsoft-IIS-Logging/Logs',
                'Microsoft-Windows-WMI-Activity/Operational', 'Microsoft-Windows-TaskScheduler/Operational',
                'Microsoft-Windows-PowerShell/Operational') {
    wevtutil sl "$ch" /e:true /ms:268435456 2>$null
    if ($LASTEXITCODE -ne 0) { Write-Warning "channel not present: $ch" }
}
wevtutil sl Application /ms:268435456 | Out-Null
wevtutil sl System /ms:268435456 | Out-Null

# --------------------------------------------------------------------------- Sysmon ---
if ($SysmonPath) {
    Write-Host "[*] Installing Sysmon with the lab config" -ForegroundColor Cyan
    $cfg = Join-Path $PSScriptRoot 'sysmon-nemesiis.xml'
    # FileDelete copies land in C:\NemesLabSysmonArchive (set in the XML). Sysmon ACLs that folder
    # to SYSTEM; Stop-AndCollect.ps1 reads it in backup mode (robocopy /B).
    if (Get-Service Sysmon64 -ErrorAction SilentlyContinue) { & $SysmonPath -c $cfg }
    else { & $SysmonPath -accepteula -i $cfg }
    wevtutil sl 'Microsoft-Windows-Sysmon/Operational' /ms:1073741824 | Out-Null
} else {
    Write-Warning "No -SysmonPath: skipping Sysmon. Process lineage still comes from 4688; the FileDelete archive of the generated .vb source will be missing."
}

Write-Host "[*] Restarting IIS to apply logging config" -ForegroundColor Cyan
iisreset /restart | Out-Null
Write-Host "[+] Telemetry on. Snapshot the VM now ('telemetry-ready')." -ForegroundColor Green
