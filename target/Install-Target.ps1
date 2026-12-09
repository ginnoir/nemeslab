#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Builds the NemesIIS (CVE-2026-142748) detection-lab target on a Windows Server VM.

.DESCRIPTION
  Installs IIS + ASP.NET 4.x, leaves the stock "Default Web Site" exactly as shipped (the
  vulnerable configuration), and optionally adds control/variant sites on extra ports so the
  same attack produces the "blocked" telemetry for each mitigation the PoC README describes:

    Port  Site                     Purpose (README result on an unpatched host)
    ----  -----------------------  ---------------------------------------------------------
      80  Default Web Site         stock, VULNERABLE            -> 200 + NEMESIIS-RCE marker
    8081  nemes-tf48               <httpRuntime targetFramework="4.8"/>   -> 404, no marker
    8082  nemes-csharp             <compilation defaultLanguage="c#"/>    -> 500 after compile
    8083  nemes-classic            Classic pipeline app pool              -> 500, no marker
    8084  nemes-32bit              32-bit app pool (Framework\ not 64)    -> 200 + marker
    8085  nemes-nocookieless       <sessionState cookieless="UseCookies"/> -> 200 + marker
    8086  nemes-legacypathoff      VulnCheck's interim fix: appSettings
                                   AppContext.SetSwitch:Switch.System.IO.UseLegacyPathHandling=false
                                   (untested by the PoC author; the lab settles it)

  All variant roots sit at depth 2 (C:\inetpub\<name>) like wwwroot, so the PoC's eight
  "/..." segments reach C:\ the same way.

  Run this ONLY on an isolated, snapshot-able lab VM that is NOT patched with the
  2026-12-08 .NET Framework cumulative update. Take a VM snapshot after this script and
  after Enable-Telemetry.ps1 so every run starts clean.

.PARAMETER Variants
  Also create the control/variant sites (recommended).
.PARAMETER AllowPatched
  Continue even when System.Web.dll already carries the fix (to record patched telemetry).
#>
[CmdletBinding()]
param(
    [switch]$Variants,
    [switch]$AllowPatched
)
$ErrorActionPreference = 'Stop'

Write-Host "[*] Installing IIS + ASP.NET 4.x role services" -ForegroundColor Cyan
$features = @(
    'Web-Server', 'Web-WebServer', 'Web-Common-Http', 'Web-Default-Doc', 'Web-Static-Content',
    'Web-Http-Errors', 'Web-Http-Logging', 'Web-Custom-Logging', 'Web-Log-Libraries',
    'Web-Request-Monitor', 'Web-Http-Tracing',            # FREB
    'Web-Asp-Net45', 'Web-Net-Ext45', 'Web-ISAPI-Ext', 'Web-ISAPI-Filter',
    'Web-Mgmt-Console', 'Web-Scripting-Tools'
)
if (Get-Command Install-WindowsFeature -ErrorAction SilentlyContinue) {
    Install-WindowsFeature -Name $features -IncludeManagementTools | Out-Null
} else {
    # Client SKU fallback (Windows 10/11): optional-feature names differ.
    $client = 'IIS-WebServerRole','IIS-WebServer','IIS-CommonHttpFeatures','IIS-DefaultDocument',
              'IIS-StaticContent','IIS-HttpErrors','IIS-HttpLogging','IIS-CustomLogging',
              'IIS-LoggingLibraries','IIS-RequestMonitor','IIS-HttpTracing','IIS-ASPNET45',
              'IIS-NetFxExtensibility45','IIS-ISAPIExtensions','IIS-ISAPIFilter',
              'IIS-ManagementConsole','IIS-ManagementScriptingTools','NetFx4Extended-ASPNET45'
    Enable-WindowsOptionalFeature -Online -All -NoRestart -FeatureName $client | Out-Null
}
Import-Module WebAdministration

# --- Patch state ------------------------------------------------------------------------
$sysweb = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\System.Web.dll'
if (-not (Test-Path $sysweb)) { $sysweb = Join-Path $env:WINDIR 'Microsoft.NET\Framework\v4.0.30319\System.Web.dll' }
$ver = [Version](Get-Item $sysweb).VersionInfo.FileVersionRaw
# Fixed builds per the PoC README (from Microsoft's update file lists).
$fixed = @{ '4.8.1' = [Version]'4.8.9366.0'; '4.8' = [Version]'4.8.4813.0'; '4.7' = [Version]'4.7.4152.0' }
$line = if ($ver.Major -eq 4 -and $ver.Minor -eq 8 -and $ver.Build -ge 9000) { '4.8.1' }
        elseif ($ver.Major -eq 4 -and $ver.Minor -eq 8) { '4.8' }
        elseif ($ver.Major -eq 4 -and $ver.Minor -eq 7) { '4.7' } else { $null }
$patched = $line -and ($ver -ge $fixed[$line])
Write-Host ("[*] System.Web.dll {0} (line {1}) -> {2}" -f $ver, $line, ($(if ($patched) {'PATCHED'} else {'unpatched / unknown'})))
if ($patched -and -not $AllowPatched) {
    throw "System.Web.dll carries the December 2026 fix. Use an unpatched snapshot, or pass -AllowPatched to record patched-host telemetry."
}

# --- WinSxS component the PoC lands in --------------------------------------------------
$sxs = Get-ChildItem "$env:WINDIR\WinSxS" -Directory -Filter '*netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.*' -ErrorAction SilentlyContinue
if (-not $sxs) {
    Write-Warning "No *netfx4-aspnet_webadmin* WinSxS directory found: the PoC has nothing to compile on this build."
} else {
    $sxs | ForEach-Object { Write-Host "    WinSxS target candidate: $($_.Name)" }
}

# --- Stock default site: make sure nothing has been added -------------------------------
$wwwroot = 'C:\inetpub\wwwroot'
if (Test-Path "$wwwroot\web.config") {
    Write-Warning "$wwwroot\web.config exists. The stock vulnerable case has NO web.config; rename it if you did not add it on purpose."
}
Set-ItemProperty 'IIS:\AppPools\DefaultAppPool' -Name managedRuntimeVersion -Value 'v4.0'
Set-ItemProperty 'IIS:\AppPools\DefaultAppPool' -Name managedPipelineMode -Value 0   # Integrated

# --- Variant/control sites --------------------------------------------------------------
function New-LabSite {
    param([string]$Name, [int]$Port, [string]$WebConfig, [hashtable]$Pool = @{})
    $root = "C:\inetpub\$Name"
    New-Item -ItemType Directory -Force -Path $root | Out-Null
    Set-Content -Path "$root\index.htm" -Value "<html><body>$Name</body></html>" -Encoding ascii
    if ($WebConfig) { Set-Content -Path "$root\web.config" -Value $WebConfig -Encoding utf8 }
    if (-not (Test-Path "IIS:\AppPools\$Name")) { New-WebAppPool -Name $Name | Out-Null }
    Set-ItemProperty "IIS:\AppPools\$Name" -Name managedRuntimeVersion -Value 'v4.0'
    foreach ($k in $Pool.Keys) { Set-ItemProperty "IIS:\AppPools\$Name" -Name $k -Value $Pool[$k] }
    if (Get-Website -Name $Name) { Remove-Website -Name $Name }
    New-Website -Name $Name -Port $Port -PhysicalPath $root -ApplicationPool $Name | Out-Null
    New-NetFirewallRule -DisplayName "NemesLab $Name" -Direction Inbound -Protocol TCP -LocalPort $Port -Action Allow -ErrorAction SilentlyContinue | Out-Null
    Write-Host "    + $Name on :$Port"
}

if ($Variants) {
    Write-Host "[*] Creating control/variant sites" -ForegroundColor Cyan
    $wc = { param($inner) "<?xml version=`"1.0`" encoding=`"utf-8`"?>`r`n<configuration>`r`n  <system.web>`r`n    $inner`r`n  </system.web>`r`n</configuration>" }
    New-LabSite -Name 'nemes-tf48'          -Port 8081 -WebConfig (& $wc '<httpRuntime targetFramework="4.8" />')
    New-LabSite -Name 'nemes-csharp'        -Port 8082 -WebConfig (& $wc '<compilation defaultLanguage="c#" />')
    New-LabSite -Name 'nemes-classic'       -Port 8083 -Pool @{ managedPipelineMode = 1 }
    New-LabSite -Name 'nemes-32bit'         -Port 8084 -Pool @{ enable32BitAppOnWin64 = $true }
    New-LabSite -Name 'nemes-nocookieless'  -Port 8085 -WebConfig (& $wc '<sessionState cookieless="UseCookies" />')
    $legacyOff = "<?xml version=`"1.0`" encoding=`"utf-8`"?>`r`n<configuration>`r`n  <appSettings>`r`n" +
                 "    <add key=`"AppContext.SetSwitch:Switch.System.IO.UseLegacyPathHandling`" value=`"false`" />`r`n" +
                 "  </appSettings>`r`n</configuration>"
    New-LabSite -Name 'nemes-legacypathoff' -Port 8086 -WebConfig $legacyOff
}

New-NetFirewallRule -DisplayName 'NemesLab HTTP 80' -Direction Inbound -Protocol TCP -LocalPort 80 -Action Allow -ErrorAction SilentlyContinue | Out-Null

# --- Lab metadata -----------------------------------------------------------------------
New-Item -ItemType Directory -Force -Path 'C:\NemesLab' | Out-Null
[pscustomobject]@{
    host          = $env:COMPUTERNAME
    os            = (Get-CimInstance Win32_OperatingSystem).Caption
    osBuild       = [Environment]::OSVersion.Version.ToString()
    systemWeb     = $ver.ToString()
    netfxRelease  = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full').Release
    patched       = [bool]$patched
    winsxsTargets = @($sxs | ForEach-Object Name)
    hotfixes      = @(Get-HotFix | Sort-Object InstalledOn | ForEach-Object { "$($_.HotFixID) $($_.InstalledOn)" })
    builtUtc      = (Get-Date).ToUniversalTime().ToString('o')
} | ConvertTo-Json -Depth 3 | Set-Content 'C:\NemesLab\target-info.json' -Encoding utf8

Write-Host "[+] Target ready. Next: .\Enable-Telemetry.ps1, then snapshot the VM." -ForegroundColor Green
