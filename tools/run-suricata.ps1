<#
.SYNOPSIS
  Replays a pcap through Suricata (Docker image jasonish/suricata) with the lab rules and
  prints the alerts. Works on samples\pcap\nemesiis_synthetic.pcap and on a real run's
  pcap\capture.pcapng.
.EXAMPLE
  .\tools\run-suricata.ps1 -Pcap .\samples\pcap\nemesiis_synthetic.pcap
  .\tools\run-suricata.ps1 -Pcap C:\NemesLab\runs\20261209T180000Z\pcap\capture.pcapng
#>
param(
    [Parameter(Mandatory)] [string]$Pcap,
    [string]$Image = 'jasonish/suricata:7.0',
    [string]$HomeNet = '[10.0.0.0/8,172.16.0.0/12,192.168.0.0/16]'
)
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$pcapFull = (Resolve-Path $Pcap).Path
$out = Join-Path $root "suricata-out\$([IO.Path]::GetFileNameWithoutExtension($pcapFull))"
New-Item -ItemType Directory -Force -Path $out | Out-Null

docker run --rm `
    -v "$(Split-Path $pcapFull):/pcap:ro" `
    -v "$root\rules\suricata:/rules:ro" `
    -v "${out}:/out" `
    $Image -r "/pcap/$(Split-Path $pcapFull -Leaf)" -S /rules/nemesiis.rules -l /out -k none `
    --set "vars.address-groups.HOME_NET=$HomeNet" `
    --set "vars.address-groups.HTTP_SERVERS=`$HOME_NET"
if ($LASTEXITCODE -ne 0) { throw "suricata exited $LASTEXITCODE" }

$alerts = Get-Content "$out\eve.json" | ForEach-Object { $_ | ConvertFrom-Json } | Where-Object event_type -eq 'alert'
$alerts | Group-Object { "{0} {1}" -f $_.alert.signature_id, $_.alert.signature } |
    Sort-Object Name | Select-Object Count, Name | Format-Table -AutoSize
Write-Host "eve.json / fast.log in $out"
