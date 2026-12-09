# NemesLab: CVE-2026-142748 (NemesIIS) detection lab

A lab that sets off the public NemesIIS PoC against a deliberately unpatched IIS VM, **records every
log and artifact the attack leaves**, and ships starter detections (Suricata, Sigma, YARA, KQL,
Splunk) with offline tests.

* Research summary: [docs/RESEARCH.md](docs/RESEARCH.md)
* Every artifact/IOC, with a confidence level and the rule that covers it: [docs/ARTIFACTS.md](docs/ARTIFACTS.md)

> Lab use only. Run it on an isolated VM you own. The exploit code is **not** in this repo:
> clone https://github.com/dinosn/CVE-2026-142748 yourself and pass its `poc.py`.

## Layout

```
target/      run on the Windows Server VM (admin PowerShell)
  Install-Target.ps1     IIS + ASP.NET 4.x, stock Default Web Site, -Variants adds 6 control sites
  Enable-Telemetry.ps1   W3C (all + custom fields), HTTPERR, FREB, ASP.NET health mon., 4688,
                         PS logging, event channels, Sysmon (-SysmonPath)
  sysmon-nemesiis.xml    lab Sysmon config (FileDelete archive keeps the injected .vb source)
  Start-Capture.ps1      per run: ETW session, pktmon pcap, temp-files baseline, event marks
  Stop-AndCollect.ps1    per run: stops captures, collects everything into runs\<id> + zip
  Reset-Lab.ps1          clears compiled pages / FREB / archive for a quick re-run
attacker/
  run_scenarios.py       baseline, probe, exploit, replay, variants, nuclei, dry run + timeline.jsonl
rules/
  suricata/  sigma/  yara/  kql/  splunk/
tools/
  make_samples.py        synthetic pcap / W3C / .vb / .compiled from the PoC's own path builder
  test_rules.py          YARA + Sigma tests (synthetic) or hit report (real run)
  run-suricata.ps1       replay a pcap through Suricata 7 in Docker
```

## Build the lab

**VM**: Windows Server 2022 (or 2019/2016/2025) from evaluation media, **without** the 2026-12-08 .NET
Framework CU. Disable Windows Update before first boot. Use a host-only network. The
attacker can be any box with Python 3.

```powershell
# on the target VM, elevated
Set-ExecutionPolicy -Scope Process Bypass
.\target\Install-Target.ps1 -Variants
.\target\Enable-Telemetry.ps1 -SysmonPath C:\Tools\Sysmon64.exe
# -> snapshot "telemetry-ready"
```

Control/variant sites (same attack, different outcome = labelled negative telemetry):

| Port | Site | Expected (PoC README) |
|---|---|---|
| 80 | Default Web Site (stock) | 200 + marker |
| 8081 | `targetFramework="4.8"` | 404 |
| 8082 | `defaultLanguage="c#"` | 500 after compile |
| 8083 | Classic pipeline | 500 |
| 8084 | 32-bit pool | 200 + marker (Framework\ temp dir) |
| 8085 | `cookieless="UseCookies"` | 200 + marker |
| 8086 | appSettings `UseLegacyPathHandling=false` | **unknown: the lab answers it** |

## Run

```powershell
# target
.\target\Start-Capture.ps1 -RunId run01
```
```powershell
# attacker
python attacker\run_scenarios.py --target <vm-ip> --poc <path>\CVE-2026-142748\poc.py --run run01
```
```powershell
# target
.\target\Stop-AndCollect.ps1 -ProcDumpPath C:\Tools\procdump64.exe
```

Copy `C:\NemesLab\runs\run01.zip` off the VM, together with the attacker's `runs\run01\timeline.jsonl`
(ground truth: each scenario is bracketed by `/__nemeslab/<run>/<scenario>/begin|end` requests).
Revert to the snapshot before the next run, or run `Reset-Lab.ps1`.

**Patched comparison:** install the December CU on a clone of the snapshot, then run
`Install-Target.ps1 -AllowPatched` and do the same run. This gives the 400/HTTPERR side of the matrix.

## Test the rules

```powershell
pip install yara-python pyyaml sigma-cli
python tools\make_samples.py --poc <path>\CVE-2026-142748\poc.py
python tools\test_rules.py
sigma check rules\sigma
.\tools\run-suricata.ps1 -Pcap .\samples\pcap\nemesiis_synthetic.pcap
```
```powershell
# against a real run
python tools\test_rules.py --run C:\path\to\run01
.\tools\run-suricata.ps1 -Pcap C:\path\to\run01\pcap\capture.pcapng
```

Validated on the synthetic samples (2026-12-09): YARA 7/7, Sigma logic 13/13 + `sigma check` clean,
and Suricata 7.0.17 fires 12 rules on the attack flows and none on the baseline flow. **The
synthetic samples are models.** Rows marked EXP in ARTIFACTS.md still need a real lab run.
