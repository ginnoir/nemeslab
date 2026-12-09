# NemesIIS artifact & IOC matrix

Confidence key:
* **SRC**: stated by a public source (PoC README/code, Searchlight, VulnCheck, nuclei).
* **SYN**: modelled in `samples/`; the rules pass against it.
* **EXP**: expected from how IIS and ASP.NET work, **confirm on the lab** and then update this row.

After every lab run, fill in the "Lab result" column from `runs/<id>/`.

## Network (pcap: `runs/<id>/pcap/capture.pcapng`)

| # | Artifact | Where / how | Conf. | Rules | Lab result |
|---|---|---|---|---|---|
| N1 | `GET /(X(A))/...` cookieless token at start of path | request line | SRC | suricata 9142703, sigma request, YARA log | |
| N2 | `%E2%80%9C`/`%E2%80%9D` + `%E2%80%A8` before first `?` | request line | SRC | 9142701 (9142702 raw UTF-8) | |
| N3 | `/.../` ×8, `.../default.aspx/sss…/..?\..\…?x` | request line | SRC | 9142704, 9142705 | |
| N4 | `WinSxS/<arch>_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.*` | request line | SRC | 9142703, sigma | |
| N5 | VB tokens `%23If`, `Shared%20Sub%20New`, `HttpContext.Current.Response`, `%23Const` | request line | SRC | 9142706 | |
| N6 | UA `nemesiis-cve-2026-142748-poc` | header | SRC | 9142707, sigma tooling | |
| N7 | Probe `GET /a%22b.aspx` after a miss | request | SRC | 9142708 | |
| N8 | Response `200` + `X-NemesIIS: <8 hex>` + body `NEMESIIS-RCE:<HOST>` | response | SRC | 9142710/11/12 | |
| N9 | nuclei: response header `X-Marker: <12 alpha>` | response | SRC | (log field x-resp-marker) | |
| N10 | Replay: `500`; C#: `500` after compile delay; patched: `400` 11-byte body | response | SRC | 9142713, 9142714 | |
| N11 | Sweep: many WinSxS names per source, mostly 404 | flow pattern | SRC | KQL #2, SPL #3 | |

## IIS / HTTP.sys logs

| # | Artifact | Location | Conf. | Rules | Lab result |
|---|---|---|---|---|---|
| L1 | `cs-uri-stem` with WinSxS/aspnet_webadmin, `/.../`, decoded U+2028 + `Sub+New` | `C:\inetpub\logs\LogFiles\W3SVC1\u_ex*.log` | EXP (encoding) | sigma request/success, KQL #1, SPL #1-2, YARA log | |
| L2 | `cs-uri-query` = `\..\..…?x` | same | EXP | — | |
| L3 | `x-unencoded-url` (lab custom field) = exact raw URL with `(X(A))` | same | EXP | sigma request | |
| L4 | `x-resp-nemesiis` = nonce on success | same | EXP | sigma success | |
| L5 | `sc-status` 200 / 500 / 404 / 400 per variant; `time-taken` high on first compile | same | SRC+EXP | sigma success | |
| L6 | `cs(User-Agent)` = `nemesiis-cve-2026-142748-poc` | same | SRC | sigma tooling | |
| L7 | HTTPERR: `400` / `URL` / `URL_Length` reasons (patched host, >260-char segment) | `C:\Windows\System32\LogFiles\HTTPERR\httperr*.log` | EXP | SPL #8 | |
| L8 | FREB trace with full URL, module pipeline, ASP.NET compile, response headers | `C:\NemesLab\freb\W3SVC*\fr*.xml` | EXP | YARA log (scan the XML) | |
| L9 | `Microsoft-IIS-Logging/Logs` evtx copy of L1 (ETW target) | evtx | EXP | — | |

## Process / file / memory (Sysmon, 4688, collector)

| # | Artifact | Location / event | Conf. | Rules | Lab result |
|---|---|---|---|---|---|
| H1 | `w3wp.exe` → `vbc.exe /noconfig @"…\Temporary ASP.NET Files\root\<h>\<h>\<rand>.cmdline"` | Sysmon 1 / 4688 | EXP | sigma vbc_compile, KQL #3/#4, SPL #4 | |
| H2 | `vbc.exe` → `cvtres.exe` | Sysmon 1 | EXP | (filtered in suspicious_child) | |
| H3 | `.vb` + `.cmdline` + `.out`/`.err` written by w3wp, then deleted | Sysmon 11 + 23 / 26 | EXP | sigma file_event | |
| H4 | **Generated source with injected VB** (`#ExternalSource("C:\inetpub\wwwroot\:”,1)<U+2028>#If P=0…`) | `C:\NemesLabSysmonArchive\` (FileDelete archive) | SYN | YARA Generated_VB_Source_Injection | |
| H5 | `App_Web_<rand>.dll` (contains `default_aspx`, WinSxS virtual path in #US heap, `NEMESIIS-R` / `X-NemesIIS` literals) | Temporary ASP.NET Files; Sysmon 11 + 7 | EXP | YARA AppWeb_Assembly, PoC_Marker_Strings | |
| H6 | `default.aspx.<hash>.compiled` with `virtualPath="/Windows/WinSxS/…/default.aspx"` (**persists**) | Temporary ASP.NET Files | SYN | YARA Compiled_Preservation_File | |
| H7 | App_Web DLL mapped in w3wp (module list, dump) | `state\w3wp-modules.csv`, `memory\` | EXP | YARA on dump | |
| H8 | 32-bit pool variant: same under `Framework\` instead of `Framework64\` | Temporary ASP.NET Files | EXP | same | |
| H9 | Post-ex (weaponised payloads only): w3wp → cmd/powershell, outbound from w3wp | Sysmon 1/3/22 | — | sigma suspicious_child, KQL #5/#7 | n/a for the PoC |

## Event logs

| # | Artifact | Channel | Conf. | Rules | Lab result |
|---|---|---|---|---|---|
| E1 | ASP.NET 1309 (unhandled exception, `Cannot use a leading .. to exit above the top directory`) on 500 outcomes | Application | SRC (message) / EXP (event) | sigma web_event, SPL #7 | |
| E2 | ASP.NET 1310 compilation error (C# variant) | Application | EXP | sigma web_event | |
| E3 | ASP.NET lifetime 1003/1004 (compilation start/end), 1305 app start | Application (lab health-monitoring rule) | EXP | — | |
| E4 | 4688 for vbc.exe/cvtres.exe with command line | Security | EXP | sigma vbc_compile | |
| E5 | ETW: ASP.NET Events (compile/page), CLR Loader (App_Web assembly load), HTTP.sys, IIS | `etw\nemeslab.etl` | EXP | — | |

## Static IOCs (from the public tooling, high-confidence but trivially changed)

* UA `nemesiis-cve-2026-142748-poc` and probe path `/a%22b.aspx`
* Strings `NEMESIIS-RCE:`, `X-NemesIIS`, nuclei `X-Marker`
* WinSxS directory names: the 46 in `poc.py` `WINSXS_DIRS` and the 21 in the nuclei template. All share
  the substring `netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.`, which is the durable indicator.
* Fixed `System.Web.dll` file versions (vulnerability management): `4.8.4813.0` (4.8),
  `4.8.9366.0` (4.8.1), `4.7.4152.0` (4.7.x line).

There are no published hash or IP IOCs. The lab IPs in the Searchlight write-up are not IOCs.
