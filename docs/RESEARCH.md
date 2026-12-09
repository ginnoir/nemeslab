# CVE-2026-142748 "NemesIIS": research notes for detection

_Compiled 2026-12-09. Sources: the public PoC (dinosn/CVE-2026-142748, README + poc.py), the
Searchlight Cyber write-up, the VulnCheck analysis, and the projectdiscovery nuclei template. The
MSRC page did not render for automated fetch, so KB numbers below come from the PoC README only._

## What it is

Pre-auth RCE in **IIS + classic ASP.NET on .NET Framework** (3.5, and 4.6.2 to 4.8.1). Fixed in the
**2026-12-08** .NET Framework cumulative updates. ASP.NET Core is not affected. CVSS 9.8, CWE-94.
In-the-wild exploitation started within about a day of disclosure: VulnCheck canaries saw it
shortly after 09:00 ET on 2026-12-09, and Searchlight cites GreyNoise.

## The chain (one GET request)

1. **Cookieless token**: `/(X(A))/` at the start of the path. ASP.NET's cookieless-session filter
   strips it. Together with a `/..` right before the `?`, it causes a **path/query confusion**
   (Searchlight calls it a stale-pointer issue).
2. **Legacy path handling**: when the app does not target 4.6.2 or later (the default for a
   site without `targetFramework`), `...` segments are reduced by the old Win32 rules. Eight `/...`
   from a depth-2 webroot (`C:\inetpub\wwwroot`) reach `C:\`.
3. **Landing page**: `C:\Windows\WinSxS\<arch>_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.<build>_none_<hash>\default.aspx`.
   This is the ASP.NET Web Administration Tool page, stored DCS-compressed with **no language
   directive**, so ASP.NET compiles it as **VB.NET**, whatever language the site itself uses.
4. **Code injection**: `VBCodeGenerator` writes the page's physical path into
   `#ExternalSource("<path>",1)` without escaping. The path contains the first URL segment, where
   **U+201C/U+201D curly quotes** (legal in Windows file names, unlike `"`) close the VB string
   literal and **U+2028** (LINE SEPARATOR) ends the line. The PoC then injects:
   ```
   :”,1)  #If P=0  End Sub  Shared Sub New  Dim r=HttpContext.Current.Response
   r.Write(“NEMESIIS-R”) r.Write(“CE:”) r.Write(System.Environment.MachineName)
   r.Headers(“X-NemesIIS”)=“<nonce>”  r.Flush  r.End  End Sub  Sub R(__ctrl)  #Const P=1  #EndIf  '
   ```
   (each separated by U+2028). The page's **Shared Sub New** (static constructor) runs when the page
   type is created, which happens **before** ASP.NET throws `Cannot use a leading .. to exit above the
   top directory`.
5. Query part: `/..?` then `\..` ×14 then `?x`.

The constructor runs **once per compiled page**. Replaying the same URL (same nonce) returns
**500**, so every run of the PoC picks a fresh nonce and compiles a fresh page. Each attempt
therefore leaves **one new compiled assembly** on disk.

## Request anatomy (PoC, percent-encoded as sent)

```
GET /(X(A))/:%E2%80%9D,1)%E2%80%A8%23If%20P=0%E2%80%A8End%20Sub%E2%80%A8Shared%20Sub%20New%E2%80%A8Dim%20r=HttpContext.Current.Response%E2%80%A8r.Write(%E2%80%9CNEMESIIS-R%E2%80%9D)...%E2%80%A8'
    /.../.../.../.../.../.../.../...
    /Windows/WinSxS/<winsxs-dir>/default.aspx/ssssssssssssssssssssssssssssssssssssssssss/..
    ?\..\..\..\..\..\..\..\..\..\..\..\..\..\..?x
User-Agent: nemesiis-cve-2026-142748-poc
```
The full exact bytes are in `samples/exploit_request_path.txt` after you run `tools/make_samples.py`.

The other public shapes:
* **nuclei template**: the same path builder, 21 x86 WinSxS names. It matches on `status_code == 200`
  and a random 12-character `X-Marker` response header.
* **VulnCheck variant**: no cookieless token. It uses a long first segment (more than 260 characters of
  padding) followed by curly quotes, U+2028 and the payload, then `/..%20/v.aspx`. It needs an existing
  VB page on the host.
* **Searchlight side primitives**: `GET /(X(A))/a/..?` (memory disclosure) and
  `/(X(A))/Default.aspx.js/ssssss/..?\..\\\?q=1` (source disclosure through the static file handler).

## Server responses (PoC README lab table)

| Condition | Response |
|---|---|
| Unpatched 4.6.2 to 4.8.1, stock site (incl. 32-bit pool, `cookieless="UseCookies"`) | **200**, body `NEMESIIS-RCE:<host>`, header `X-NemesIIS: <nonce>` |
| Patched (`System.Web.dll` 4.8.4813.0 / 4.8.9366.0 / 4.7.4152.0, e.g. KB5137287) | **400**, bare 11-byte `Bad Request` from IIS |
| `<httpRuntime targetFramework="4.8"/>` | **404** |
| `<compilation defaultLanguage="c#"/>` | **500** after a compile delay (page compiled as C#) |
| Classic pipeline app pool | **500** after about 0.5 s |
| Same nonce replayed | **500** |
| Front end (CDN/WAF/nginx) rejects | 400 empty body / nginx page, or 403 |

## Mitigation facts that matter for detection

* **Install the update.** It is the only complete fix.
* `targetFramework="4.6.2"` or later on `<httpRuntime>` turns off legacy path handling and blocks
  the PoC (404).
* The `AppContextSwitchOverrides UseLegacyPathHandling=false` workaround **did not work** on the PoC
  author's lab for a site without `targetFramework`. VulnCheck recommends the `appSettings` form
  `AppContext.SetSwitch:Switch.System.IO.UseLegacyPathHandling=false`, which the lab can test (add a variant site).
* `cookieless="UseCookies"` does **not** help.

## Detection surface (summary; full matrix in ARTIFACTS.md)

* **Network/web logs**: `/(X(`, `/.../`, `WinSxS` + `aspnet_webadmin_b03f5f7f11d50a3a`, `%E2%80%A8`
  after `%E2%80%9C`/`%E2%80%9D` before the first `?`, VB keywords in the path, the PoC UA, and the
  `/a%22b.aspx` probe. Responses: 200 on an exploit-shaped URL, the `X-NemesIIS` header, and the
  `NEMESIIS-RCE:` body.
* **Host**: `w3wp.exe` → `vbc.exe @"...Temporary ASP.NET Files\...\*.cmdline"` (a VB compile, even on
  C# sites), a new `App_Web_*.dll` loaded into `w3wp.exe`, the generated `.vb` source that contains the
  injected lines (deleted after the compile unless `debug=true`; the lab archives it with Sysmon
  FileDelete), and a `*.compiled` preservation file that points at the WinSxS virtual path and
  persists until the app's temp files are cleared.
* **App log**: ASP.NET 1309 web events for 500 outcomes (replay, C#, Classic) with the
  `leading ..` exception.
* **Scanner behaviour**: one source walking many WinSxS directory names (46 in the PoC, 21 in nuclei)
  with mostly 404s. The PoC stops early after two 400s or three 403s.

## Open questions the lab answers

These are **not stated by any source**. Run the lab and record the answers in ARTIFACTS.md:
1. Does IIS's `cs-uri-stem` keep the `(X(A))` token, or log the path after ASP.NET rewrites it?
   (The lab also logs `UNENCODED_URL`, which keeps it in any case.)
2. Is U+2028 written to W3C as raw UTF-8 (expected with `logInUTF8`) or as `%E2%80%A8`?
3. Does `vbc.exe` run out-of-process on every target OS (CodeDom default), and does `cvtres.exe` follow?
4. Exact `*.compiled` `virtualPath`: the reduced WinSxS path, or something containing the payload?
5. Which ASP.NET events (1309, 1310, lifetime 1003/1004) each outcome produces.
6. HTTPERR content for the patched 400 (or whether IIS, not http.sys, sends it).
