/*
  NemesIIS (CVE-2026-142748) - YARA rules for host artifacts.
  Scan targets: the run's tempaspnet\ and sysmon-archive\ folders, a live
  "Temporary ASP.NET Files" tree, w3wp.exe memory dumps, and IIS log files.
  Strings marked "expected" in docs/ARTIFACTS.md must be confirmed on the lab first.
*/

rule NemesIIS_Generated_VB_Source_Injection
{
    meta:
        description = "ASP.NET-generated VB.NET page source whose #ExternalSource file name was broken out of with curly quotes / U+2028 (CVE-2026-142748)"
        scope = "Temporary ASP.NET Files *.vb, Sysmon FileDelete archive, debug=true sites"
        reference = "https://www.slcyber.io/research/nemesiis-writeup"
        date = "2026-12-09"
    strings:
        $ext      = "#ExternalSource(\"" ascii wide nocase
        $ls_u8    = { E2 80 A8 }                 // U+2028 LINE SEPARATOR, UTF-8
        $ls_u16   = { 28 20 }                    // U+2028, UTF-16LE
        $q_u8     = { E2 80 9D }                 // U+201D, UTF-8
        $q_u16    = { 1D 20 }
        $ctor     = "Shared Sub New" ascii wide nocase
        $pp_if    = "#If P=0" ascii wide nocase
        $pp_const = "#Const P=1" ascii wide nocase
        $resp     = "HttpContext.Current.Response" ascii wide nocase
        $webadmin = "aspnet_webadmin_b03f5f7f11d50a3a" ascii wide nocase
    condition:
        filesize < 5MB and $ext and
        ( ($ls_u8 and $q_u8) or ($ls_u16 and $q_u16) ) and
        ( $ctor or $pp_if or $pp_const or $resp or $webadmin )
}

rule NemesIIS_Compiled_Preservation_File
{
    meta:
        description = "ASP.NET *.compiled preservation XML for a page compiled from a WinSxS aspnet_webadmin copy (persists until the app's temp files are cleared)"
        scope = "Temporary ASP.NET Files\\root\\<hash>\\<hash>\\*.compiled"
        status = "expected - confirm the virtualPath shape on the lab"
    strings:
        $preserve = "<preserve" ascii nocase
        $vp       = "virtualPath=" ascii nocase
        $webadmin = "aspnet_webadmin_b03f5f7f11d50a3a" ascii nocase
        $winsxs   = "/WinSxS/" ascii nocase
    condition:
        filesize < 64KB and $preserve and $vp and $webadmin and $winsxs
}

rule NemesIIS_AppWeb_Assembly_WinSxS_Page
{
    meta:
        description = "App_Web_*.dll (or w3wp memory) carrying a page compiled from the WinSxS Web Administration Tool path"
        scope = "Temporary ASP.NET Files App_Web_*.dll, w3wp.exe dumps"
        status = "expected - the virtual path is stored in the #US heap of the page type"
    strings:
        $webadmin_w = "aspnet_webadmin_b03f5f7f11d50a3a" wide nocase
        $winsxs_w   = "WinSxS" wide nocase
        $page_type  = "default_aspx" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 2MB and all of them
}

rule NemesIIS_PoC_Marker_Strings
{
    meta:
        description = "Marker strings of the public dinosn PoC (NEMESIIS-RCE / X-NemesIIS) in a compiled page, memory or capture"
        reference = "https://github.com/dinosn/CVE-2026-142748"
    strings:
        $m1 = "NEMESIIS-R" ascii wide
        $m2 = "X-NemesIIS" ascii wide nocase
        $ua = "nemesiis-cve-2026-142748-poc" ascii wide nocase
    condition:
        any of them
}

rule NemesIIS_IIS_Log_Exploit_Request
{
    meta:
        description = "IIS W3C / HTTPERR / FREB log containing an exploit-shaped request (percent-encoded or decoded)"
        scope = "C:\\inetpub\\logs\\LogFiles, HTTPERR, FREB fr*.xml"
    strings:
        $tok       = "/(X(" ascii nocase
        $webadmin  = "aspnet_webadmin_b03f5f7f11d50a3a" ascii wide nocase
        $tri       = "/.../" ascii
        $ls_enc    = "%E2%80%A8" ascii nocase
        $ls_raw    = { E2 80 A8 }
        $vb        = "Sub+New" ascii nocase      // W3C writes spaces as '+'
        $vb2       = "Sub%20New" ascii nocase
        $vb3       = "Shared Sub New" ascii wide nocase
    condition:
        ($webadmin and ($tok or $tri)) or
        (($ls_enc or $ls_raw) and ($vb or $vb2 or $vb3))
}
