#!/usr/bin/env python3
"""Builds SYNTHETIC NemesIIS samples for rule unit tests, before a real lab run exists.

Every file it writes is a model of what the lab should produce, not a capture from a real
host. They let the rules be tested offline; replace them with the lab's real artifacts
(runs/<id>/) as soon as you have them, and fix the rules where reality differs.

Inputs: the public PoC's poc.py (--poc). Its own path builder makes the exploit request, so
the samples follow the PoC exactly and this repo carries no copy of the exploit.

Writes into samples/:
  pcap/nemesiis_synthetic.pcap   baseline 200, PoC 200 + markers, replay 500, patched 400,
                                 version probe 404 (HTTP/1.1, port 80, hand-built TCP)
  iis/u_ex_synthetic.log         W3C lines with the lab's custom fields (decoded stem)
  tempaspnet/App_Web_synthetic.0.vb      generated-source model with the injected lines
  tempaspnet/default.aspx.synthetic.compiled   preservation-file model
  benign/                        negatives: normal VB page source, normal .compiled, normal log
"""

import argparse
import importlib.machinery
import importlib.util
import os
import struct
import time
from urllib.parse import unquote

WINSXS = "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15806.0_none_a7c19c2403ed1c0f"
NONCE = "1a2b3c4d"
CLIENT, SERVER = "10.66.0.10", "10.66.0.20"


def load_poc(path):
    loader = importlib.machinery.SourceFileLoader("nemesiis_poc", path)   # any extension
    spec = importlib.util.spec_from_loader("nemesiis_poc", loader)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)   # main() is behind __name__ == "__main__"
    return mod


# ------------------------------------------------------------------------------ pcap ---
def ip_checksum(data):
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return ~s & 0xFFFF


def ip4(a):
    return bytes(int(x) for x in a.split("."))


def tcp_packet(src, dst, sport, dport, seq, ack, flags, payload=b""):
    tcp_len = 20 + len(payload)
    tcp = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 5 << 4, flags, 65535, 0, 0)
    pseudo = ip4(src) + ip4(dst) + struct.pack("!BBH", 0, 6, tcp_len)
    csum = ip_checksum(pseudo + tcp + payload)
    tcp = tcp[:16] + struct.pack("!H", csum) + tcp[18:]
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + tcp_len, 0, 0x4000, 64, 6, 0, ip4(src), ip4(dst))
    ip = ip[:10] + struct.pack("!H", ip_checksum(ip)) + ip[12:]
    eth = b"\x00\x15\x5d\x00\x00\x02" + b"\x00\x15\x5d\x00\x00\x01" + b"\x08\x00"
    return eth + ip + tcp + payload


class Pcap:
    def __init__(self):
        self.records = []
        self.t = 1796500000.0

    def add(self, frame):
        self.t += 0.001
        sec, usec = int(self.t), int((self.t % 1) * 1e6)
        self.records.append(struct.pack("<IIII", sec, usec, len(frame), len(frame)) + frame)

    def flow(self, sport, request, response):
        c, s = 1000, 5000
        SYN, ACK, PSH, FIN = 0x02, 0x10, 0x08, 0x01
        self.add(tcp_packet(CLIENT, SERVER, sport, 80, c, 0, SYN))
        self.add(tcp_packet(SERVER, CLIENT, 80, sport, s, c + 1, SYN | ACK))
        self.add(tcp_packet(CLIENT, SERVER, sport, 80, c + 1, s + 1, ACK))
        self.add(tcp_packet(CLIENT, SERVER, sport, 80, c + 1, s + 1, PSH | ACK, request))
        c += 1 + len(request)
        self.add(tcp_packet(SERVER, CLIENT, 80, sport, s + 1, c, ACK))
        for i in range(0, len(response), 1400):
            chunk = response[i:i + 1400]
            self.add(tcp_packet(SERVER, CLIENT, 80, sport, s + 1, c, PSH | ACK, chunk))
            s += len(chunk)
        self.add(tcp_packet(SERVER, CLIENT, 80, sport, s + 1, c, FIN | ACK))
        self.add(tcp_packet(CLIENT, SERVER, sport, 80, c, s + 2, FIN | ACK))
        self.add(tcp_packet(SERVER, CLIENT, 80, sport, s + 2, c + 1, ACK))

    def save(self, path):
        with open(path, "wb") as f:
            f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
            f.writelines(self.records)


def http_request(path, ua="nemesiis-cve-2026-142748-poc"):
    return ("GET " + path + " HTTP/1.1\r\nHost: " + SERVER + "\r\nUser-Agent: " + ua +
            "\r\nAccept: */*\r\nConnection: close\r\n\r\n").encode("ascii")


def http_response(status, headers, body):
    head = "HTTP/1.1 " + status + "\r\n" + "".join(k + ": " + v + "\r\n" for k, v in headers)
    head += "Content-Length: %d\r\nServer: Microsoft-IIS/10.0\r\nX-Powered-By: ASP.NET\r\n" \
            "Date: Wed, 09 Dec 2026 18:00:00 GMT\r\nConnection: close\r\n\r\n" % len(body)
    return head.encode("ascii") + body


# ------------------------------------------------------------------------- W3C log ---
def w3c_stem(raw_path):
    """Model of cs-uri-stem: path before the first '?', percent-decoded as UTF-8, spaces as '+'.
    ASP.NET's cookieless token is assumed to be still present (IIS logs the request URL)."""
    stem = raw_path.split("?", 1)[0]
    return unquote(stem, encoding="utf-8").replace(" ", "+")


def w3c_query(raw_path):
    return raw_path.split("?", 1)[1].replace(" ", "+") if "?" in raw_path else "-"


W3C_FIELDS = ("date time s-sitename s-computername s-ip cs-method cs-uri-stem cs-uri-query s-port "
              "cs-username c-ip cs-version cs(User-Agent) cs(Cookie) cs(Referer) cs-host sc-status "
              "sc-substatus sc-win32-status sc-bytes cs-bytes time-taken x-unencoded-url x-http-url "
              "x-forwarded-for x-resp-nemesiis x-resp-marker x-resp-aspnetver x-resp-length")


def w3c_line(path, ua, status, sub, taken, resp_nonce="-", length="-"):
    v = ["2026-12-09", "18:00:00", "W3SVC1", "NEMESLAB-IIS", SERVER, "GET", w3c_stem(path),
         w3c_query(path), "80", "-", CLIENT, "HTTP/1.1", ua.replace(" ", "+"), "-", "-", SERVER,
         str(status), str(sub), "0", "512", str(len(path) + 120), str(taken), path, path.split("?", 1)[0],
         "-", resp_nonce, "-", "4.0.30319", length]
    return " ".join(v)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--poc", required=True, help="path to the cloned PoC's poc.py")
    ap.add_argument("--out", default=os.path.join(os.path.dirname(__file__), "..", "samples"))
    args = ap.parse_args()
    poc = load_poc(args.poc)
    out = os.path.abspath(args.out)
    for d in ("pcap", "iis", "tempaspnet", "benign"):
        os.makedirs(os.path.join(out, d), exist_ok=True)

    exploit_path = poc.path_universal(WINSXS, NONCE)
    with open(os.path.join(out, "exploit_request_path.txt"), "w", encoding="utf-8") as f:
        f.write(exploit_path + "\n")

    # ---- pcap
    p = Pcap()
    p.flow(50001, http_request("/", "Mozilla/5.0 NemesLab-baseline"),
           http_response("200 OK", [("Content-Type", "text/html")], b"<html>IIS Windows Server</html>"))
    p.flow(50002, http_request(exploit_path),
           http_response("200 OK", [("Cache-Control", "private"), ("X-NemesIIS", NONCE),
                                    ("X-AspNet-Version", "4.0.30319")], b"NEMESIIS-RCE:NEMESLAB-IIS"))
    p.flow(50003, http_request(exploit_path),
           http_response("500 Internal Server Error", [("Content-Type", "text/html")], b"<html>Server Error</html>"))
    p.flow(50004, http_request(exploit_path),
           http_response("400 Bad Request", [("Content-Type", "text/html")], b"Bad Request"))
    p.flow(50005, http_request("/a%22b.aspx"),
           http_response("404 Not Found", [("Content-Type", "text/html")], b"<html>The resource cannot be found.</html>"))
    p.save(os.path.join(out, "pcap", "nemesiis_synthetic.pcap"))

    # ---- W3C
    header = "#Software: Microsoft Internet Information Services 10.0\n#Version: 1.0\n" \
             "#Date: 2026-12-09 18:00:00\n#Fields: " + W3C_FIELDS + "\n"
    with open(os.path.join(out, "iis", "u_ex_synthetic.log"), "w", encoding="utf-8", newline="\n") as f:
        f.write(header)
        f.write(w3c_line(exploit_path, "nemesiis-cve-2026-142748-poc", 200, 0, 640, NONCE, "33") + "\n")
        f.write(w3c_line(exploit_path, "nemesiis-cve-2026-142748-poc", 500, 0, 12) + "\n")
        f.write(w3c_line("/a%22b.aspx", "nemesiis-cve-2026-142748-poc", 404, 0, 3) + "\n")
    with open(os.path.join(out, "benign", "u_ex_benign.log"), "w", encoding="utf-8", newline="\n") as f:
        f.write(header)
        for path in ("/", "/iisstart.png", "/app/Default.aspx?id=5", "/docs/My%20File.pdf", "/../etc"):
            f.write(w3c_line(path, "Mozilla/5.0 (Windows NT 10.0)", 200, 0, 5) + "\n")

    # ---- generated VB source model: the injected lines replace the #ExternalSource file name
    seg = exploit_path.split("/")[2]   # the payload segment after /(X(A))/
    injected = unquote(seg, encoding="utf-8")
    physical = "C:\\inetpub\\wwwroot\\" + injected + "\\...\\Windows\\WinSxS\\" + WINSXS + "\\default.aspx"
    vb = ("'------------------------------------------------------------------------------\r\n"
          "' <auto-generated>\r\n'     This code was generated by a tool.\r\n' </auto-generated>\r\n"
          "Option Strict Off\r\nOption Explicit On\r\n\r\nImports System\r\nImports System.Web\r\n"
          "Namespace ASP\r\n    Public Class default_aspx\r\n        Inherits System.Web.UI.Page\r\n"
          "        Private Shared __initialized As Boolean\r\n"
          "        Public Sub New()\r\n"
          "#ExternalSource(\"" + physical + "\",1)\r\n"
          "#End ExternalSource\r\n        End Sub\r\n    End Class\r\nEnd Namespace\r\n")
    with open(os.path.join(out, "tempaspnet", "App_Web_synthetic.0.vb"), "wb") as f:
        f.write(b"\xef\xbb\xbf" + vb.encode("utf-8"))
    benign_vb = vb.replace(physical, "C:\\inetpub\\wwwroot\\Default.aspx")
    with open(os.path.join(out, "benign", "App_Web_benign.0.vb"), "wb") as f:
        f.write(b"\xef\xbb\xbf" + benign_vb.encode("utf-8"))

    # ---- preservation file model
    vpath = "/Windows/WinSxS/" + WINSXS + "/default.aspx"
    comp = ('<?xml version="1.0" encoding="utf-8"?>\r\n<preserve resultType="3" virtualPath="%s" '
            'hash="fffffffe9b1b1c2a" filehash="0" flags="110000" assembly="App_Web_synthetic" '
            'type="ASP.default_aspx">\r\n    <filedeps>\r\n        <filedep name="%s" />\r\n'
            '    </filedeps>\r\n</preserve>\r\n')
    with open(os.path.join(out, "tempaspnet", "default.aspx.synthetic.compiled"), "w", encoding="utf-8") as f:
        f.write(comp % (vpath, vpath))
    with open(os.path.join(out, "benign", "default.aspx.benign.compiled"), "w", encoding="utf-8") as f:
        f.write(comp % ("/Default.aspx", "/Default.aspx"))

    print("synthetic samples written to " + out)


if __name__ == "__main__":
    main()
