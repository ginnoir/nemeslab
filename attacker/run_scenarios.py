#!/usr/bin/env python3
"""NemesIIS (CVE-2026-142748) detection lab: attacker-side scenario runner.

Drives the public PoC (https://github.com/dinosn/CVE-2026-142748, cloned by you; it is
not bundled here) plus benign baseline traffic against the lab target, and writes a
ground-truth timeline (timeline.jsonl) so every log line on the target can be labelled.

Each scenario is bracketed by tagging requests:

    GET /__nemeslab/<run>/<scenario>/begin
    GET /__nemeslab/<run>/<scenario>/end

These requests 404 harmlessly and show up in W3C, FREB and the pcap, so detections can be
scored per scenario: a hit between the S2 tags is a true positive, a hit in S0 is a false one.

Scenarios
  S0  baseline       benign GETs: /, iisstart.png, 404 page, .aspx 404, a query string
  S1  probe          the PoC's version probe on its own: GET /a%22b.aspx
  S2  exploit        poc.py against the stock Default Web Site (port 80), fixed nonce
  S3  replay         same nonce again: page already compiled, the README expects 500
  S4  variants       poc.py against each control site (8081-8086)
  S5  nuclei         optional, the projectdiscovery template (needs nuclei on PATH)
  S6  dry-run        the PoC's --dry-run request listing for the record (no traffic)

Standard library only. Lab use only: point it at your own isolated VM.
"""

import argparse
import json
import os
import shutil
import socket
import subprocess
import sys
import time
import uuid
from datetime import datetime, timezone

VARIANT_PORTS = {
    8081: "nemes-tf48 (targetFramework=4.8)",
    8082: "nemes-csharp (defaultLanguage=c#)",
    8083: "nemes-classic (Classic pipeline)",
    8084: "nemes-32bit (32-bit app pool)",
    8085: "nemes-nocookieless (UseCookies)",
    8086: "nemes-legacypathoff (appSettings UseLegacyPathHandling=false)",
}
BASELINE_PATHS = ["/", "/iisstart.png", "/does-not-exist.htm", "/nope.aspx", "/?q=hello&page=2"]
BENIGN_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) NemesLab-baseline"


def now():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


class Timeline:
    def __init__(self, path):
        self.f = open(path, "a", encoding="utf-8")

    def log(self, **event):
        event = {"utc": now(), **event}
        self.f.write(json.dumps(event, ensure_ascii=False) + "\n")
        self.f.flush()
        print("  " + json.dumps(event, ensure_ascii=False)[:220])


def raw_get(host, port, path, ua=BENIGN_UA, timeout=10.0):
    """Minimal HTTP/1.1 GET that sends the path byte-for-byte. Returns (status_line, bytes)."""
    req = (f"GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nUser-Agent: {ua}\r\n"
           "Accept: */*\r\nConnection: close\r\n\r\n").encode("latin-1")
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.sendall(req)
            data = b""
            while True:
                chunk = s.recv(65536)
                if not chunk:
                    break
                data += chunk
    except OSError as e:
        return f"ERROR {e}", 0
    return data.split(b"\r\n", 1)[0].decode("latin-1", "replace"), len(data)


def tag(tl, host, port, run, scenario, edge):
    path = f"/__nemeslab/{run}/{scenario}/{edge}"
    status, _ = raw_get(host, port, path, ua="NemesLab-tag")
    tl.log(kind="tag", scenario=scenario, edge=edge, port=port, path=path, status=status)


def run_poc(tl, args, scenario, port, nonce, extra=()):
    target = f"http://{args.target}:{port}"
    cmd = [sys.executable, "-I", args.poc, "--target", target, "--nonce", nonce, "--verbose", *extra]
    if args.winsxs:
        for w in args.winsxs:
            cmd += ["--winsxs", w]
    started = time.monotonic()
    tl.log(kind="exec", scenario=scenario, port=port, nonce=nonce, cmd=cmd)
    proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
    out_path = os.path.join(args.out, f"{scenario}_{port}_{nonce}.out.txt")
    with open(out_path, "w", encoding="utf-8") as f:
        f.write(proc.stdout)
        f.write("\n--- stderr ---\n" + proc.stderr)
    result = "VULNERABLE" if proc.returncode == 1 else "not confirmed"
    statuses = [l.split("=", 1)[1] for l in proc.stdout.splitlines() if l.startswith("status=")]
    tl.log(kind="result", scenario=scenario, port=port, nonce=nonce, exit=proc.returncode,
           result=result, statuses=statuses, seconds=round(time.monotonic() - started, 2),
           output=out_path)
    return proc.returncode


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--target", required=True, help="lab VM host/IP (plain HTTP)")
    ap.add_argument("--poc", required=True, help="path to poc.py from the cloned PoC repo")
    ap.add_argument("--run", default=datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ"),
                    help="run id; use the same id you gave Start-Capture.ps1")
    ap.add_argument("--out", default=None, help="output folder (default runs/<run>)")
    ap.add_argument("--winsxs", action="append", help="pass through to poc.py (skips the 46-name sweep)")
    ap.add_argument("--scenarios", default="S0,S1,S2,S3,S4,S5,S6", help="comma list to run")
    ap.add_argument("--pause", type=float, default=3.0, help="seconds between scenarios")
    args = ap.parse_args()

    args.out = args.out or os.path.join("runs", args.run)
    os.makedirs(args.out, exist_ok=True)
    tl = Timeline(os.path.join(args.out, "timeline.jsonl"))
    wanted = set(s.strip().upper() for s in args.scenarios.split(","))
    host = args.target
    nonce = uuid.uuid4().hex[:8]
    tl.log(kind="run", run=args.run, target=host, nonce=nonce, poc=os.path.abspath(args.poc))

    def scenario(sid, port=80):
        class _S:
            def __enter__(self_):
                print(f"[*] {sid}")
                tag(tl, host, port, args.run, sid, "begin")

            def __exit__(self_, *exc):
                tag(tl, host, port, args.run, sid, "end")
                time.sleep(args.pause)
        return _S()

    if "S0" in wanted:
        with scenario("S0"):
            for p in BASELINE_PATHS:
                status, n = raw_get(host, 80, p)
                tl.log(kind="request", scenario="S0", port=80, path=p, status=status, bytes=n)

    if "S1" in wanted:
        with scenario("S1"):
            status, n = raw_get(host, 80, "/a%22b.aspx", ua="nemesiis-cve-2026-142748-poc")
            tl.log(kind="request", scenario="S1", port=80, path="/a%22b.aspx", status=status, bytes=n)

    if "S2" in wanted:
        with scenario("S2"):
            run_poc(tl, args, "S2", 80, nonce)

    if "S3" in wanted:
        with scenario("S3"):
            run_poc(tl, args, "S3", 80, nonce)

    if "S4" in wanted:
        for port, label in VARIANT_PORTS.items():
            sid = f"S4-{port}"
            try:
                socket.create_connection((host, port), timeout=3).close()
            except OSError:
                tl.log(kind="skip", scenario=sid, reason=f"port {port} closed ({label})")
                continue
            with scenario(sid, port):
                tl.log(kind="note", scenario=sid, site=label)
                run_poc(tl, args, sid, port, uuid.uuid4().hex[:8])

    if "S5" in wanted:
        nuclei = shutil.which("nuclei")
        if not nuclei:
            tl.log(kind="skip", scenario="S5", reason="nuclei not on PATH")
        else:
            with scenario("S5"):
                cmd = [nuclei, "-id", "CVE-2026-142748", "-u", f"http://{host}", "-jsonl",
                       "-o", os.path.join(args.out, "S5_nuclei.jsonl"), "-disable-update-check"]
                tl.log(kind="exec", scenario="S5", cmd=cmd)
                p = subprocess.run(cmd, capture_output=True, text=True)
                tl.log(kind="result", scenario="S5", exit=p.returncode, stdout=p.stdout[-400:])

    if "S6" in wanted:
        cmd = [sys.executable, "-I", args.poc, "--target", f"http://{host}", "--nonce", nonce, "--dry-run"]
        p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
        path = os.path.join(args.out, "S6_dryrun_requests.txt")
        with open(path, "w", encoding="utf-8") as f:
            f.write(p.stdout)
        tl.log(kind="result", scenario="S6", output=path)

    tl.log(kind="done", run=args.run)
    print(f"[+] Timeline: {os.path.join(args.out, 'timeline.jsonl')}")


if __name__ == "__main__":
    main()
