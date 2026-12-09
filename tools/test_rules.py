#!/usr/bin/env python3
"""Offline rule tests for the NemesIIS lab.

  YARA   compiles rules/yara/nemesiis.yar; every malicious sample must hit its rule,
         every benign sample must hit nothing.
  Sigma  a small evaluator for the webserver rules (contains / all / endswith / startswith /
         re / equals, and/or/not conditions) run line by line over W3C logs:
         malicious lines must alert, benign lines must not.

Works on the synthetic samples (tools/make_samples.py) and on a real lab run:
    python tools/test_rules.py                      # samples/
    python tools/test_rules.py --run runs/<id>      # real artifacts: reports hits, no asserts

Requires: yara-python, PyYAML.
"""

import argparse
import glob
import os
import re
import sys

import yaml
import yara

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
FAILS = []


def check(cond, msg):
    print(("  PASS  " if cond else "  FAIL  ") + msg)
    if not cond:
        FAILS.append(msg)


# ------------------------------------------------------------------------------ YARA ---
def yara_tests(samples):
    rules = yara.compile(filepath=os.path.join(ROOT, "rules", "yara", "nemesiis.yar"))
    print("[YARA] compiled OK")
    expect = {
        "tempaspnet/App_Web_synthetic.0.vb": {"NemesIIS_Generated_VB_Source_Injection"},
        "tempaspnet/default.aspx.synthetic.compiled": {"NemesIIS_Compiled_Preservation_File"},
        "iis/u_ex_synthetic.log": {"NemesIIS_IIS_Log_Exploit_Request", "NemesIIS_PoC_Marker_Strings"},
        "pcap/nemesiis_synthetic.pcap": {"NemesIIS_PoC_Marker_Strings", "NemesIIS_IIS_Log_Exploit_Request"},
    }
    for rel, want in expect.items():
        hits = {m.rule for m in rules.match(os.path.join(samples, rel))}
        check(want <= hits, f"{rel}: expects {sorted(want)}, got {sorted(hits)}")
    for path in glob.glob(os.path.join(samples, "benign", "*")):
        hits = [m.rule for m in rules.match(path)]
        check(not hits, f"benign/{os.path.basename(path)}: no hits (got {hits})")


# ----------------------------------------------------------------------------- Sigma ---
def value_match(field_val, modifiers, pattern):
    if field_val is None:
        return False
    if isinstance(pattern, int):
        pattern = str(pattern)
    if "re" in modifiers:
        return re.search(pattern, field_val) is not None
    a, b = field_val.lower(), str(pattern).lower()
    if "contains" in modifiers:
        return b in a
    if "endswith" in modifiers:
        return a.endswith(b)
    if "startswith" in modifiers:
        return a.startswith(b)
    return a == b


def eval_mapping(mapping, event):
    for key, patterns in mapping.items():
        field, *mods = key.split("|")
        pats = patterns if isinstance(patterns, list) else [patterns]
        val = event.get(field)
        if "all" in mods:
            ok = all(value_match(val, mods, p) for p in pats)
        else:
            ok = any(value_match(val, mods, p) for p in pats)
        if not ok:
            return False
    return True


def eval_selection(sel, event):
    if isinstance(sel, list):                     # list of maps = OR
        return any(eval_mapping(m, event) for m in sel)
    return eval_mapping(sel, event)


def eval_rule(rule, event):
    det = dict(rule["detection"])
    cond = det.pop("condition")
    results = {name: eval_selection(sel, event) for name, sel in det.items()}
    expr = re.sub(r"[A-Za-z_][A-Za-z0-9_]*",
                  lambda m: m.group(0) if m.group(0) in ("and", "or", "not") else repr(results[m.group(0)]),
                  cond)
    return eval(expr, {"__builtins__": {}}, {})   # expression is only True/False/and/or/not/()


def parse_w3c(path):
    fields, events = [], []
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.rstrip("\r\n")
            if line.startswith("#Fields:"):
                fields = line.split()[1:]
                fields = ["c-useragent" if x == "cs(User-Agent)" else x for x in fields]
            elif line and not line.startswith("#"):
                vals = line.split(" ")
                events.append(dict(zip(fields, vals)))
    return events


def load_web_rules():
    rules = []
    for p in sorted(glob.glob(os.path.join(ROOT, "rules", "sigma", "*.yml"))):
        with open(p, encoding="utf-8") as f:
            r = yaml.safe_load(f)
        for k in ("title", "id", "logsource", "detection", "level"):
            check(k in r, f"{os.path.basename(p)} has '{k}'")
        if r["logsource"].get("category") == "webserver":
            rules.append((os.path.basename(p), r))
    return rules


def sigma_tests(samples):
    print("[Sigma] schema + webserver evaluation")
    rules = load_web_rules()
    bad = parse_w3c(os.path.join(samples, "iis", "u_ex_synthetic.log"))
    good = parse_w3c(os.path.join(samples, "benign", "u_ex_benign.log"))
    req = dict(rules)["web_iis_nemesiis_exploit_request.yml"]
    succ = dict(rules)["web_iis_nemesiis_exploit_success.yml"]
    tool = dict(rules)["web_nemesiis_poc_tooling.yml"]
    check(eval_rule(req, bad[0]) and eval_rule(req, bad[1]), "exploit_request fires on both exploit lines")
    check(eval_rule(succ, bad[0]), "exploit_success fires on the 200 line")
    check(eval_rule(succ, bad[1]), "exploit_success fires on the 500 line")
    check(not eval_rule(succ, bad[2]), "exploit_success silent on the 404 probe")
    check(all(eval_rule(tool, e) for e in bad), "poc_tooling fires on all PoC lines (UA)")
    for name, r in rules:
        fp = [e["cs-uri-stem"] for e in good if eval_rule(r, e)]
        check(not fp, f"{name}: no hits on benign log (got {fp})")
    # Decoded-only variant: a log without the custom raw-URL field still alerts.
    stripped = {k: v for k, v in bad[0].items() if not k.startswith("x-")}
    check(eval_rule(req, stripped), "exploit_request fires without the lab's custom x-* fields")


def run_report(run):
    rules = yara.compile(filepath=os.path.join(ROOT, "rules", "yara", "nemesiis.yar"))
    print(f"[run] YARA over {run}")
    for path in glob.glob(os.path.join(run, "**", "*"), recursive=True):
        if os.path.isfile(path) and os.path.getsize(path) < 512 * 1024 * 1024:
            hits = [m.rule for m in rules.match(path)]
            if hits:
                print(f"  {os.path.relpath(path, run)}: {hits}")
    print(f"[run] Sigma webserver rules over W3C logs")
    web = load_web_rules()
    for log in glob.glob(os.path.join(run, "iis", "**", "*.log"), recursive=True):
        for e in parse_w3c(log):
            fired = [n for n, r in web if eval_rule(r, e)]
            if fired:
                print(f"  {e.get('time')} {e.get('c-ip')} {e.get('sc-status')} {fired}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--samples", default=os.path.join(ROOT, "samples"))
    ap.add_argument("--run", help="a collected lab run folder: report hits instead of asserting")
    a = ap.parse_args()
    if a.run:
        run_report(a.run)
        return
    yara_tests(a.samples)
    sigma_tests(a.samples)
    print(f"\n{'ALL PASS' if not FAILS else str(len(FAILS)) + ' FAILED'}")
    sys.exit(1 if FAILS else 0)


if __name__ == "__main__":
    main()
