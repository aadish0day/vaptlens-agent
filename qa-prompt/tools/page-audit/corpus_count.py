#!/usr/bin/env python3
"""What each scan file holds, counted from the raw file only (never with app code).
usage: python3 -I corpus_count.py <list.txt> <out.jsonl>     list.txt: one absolute path per line; files are only read.
raw = records in the file; uniq = records that differ in what identifies a finding (host, port, rule, place)."""
import sys, os, json, csv, io
import xml.etree.ElementTree as ET


def g(o, *ks):
    for k in ks:
        o = o.get(k) if isinstance(o, dict) else None
    return o


def xml(p):
    keys, tag = [], None
    root = ET.parse(p).getroot()
    tag = root.tag.split("}")[-1]
    if tag == "NessusClientData_v2":
        for h in root.iter("ReportHost"):
            for i in h.findall("ReportItem"):
                keys.append((h.get("name"), i.get("port"), i.get("protocol"), i.get("pluginID")))
        return "nessus", keys
    if tag in ("report", "get_reports_response", "get_results_response"):
        for r in root.iter("result"):
            n = r.find("nvt")
            if n is not None and r.find("host") is not None:
                keys.append(((r.findtext("host") or "").strip(), r.findtext("port"), n.get("oid")))
        return "openvas-xml", keys
    if tag == "nmaprun":
        for h in root.iter("host"):
            a = h.find("address")
            for pt in h.iter("port"):
                if (pt.find("state") is not None) and pt.find("state").get("state") == "open":
                    keys.append((a.get("addr") if a is not None else "", pt.get("portid"), pt.get("protocol"), "port"))
                    for s in pt.findall("script"):
                        keys.append((a.get("addr") if a is not None else "", pt.get("portid"), pt.get("protocol"), s.get("id")))
            for s in h.findall("hostscript/script"):
                keys.append((a.get("addr") if a is not None else "", "0", "", s.get("id")))
        return "nmap", keys
    if tag == "OWASPZAPReport":
        for s in root.iter("site"):
            for a in s.iter("alertitem"):
                keys.append((s.get("name"), a.findtext("pluginid"), a.findtext("alertRef"), a.findtext("alert")))
        return "zap-xml", keys
    if tag in ("niktoscan", "niktoscans"):
        for s in root.iter("scandetails"):
            for i in s.findall("item"):
                keys.append((s.get("targetip"), s.get("targetport"), i.get("id"), i.findtext("uri"), i.get("method")))
        return "nikto-xml", keys
    if tag == "issues":
        for i in root.iter("issue"):
            keys.append((i.findtext("host"), i.findtext("path"), i.findtext("type"), i.findtext("location")))
        return "burp", keys
    if tag == "ScanGroup":
        for i in root.iter("ReportItem"):
            keys.append((i.findtext("Name"), i.findtext("Affects"), i.findtext("Details"), i.findtext("Parameter")))
        return "acunetix-xml", keys
    if tag == "analysis":
        for d in root.iter():
            if d.tag.split("}")[-1] == "dependency":
                fn = next((c.text for c in d if c.tag.split("}")[-1] == "filePath"), "")
                for v in d.iter():
                    if v.tag.split("}")[-1] == "vulnerability":
                        keys.append((fn, next((c.text for c in v if c.tag.split("}")[-1] == "name"), "")))
        return "depcheck-xml", keys
    return "xml:" + tag, [(e.tag, i) for i, e in enumerate(root)]


def one_json(j):
    k = []
    if isinstance(j, list):
        if j and isinstance(j[0], dict) and ("template-id" in j[0] or "templateID" in j[0]):
            return "nuclei", [nuclei(o) for o in j]
        if j and isinstance(j[0], dict) and "vulnerabilities" in j[0]:
            for h in j:
                for v in h.get("vulnerabilities") or []:
                    k.append((h.get("host"), h.get("port"), v.get("id"), v.get("url"), v.get("method"), v.get("msg")))
            return "nikto-json", k
        return "json-list", [(i,) for i in range(len(j))]
    if isinstance(j.get("export"), dict) and "scans" in j["export"]:  # Acunetix full export
        for scan in j["export"]["scans"]:
            for v in scan.get("vulnerabilities") or []:
                i = v.get("info") or {}
                k.append((g(scan, "info", "host"), i.get("vt_id"), i.get("loc_id"), i.get("vuln_id"), i.get("details"), i.get("request")))
        return "acunetix-json", k
    if "template-id" in j or "templateID" in j:
        return "nuclei", [nuclei(j)]
    if "matches" in j and "source" in j:
        for m in j["matches"] or []:
            a = m.get("artifact") or {}
            k.append((g(m, "vulnerability", "id"), a.get("name"), a.get("version"), json.dumps(a.get("locations"), sort_keys=True)))
        return "grype", k
    if "SchemaVersion" in j or "Results" in j:
        for r in j.get("Results") or []:
            t = r.get("Target")
            for v in r.get("Vulnerabilities") or []:
                k.append((t, v.get("VulnerabilityID"), v.get("PkgName"), v.get("InstalledVersion"), v.get("PkgPath")))
            for s in r.get("Secrets") or []:
                k.append((t, "secret", s.get("RuleID"), s.get("StartLine")))
            for m in r.get("Misconfigurations") or []:
                if m.get("Status", "FAIL") == "FAIL":
                    k.append((t, "misconf", m.get("ID"), g(m, "CauseMetadata", "StartLine")))
        return "trivy", k
    if j.get("bomFormat") == "CycloneDX":
        for v in j.get("vulnerabilities") or []:
            for a in v.get("affects") or [{}]:
                k.append((v.get("id"), a.get("ref")))
        return "cyclonedx", k
    if "runs" in j:
        for r in j["runs"]:
            for x in r.get("results") or []:
                if not x.get("suppressions"):
                    loc = (x.get("locations") or [{}])[0]
                    k.append((x.get("ruleId"), g(loc, "physicalLocation", "artifactLocation", "uri"), g(loc, "physicalLocation", "region", "startLine"), g(x, "message", "text")))
        return "sarif", k
    if "site" in j:
        for s in j["site"] if isinstance(j["site"], list) else [j["site"]]:
            for a in s.get("alerts") or []:
                k.append((s.get("@name"), a.get("pluginid"), a.get("alertRef"), a.get("alert")))
        return "zap-json", k
    if "results" in j and isinstance(j["results"], list) and (not j["results"] or "packages" in j["results"][0]):
        for r in j["results"]:
            for p in r.get("packages") or []:
                for v in p.get("vulnerabilities") or []:
                    k.append((g(r, "source", "path"), g(p, "package", "name"), g(p, "package", "version"), v.get("id")))
        return "osv", k
    if "dependencies" in j and ("reportSchema" in j or "scanInfo" in j):
        for d in j["dependencies"]:
            for v in d.get("vulnerabilities") or []:
                k.append((d.get("filePath"), v.get("name")))
        return "depcheck-json", k
    if "@context" in j and "statements" in j:
        return "openvex", [(i,) for i in range(len(j["statements"]))]
    if "classifications" in j and isinstance(j.get("vulnerabilities"), dict):
        for part in ("vulnerabilities", "anomalies", "additionals"):
            for cat, items in (j.get(part) or {}).items():
                for v in items:
                    k.append((part, cat, v.get("method"), v.get("path"), v.get("parameter"), v.get("info")))
        return "wapiti", k
    if isinstance(j.get("vulnerabilities"), list) and ("packageManager" in j or "dependencyCount" in j or "projectName" in j):
        for v in j["vulnerabilities"]:
            k.append((v.get("id"), v.get("packageName"), v.get("version")))
        return "snyk", k
    if isinstance(j.get("vulnerabilities"), list) and ("host" in j or "ip" in j):
        for v in j["vulnerabilities"]:
            k.append((j.get("host"), j.get("port"), v.get("id"), v.get("url"), v.get("method"), v.get("msg")))
        return "nikto-json", k
    return "json:" + ",".join(sorted(j)[:4]), []


def nuclei(o):
    return (o.get("template-id") or o.get("templateID"), o.get("matcher-name") or o.get("matcher_name"), o.get("matched-at") or o.get("matched"), o.get("extracted-results") and json.dumps(o["extracted-results"]))


def count(p):
    with open(p, "rb") as f:
        head = f.read(4096).lstrip(b"\xef\xbb\xbf \r\n\t")
    if not head:
        return "empty", []
    if head.startswith(b"<"):
        return xml(p)
    if head[:1] in (b"{", b"["):
        text = open(p, encoding="utf-8-sig", errors="replace").read()
        try:
            return one_json(json.loads(text))
        except json.JSONDecodeError:
            rows = [json.loads(x) for x in text.splitlines() if x.strip()]
            if rows and ("template-id" in rows[0] or "templateID" in rows[0]):
                return "nuclei", [nuclei(o) for o in rows]
            return "jsonl", [(i,) for i in range(len(rows))]
    rows = list(csv.reader(io.StringIO(open(p, encoding="utf-8-sig", errors="replace").read())))
    return "csv", [tuple(r) for r in rows[1:] if r]


with open(sys.argv[2], "w") as out:
    for p in open(sys.argv[1]).read().splitlines():
        if not p:
            continue
        try:
            fmt, keys = count(p)
            rec = dict(file=p, bytes=os.path.getsize(p), fmt=fmt, raw=len(keys), uniq=len({json.dumps(k, default=str, sort_keys=True) for k in keys}))
        except Exception as e:  # a damaged file is a result too
            rec = dict(file=p, bytes=os.path.getsize(p), fmt="error", raw=0, uniq=0, error=str(e)[:120])
        out.write(json.dumps(rec) + "\n")
        out.flush()
