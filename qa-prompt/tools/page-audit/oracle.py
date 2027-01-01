#!/usr/bin/env python3
"""Expected values for the `main` audit workspace, computed from the raw files only (never from app code).
usage: python3 -I oracle.py <dataDir> <AS_OF yyyy-mm-dd>   -> JSON on stdout
Scan A = old-*.nessus, scan B = new-*.nessus. A host absent from B stays open ("not re-scanned")."""
import sys, glob, json, csv, re, datetime as dt
import xml.etree.ElementTree as ET
SEV = ["info", "low", "medium", "high", "critical"]
d, asof = sys.argv[1], dt.date.fromisoformat(sys.argv[2])

def scan(prefix):
    out, hosts, date = {}, set(), None
    for f in sorted(glob.glob(f"{d}/{prefix}-*.nessus")):
        for h in ET.parse(f).iter("ReportHost"):
            name = h.get("name"); hosts.add(name)
            # the app dates a scan in the importing machine's local time: convert the epoch the same way
            st = next((t.text for t in h.iter("tag") if t.get("name") == "HOST_START_TIMESTAMP"), None)
            if st: date = max(date or dt.date.min, dt.datetime.fromtimestamp(int(st)).date())
            for i in h.findall("ReportItem"):
                k = f"{name}|{i.get('port')}|{i.get('protocol')}|{i.get('pluginID')}"
                cves = sorted({c.text for c in i.findall("cve")})
                out[k] = dict(host=name, port=i.get("port"), proto=i.get("protocol"), plugin=i.get("pluginID"),
                              name=i.get("pluginName").strip(), sev=SEV[int(i.get("severity"))], cves=cves)
    return out, hosts, date

A, hostsA, dateA = scan("old")
B, hostsB, dateB = scan("new")
assets = {r["host"]: r for r in csv.DictReader(open(f"{d}/assets.csv"))}
active, fixed = {}, {}
for k, v in B.items():
    active[k] = dict(v, first=str(dateA if k in A else dateB), group="persistent" if k in A else "new")
for k, v in A.items():
    if k in B: continue
    if v["host"] in hostsB: fixed[k] = dict(v, first=str(dateA), fixedOn=str(dateB))
    else: active[k] = dict(v, first=str(dateA), group="notRescanned")

def window(sev, tier):
    if sev == "info": return None
    base = {"critical": 14, "high": 30, "medium": 90, "low": 180}
    return {1: {"critical": 7, "high": 15}}.get(tier, {}).get(sev, base[sev])

for v in active.values():
    w = window(v["sev"], int(assets.get(v["host"], {}).get("tier", 2)))
    age = (asof - dt.date.fromisoformat(v["first"])).days
    v["window"] = w
    v["daysLeft"] = None if w is None else w - age
    v["breached"] = w is not None and age > w

def count(rows, key):
    c = {}
    for v in rows: c[v[key]] = c.get(v[key], 0) + 1
    return c

kev = [t.text.replace("/", "-") for f in glob.glob(f"{d}/*.nessus") for t in ET.parse(f).iter("cisa-known-exploited")]
subnets = sorted({".".join(h.split(".")[:3]) for h in {v["host"] for v in active.values()}})
json.dump(dict(
    dateA=str(dateA), dateB=str(dateB), hosts=sorted(hostsA | hostsB), hostsB=sorted(hostsB),
    active=len(active), fixed=len(fixed), new=sum(v["group"] == "new" for v in active.values()),
    persistent=sum(v["group"] == "persistent" for v in active.values()),
    notRescanned=sum(v["group"] == "notRescanned" for v in active.values()),
    bySev=count(active.values(), "sev"), byHost=count(active.values(), "host"),
    bySevHost={h: count([v for v in active.values() if v["host"] == h], "sev") for h in sorted(hostsA | hostsB)},
    breached=sum(v["breached"] for v in active.values()),
    breachedBySev=count([v for v in active.values() if v["breached"]], "sev"),
    ports=len({v["port"] for v in active.values()}), subnets=subnets,
    mttrDays=(dateB - dateA).days, tier1=sum(1 for r in assets.values() if r["tier"] == "1"),
    asOf=str(asof), kevDue=min(kev) if kev else None,
    oldCritical=next((dict(name=v["name"], host=v["host"], port=v["port"]) for v in active.values() if v["sev"] == "critical" and v["breached"]), None),
    rows=list(active.values()), fixedRows=list(fixed.values())), sys.stdout)
