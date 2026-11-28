#!/usr/bin/env python3
"""ingest_stubs_mac.py — build xroots entries from the index stubs (and full JSONs).

Runs ON THE MAC. Reads ~/h1scrape/stubs_*.jsonl (+ ~/h1scrape/full/*.json when
present), dedupes against known_ids.txt, writes:
  ~/Desktop/datasets/xroots/h1_xroots/h1stub/reports/<id>/{meta.json,report.md}   (index-only rows)
  ~/Desktop/datasets/xroots/h1_xroots/h1deep2/reports/<id>/{meta.json,report.md}  (full-text rows)
"""
import glob, json, os, re

SCRAPE = os.path.expanduser("~/h1scrape")
KNOWN = os.path.expanduser("~/h1scrape_run/known_ids.txt")
DS = os.path.expanduser("~/Desktop/datasets/xroots/h1_xroots")

known = {l.strip() for l in open(KNOWN)} if os.path.exists(KNOWN) else set()
known_ids_int = {int(k) for k in known if k.isdigit()}

fulls = set(os.path.basename(p)[:-5] for p in glob.glob(os.path.join(SCRAPE, "full", "*.json")))
stubs = {}
for f in glob.glob(os.path.join(SCRAPE, "stubs_*.jsonl")):
    for line in open(f):
        try:
            r = json.loads(line)
            rid = str(r.get("id"))
            if rid.isdigit():
                stubs.setdefault(rid, r)
        except Exception:
            pass

def d_only(s):
    return str(s)[:10] if s else None

def clean(t):
    return re.sub(r"\s+", " ", str(t or "")).strip()[:300] or None

made_stub = made_full = skipped = 0
for rid, r in sorted(stubs.items()):
    if int(rid) in known_ids_int:
        skipped += 1
        continue
    team = r.get("team") or {}
    sev = r.get("severity_rating")
    if isinstance(sev, float):
        sev = None
    meta = {
        "id": int(rid),
        "title": clean(r.get("title")),
        "url": r.get("url") or f"https://hackerone.com/reports/{rid}",
        "source": "h1stub",
        "domain": "hackerone.com",
        "program": clean(team.get("handle")),
        "program_name": clean(team.get("name")),
        "categories": {},
        "n_images": 0,
        "image_dir": None,
        "submitted": None,
        "disclosed": d_only(r.get("disclosed_at")),
        "year": d_only(r.get("disclosed_at"))[:4],
        "severity": sev,
        "weakness": clean(r.get("cwe")),
        "bounty": None,
        "status": "resolved",
        "h1_id": int(rid),
        "cve_ids": r.get("cve_ids"),
    }
    rd = os.path.join(DS, "h1stub", "reports", rid)
    os.makedirs(rd, exist_ok=True)
    fp = os.path.join(SCRAPE, "full", rid + ".json")
    src, origin = None, "h1stub"
    if rid in fulls:
        try:
            src = json.load(open(fp))
            origin = "h1deep2"
        except Exception:
            src = None
    if src:
        meta["source"] = "h1deep2"
        meta["via"] = "h1 index scrape + public report JSON"
        vi = src.get("vulnerability_information") or ""
        meta["submitted"] = d_only(src.get("submitted_at") or src.get("created_at"))
        if src.get("bounty_awarded_at") or src.get("bounty_amount"):
            meta["bounty"] = src.get("bounty_amount")
        meta["status"] = clean(src.get("state") or src.get("substate")) or "resolved"
        rd = os.path.join(DS, "h1deep2", "reports", rid)
        os.makedirs(rd, exist_ok=True)
        body = re.sub(r"<[^>]+>", " ", str(vi))
        body = re.sub(r"\n{3,}", "\n\n", body).strip()
        md = f"# {meta['title']}\n\n> Disclosed report {rid} ({meta['disclosed']}) — {meta['program']}, severity: {meta['severity']}\n\n{body[:200000]}\n"
        made_full += 1
    else:
        meta["via"] = "h1 index scrape (stub)"
        md = f"# {meta['title']}\n\n> Disclosed report {rid} ({meta['disclosed']}) — program: {meta['program']}, severity: {meta['severity']}, status: {meta['status']}\n"
        if meta.get("cve_ids"):
            md += f"> CVEs: {', '.join(map(str, meta['cve_ids']))}\n"
        md += "\n(Index stub; full text at report URL.)\n"
        made_stub += 1
    json.dump(meta, open(os.path.join(rd, "meta.json"), "w"), indent=1)
    open(os.path.join(rd, "report.md"), "w").write(md)

print(f"stubs_seen={len(stubs)} skipped_known={skipped} stub_rows={made_stub} fulltext_rows={made_full}")
