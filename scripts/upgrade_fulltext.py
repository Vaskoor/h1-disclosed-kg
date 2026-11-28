#!/usr/bin/env python3
"""upgrade_fulltext_mac.py — build h1deep3 root from ~/h1scrape/full/*.json
(full live report JSONs), skipping ids already in h1deep and known_ids."""
import glob, json, os, re

SCRAPE = os.path.expanduser("~/h1scrape")
DS = os.path.expanduser("~/Desktop/datasets/xroots/h1_xroots")
KNOWN = os.path.expanduser("~/h1scrape_run/known_ids.txt")
known = {l.strip() for l in open(KNOWN)} if os.path.exists(KNOWN) else set()
h1deep_ids = set(os.listdir(os.path.join(DS, "h1deep", "reports"))) if os.path.isdir(os.path.join(DS, "h1deep", "reports")) else set()

def d_only(s):
    return str(s)[:10] if s else None

def clean(t):
    return re.sub(r"\s+", " ", str(t or "")).strip()[:300] or None

made = 0
for fp in sorted(glob.glob(os.path.join(SCRAPE, "full", "*.json"))):
    rid = os.path.basename(fp)[:-5]
    if not rid.isdigit() or rid in known or rid in h1deep_ids:
        continue
    try:
        d = json.load(open(fp))
    except Exception:
        continue
    team = (d.get("team") or {}) if isinstance(d.get("team"), dict) else {}
    sev = ((d.get("severity") or {}).get("rating") if isinstance(d.get("severity"), dict) else None) or d.get("severity_rating")
    meta = {
        "id": int(rid),
        "title": clean(d.get("title")),
        "url": d.get("url") or f"https://hackerone.com/reports/{rid}",
        "source": "h1deep3",
        "domain": "hackerone.com",
        "program": clean(team.get("handle")),
        "program_name": clean(team.get("name")),
        "categories": {},
        "n_images": 0,
        "image_dir": None,
        "submitted": d_only(d.get("submitted_at") or d.get("created_at")),
        "disclosed": d_only(d.get("disclosed_at")),
        "year": d_only(d.get("disclosed_at"))[:4],
        "severity": sev,
        "weakness": clean((d.get("weakness") or {}).get("name") if isinstance(d.get("weakness"), dict) else d.get("weakness")),
        "bounty": d.get("bounty_amount"),
        "status": clean(d.get("state") or d.get("substate")) or "resolved",
        "h1_id": int(rid),
        "cve_ids": d.get("cve_ids"),
        "via": "h1 index scrape + live report JSON",
    }
    rd = os.path.join(DS, "h1deep3", "reports", rid)
    os.makedirs(rd, exist_ok=True)
    json.dump(meta, open(os.path.join(rd, "meta.json"), "w"), indent=1)
    body = re.sub(r"<[^>]+>", " ", str(d.get("vulnerability_information") or ""))
    body = re.sub(r"\n{3,}", "\n\n", body).strip()
    md = f"# {meta['title']}\n\n> Disclosed report {rid} ({meta['disclosed']}) — {meta['program']}, severity: {meta['severity']}, status: {meta['status']}\n\n{body[:200000]}\n"
    open(os.path.join(rd, "report.md"), "w").write(md)
    made += 1
print("h1deep3 rows:", made)
