#!/usr/bin/env python3
"""ingest_b3nac_mac.py — turn the B3nac Android-Reports-and-Resources README
links into mobilesec xroots rows. Runs ON THE MAC."""
import json, os, re, hashlib

SRC = os.path.expanduser("~/h1scrape_run/b3nac_readme.md")
DS = os.path.expanduser("~/Desktop/datasets/xroots/h1_xroots/mobilesec/reports")
os.makedirs(DS, exist_ok=True)

s = open(SRC, encoding="utf-8", errors="ignore").read()
links = re.findall(r"\[([^\]]{8,160})\]\((https?://[^)]+)\)", s)

def clean(t):
    return re.sub(r"\s+", " ", t).strip()[:250]

made = 0
for title, url in links:
    title = clean(title)
    if not title or url.endswith((".png", ".jpg", ".gif", ".pdf", ".zip")):
        continue
    rid = "mob-" + hashlib.md5(url.encode()).hexdigest()[:12]
    rd = os.path.join(DS, rid)
    if os.path.exists(os.path.join(rd, "meta.json")):
        continue
    year = None
    m = re.search(r"(20[12]\d)", url)
    if m:
        year = m.group(1)
    meta = {
        "id": rid,
        "title": title,
        "url": url,
        "source": "mobilesec",
        "domain": url.split("/")[2] if "//" in url else None,
        "program": "B3nac Android-Reports-and-Resources (mobile)",
        "program_name": None,
        "categories": {},
        "n_images": 0,
        "image_dir": None,
        "submitted": None,
        "disclosed": None,
        "year": year,
        "severity": None,
        "weakness": None,
        "bounty": None,
        "status": "ok",
        "h1_id": None,
    }
    os.makedirs(rd, exist_ok=True)
    json.dump(meta, open(os.path.join(rd, "meta.json"), "w"), indent=1)
    open(os.path.join(rd, "report.md"), "w").write(
        f"# {title}\n\n> Mobile security resource/report link from B3nac's curated Android reports list.\n\nURL: {url}\n")
    made += 1
print("mobilesec rows:", made)
