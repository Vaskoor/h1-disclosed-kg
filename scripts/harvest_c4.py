#!/usr/bin/env python3
"""harvest_c4.py — harvest code4rena contest reports from the code-423n4 GitHub org.

Runs ON THE MAC (uses gh CLI auth). For each repo: fetch root *.md files
(report.md, results.md, gasreport.md) via raw.githubusercontent (no rate limit).
Writes xroots entries:
  ~/Desktop/datasets/xroots/h1_xroots/web3c4/reports/<repo>/{meta.json,report.md}
"""
import json, os, subprocess, sys, time, urllib.request

DS = os.path.expanduser("~/Desktop/datasets/xroots/h1_xroots/web3c4/reports")
os.makedirs(DS, exist_ok=True)
UA = {"User-Agent": "Mozilla/5.0"}

def gh(path):
    r = subprocess.run(["gh", "api", path], capture_output=True, text=True, timeout=60)
    if r.returncode != 0:
        return None
    try:
        return json.loads(r.stdout)
    except Exception:
        return None

def raw(url):
    req = urllib.request.Request(url, headers=UA)
    try:
        with urllib.request.urlopen(req, timeout=40) as resp:
            return resp.read().decode("utf-8", "ignore")
    except Exception:
        return None

def main():
    repos = []
    for page in range(1, 16):
        batch = gh(f"orgs/code-423n4/repos?per_page=100&page={page}")
        if not batch:
            break
        repos.extend(batch)
        if len(batch) < 100:
            break
        time.sleep(0.5)
    print(f"[c4] repos listed: {len(repos)}", flush=True)
    made = skipped = 0
    for repo in repos:
        name = repo.get("name", "")
        if not name:
            continue
        rd = os.path.join(DS, name)
        if os.path.exists(os.path.join(rd, "meta.json")):
            skipped += 1
            continue
        desc = (repo.get("description") or "").strip()
        default_branch = repo.get("default_branch") or "main"
        parts = []
        for fn in ("report.md", "results.md", "gasreport.md"):
            txt = raw(f"https://raw.githubusercontent.com/code-423n4/{name}/{default_branch}/{fn}")
            if txt and len(txt) > 200:
                parts.append(f"## {fn}\n\n{txt}")
            time.sleep(0.15)
        body = "\n\n---\n\n".join(parts)
        if len(body) < 300:
            continue
        year = name.split("-")[0] if name[:4].isdigit() else None
        meta = {
            "id": f"c4-{name}",
            "title": f"code4rena audit contest: {name}" + (f" — {desc[:150]}" if desc else ""),
            "url": f"https://github.com/code-423n4/{name}",
            "source": "web3c4",
            "domain": "github.com",
            "program": "code4rena (web3 audit contest)",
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
        open(os.path.join(rd, "report.md"), "w").write(f"# {meta['title']}\n\n{body[:900000]}\n")
        made += 1
        if made % 25 == 0:
            print(f"[c4] made={made} ({name})", flush=True)
    print(f"[c4] DONE made={made} skipped={skipped}", flush=True)

if __name__ == "__main__":
    main()
