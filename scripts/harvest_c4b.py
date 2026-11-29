#!/usr/bin/env python3
"""harvest_c4b.py — threaded code4rena harvest (8 workers, resume-safe).
Same output layout as harvest_c4.py; skips repos already staged."""
import json, os, subprocess, time, urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed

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

def list_repos():
    repos, page = [], 1
    while page <= 15:
        batch = gh(f"orgs/code-423n4/repos?per_page=100&page={page}")
        if not batch:
            break
        repos.extend(batch)
        if len(batch) < 100:
            break
        page += 1
    return repos

def handle(repo):
    name = repo.get("name", "")
    if not name:
        return None
    rd = os.path.join(DS, name)
    if os.path.exists(os.path.join(rd, "meta.json")):
        return "skip"
    desc = (repo.get("description") or "").strip()
    default_branch = repo.get("default_branch") or "main"
    parts = []
    for fn in ("report.md", "results.md"):
        txt = raw(f"https://raw.githubusercontent.com/code-423n4/{name}/{default_branch}/{fn}")
        if txt and len(txt) > 200:
            parts.append(f"## {fn}\n\n{txt}")
    body = "\n\n---\n\n".join(parts)
    if len(body) < 300:
        return "empty"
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
    return "ok"

def main():
    repos = list_repos()
    print(f"[c4b] repos: {len(repos)}", flush=True)
    counts = {"ok": 0, "skip": 0, "empty": 0, "err": 0}
    with ThreadPoolExecutor(max_workers=8) as ex:
        futs = {ex.submit(handle, r): r.get("name") for r in repos}
        for i, f in enumerate(as_completed(futs), 1):
            try:
                counts[f.result()] = counts.get(f.result(), 0) + 1
            except Exception:
                counts["err"] += 1
            if i % 50 == 0:
                print(f"[c4b] {i}/{len(repos)} {counts}", flush=True)
    print(f"[c4b] DONE {counts}", flush=True)

if __name__ == "__main__":
    main()
