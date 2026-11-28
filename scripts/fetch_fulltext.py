#!/usr/bin/env python3
"""fetch_fulltext.py — fetch full public JSON for NEW ids found by the index scrape.

Reads ~/h1scrape/stubs_*.jsonl, skips ids in known_ids.txt, skips ids already
fetched (full/*.json or gone.txt journal), fetches /reports/<id>.json (plain
requests — works from the Mac), writes full/<id>.json. Resumable.

Usage: python3 fetch_fulltext.py --delay 0.35 [--limit N]
"""
import argparse, glob, json, os, time, urllib.request, urllib.error

OUT = os.path.expanduser("~/h1scrape")
FULL = os.path.join(OUT, "full")
os.makedirs(FULL, exist_ok=True)
UA = {"User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36"}

def fetch(rid):
    req = urllib.request.Request(f"https://hackerone.com/reports/{rid}.json", headers=UA)
    try:
        with urllib.request.urlopen(req, timeout=25) as r:
            return r.status, json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        return e.code, None
    except Exception:
        return None, None

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--delay", type=float, default=0.35)
    ap.add_argument("--limit", type=int, default=1000000)
    args = ap.parse_args()
    known_path = os.path.expanduser("~/h1scrape_run/known_ids.txt")
    known = {l.strip() for l in open(known_path)} if os.path.exists(known_path) else set()
    todo = []
    for f in glob.glob(os.path.join(OUT, "stubs_*.jsonl")):
        for line in open(f):
            try:
                rid = str(json.loads(line)["id"])
            except Exception:
                continue
            if rid.isdigit() and rid not in known:
                todo.append(rid)
    todo = sorted(set(todo))
    gone_path = os.path.join(OUT, "gone.txt")
    gone = {l.strip() for l in open(gone_path)} if os.path.exists(gone_path) else set()
    todo = [r for r in todo if r not in gone and not os.path.exists(os.path.join(FULL, r + ".json"))]
    print(f"[fulltext] todo={len(todo)} (known={len(known)})", flush=True)
    n_ok = n_gone = 0
    for i, rid in enumerate(todo):
        code, d = fetch(rid)
        if code == 200 and d:
            open(os.path.join(FULL, rid + ".json"), "w").write(json.dumps(d))
            n_ok += 1
        else:
            with open(gone_path, "a") as g:
                g.write(rid + "\n")
            n_gone += 1
        if (i + 1) % 200 == 0:
            print(f"[fulltext] {i + 1}/{len(todo)} ok={n_ok} gone={n_gone}", flush=True)
        if i + 1 >= args.limit:
            break
        time.sleep(args.delay)
    print(f"[fulltext] DONE ok={n_ok} gone={n_gone}", flush=True)

if __name__ == "__main__":
    main()
