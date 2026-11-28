#!/usr/bin/env python3
"""scrape_index.py — harvest HackerOne hacktivity index rows via headful Chrome.

The page fires POST https://hackerone.com/graphql itself (Cloudflare passes in a
real browser); we intercept those responses and extract report stubs, then click
the pagination button. Resumable: skips urls already in index.jsonl.

Usage:
  python3 scrape_index.py --pages 3                  # smoke test
  python3 scrape_index.py --pages 400 --sev critical # one severity partition
  python3 scrape_index.py --pages 400 --sev high
Outputs:
  ~/h1scrape/index_<tag>.jsonl   one stub per row
  ~/h1scrape/query_strings.txt   the query_string each response used (partition intel)
"""
import argparse, json, os, sys, time
from playwright.sync_api import sync_playwright

OUT = os.path.expanduser("~/h1scrape")
NEXT_SEL = "a.hacktivity-pagination--pagination-next-page, button.hacktivity-pagination--pagination-next-page"

def stubs_from_payload(payload, out, seen, qs_seen):
    try:
        qs = payload["data"]["search"]["query_string"] if False else None
    except Exception:
        qs = None
    n = 0
    try:
        nodes = payload["data"]["search"]["nodes"]
    except Exception:
        return 0
    for nd in nodes:
        try:
            rep = (nd or {}).get("report")
            if not rep or not rep.get("url"):
                continue
            url = rep["url"]
            if url in seen:
                continue
            seen.add(url)
            team = nd.get("team") or {}
            row = {"id": url.rstrip("/").split("/")[-1], "url": url,
                   "title": rep.get("title"), "disclosed_at": rep.get("disclosed_at"),
                   "severity_rating": nd.get("severity_rating"), "cwe": nd.get("cwe"),
                   "cve_ids": nd.get("cve_ids"),
                   "team": {"handle": team.get("handle"), "name": team.get("name")}}
            out.write(json.dumps(row, ensure_ascii=False) + "\n")
            out.flush()
            n += 1
        except Exception:
            continue
    return n

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pages", type=int, default=3)
    ap.add_argument("--tag", default="all")
    ap.add_argument("--sev", default=None, help="critical|high|medium|low|none")
    ap.add_argument("--year", default=None, help="e.g. 2022")
    args = ap.parse_args()
    os.makedirs(OUT, exist_ok=True)
    path = os.path.join(OUT, f"index_{args.tag}.jsonl")
    seen = set()
    if os.path.exists(path):
        for line in open(path):
            try:
                seen.add(json.loads(line)["url"])
            except Exception:
                pass
    print(f"[scrape] existing rows in {path}: {len(seen)}", flush=True)
    url = "https://hackerone.com/hacktivity?order_direction=DESCENDING&order_field=disclosed_at"
    if args.sev:
        url += f"&filterSEVERITY={args.sev}"
    if args.year:
        url += f"&filterREPORTED_YEAR={args.year}"
    captured = {"n": 0}
    with sync_playwright() as p:
        try:
            browser = p.chromium.launch(headless=False, channel="chrome",
                                        args=["--disable-blink-features=AutomationControlled"])
        except Exception as e:
            print(f"[scrape] chrome channel failed ({e}); falling back to bundled chromium", flush=True)
            browser = p.chromium.launch(headless=False)
        ctx = browser.new_context(viewport={"width": 1440, "height": 900}, locale="en-US")
        page = ctx.new_page()
        outf = open(path, "a")
        def on_response(r):
            try:
                if "graphql" not in r.url:
                    return
                if (r.request.method or "GET") != "POST":
                    return
                d = r.json()
                qv = {}
                try:
                    qv = json.loads(r.request.post_data or "{}").get("variables", {})
                except Exception:
                    pass
                qs = qv.get("queryString")
                if qs:
                    with open(os.path.join(OUT, "query_strings.txt"), "a") as qf:
                        qf.write(qs + "\n")
                captured["n"] += stubs_from_payload(d, outf, seen, set())
            except Exception:
                pass
        page.on("response", on_response)
        page.goto(url, wait_until="domcontentloaded", timeout=90000)
        time.sleep(8)
        got = captured["n"]
        print(f"[scrape] initial load captured {got} rows", flush=True)
        for pg in range(args.pages - 1):
            try:
                btn = page.query_selector(NEXT_SEL)
                if not btn or not btn.is_enabled():
                    print(f"[scrape] no next button at page {pg + 2}; stopping", flush=True)
                    break
                btn.scroll_into_view_if_needed()
                btn.click()
                time.sleep(2.6)
                new = captured["n"] - got
                got = captured["n"]
                if (pg + 1) % 5 == 0:
                    print(f"[scrape] page {pg + 2}: total new rows {got}", flush=True)
            except Exception as e:
                print(f"[scrape] page {pg + 2} error: {e}", flush=True)
                time.sleep(5)
        outf.close()
        browser.close()
    print(f"[scrape] DONE new={got} total_in_file={len(seen)}", flush=True)

if __name__ == "__main__":
    main()
