#!/usr/bin/env python3
"""scrape_index2.py — harvest the hacktivity index by replaying the page's own
graphql POST from inside the (Cloudflare-cleared) browser context.

v2: no DOM pagination. Capture one real POST from the page, then evaluate()
fetch() with our own variables (from/size/queryString). Resumable journal.

Usage:
  python3 scrape_index2.py --probe                     # capture+show the page's query_string
  python3 scrape_index2.py --partition critical --from-cap 9990
  python3 scrape_index2.py --partition all             # default disclosed index
Outputs:
  ~/h1scrape/stubs_<partition>.jsonl
  ~/h1scrape/capture.json   the graphql request template from the page
"""
import argparse, json, os, time
from playwright.sync_api import sync_playwright

OUT = os.path.expanduser("~/h1scrape")
CAP = os.path.join(OUT, "capture.json")

# Known-good HacktivitySearchQuery (same shape zzzteph/bugbounty-monitor uses)
QUERY_KNOWN = """
query HacktivitySearchQuery($queryString: String!, $from: Int, $size: Int, $sort: SortInput!) {
  search(index: CompleteHacktivityReportIndex, query_string: $queryString, from: $from, size: $size, sort: $sort) {
    total_count
    nodes { ... on HacktivityDocument {
      report { title url disclosed_at }
      severity_rating cwe cve_ids
      team { handle name }
    } }
  }
}"""

JS_FETCH = """
async (body) => {
  const r = await fetch('https://hackerone.com/graphql', {
    method: 'POST',
    credentials: 'include',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify(body)
  });
  const status = r.status;
  let j = null;
  try { j = await r.json(); } catch (e) { return {status: status, json: null}; }
  return {status: status, json: j};
}
"""

def rows_from(payload, out, seen):
    try:
        nodes = payload["data"]["search"]["nodes"]
        total = payload["data"]["search"].get("total_count")
    except Exception:
        return 0, None
    n = 0
    for nd in nodes or []:
        try:
            if not isinstance(nd, dict):
                continue
            rep = nd.get("report") or {}
            if not isinstance(rep, dict):
                continue
            url = rep.get("url")
            title = rep.get("title")
            disclosed_at = rep.get("disclosed_at")
            if not url or not isinstance(url, str):
                continue
            if url in seen:
                continue
            team = nd.get("team") if isinstance(nd.get("team"), dict) else {}
            row = {"id": url.rstrip("/").split("/")[-1], "url": url,
                   "title": title, "disclosed_at": disclosed_at,
                   "severity_rating": nd.get("severity_rating"), "cwe": nd.get("cwe"),
                   "cve_ids": nd.get("cve_ids"),
                   "team": {"handle": team.get("handle"), "name": team.get("name")}}
            # only mark seen after a fully built row
            seen.add(url)
            out.write(json.dumps(row, ensure_ascii=False) + "\n")
            out.flush()
            n += 1
        except Exception:
            continue
    return n, total

def capture_template(page):
    """Load hacktivity, capture one real graphql search POST body."""
    captured = {}
    dbg = open(os.path.join(OUT, "capture_debug.txt"), "w")
    def on_request(r):
        m = (r.method or "").upper()
        if m == "POST":
            pd = r.post_data or ""
            dbg.write(f"POST {r.url} :: {pd[:220]}\n")
            dbg.flush()
            try:
                body = json.loads(pd)
            except Exception:
                return
            q = json.dumps(body.get("query", "")) + json.dumps(body.get("operationName", ""))
            if "search" in q.lower() or "hacktivity" in q.lower():
                captured.setdefault("body", body)
        else:
            dbg.write(f"{m} {r.url[:120]}\n")
            dbg.flush()
    page.on("request", on_request)
    page.goto("https://hackerone.com/hacktivity?order_direction=DESCENDING&order_field=disclosed_at",
              wait_until="domcontentloaded", timeout=90000)
    for _ in range(45):
        if captured.get("body"):
            break
        time.sleep(1)
    dbg.close()
    if not captured.get("body"):
        raise RuntimeError("no graphql POST captured; see capture_debug.txt")
    return captured["body"]

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--probe", action="store_true")
    ap.add_argument("--partition", default="all",
                    help="all|critical|high|medium|low|none")
    ap.add_argument("--extra-qs", default=None, help="additional query_string AND-token, e.g. disclosed_at:[2022-01-01 TO 2023-01-01]")
    ap.add_argument("--pages", type=int, default=400)
    ap.add_argument("--delay", type=float, default=0.3)
    ap.add_argument("--asc", action="store_true", help="sort disclosed_at ASC (oldest 10k window)")
    ap.add_argument("--size", type=int, default=25, help="page size (100 = 4x fewer requests)")
    ap.add_argument("--qs", default=None, help="raw query_string override (partition token set)")
    args = ap.parse_args()
    os.makedirs(OUT, exist_ok=True)
    tag = args.partition + ("_x" if args.extra_qs else "")
    path = os.path.join(OUT, f"stubs_{tag}.jsonl")
    seen = set()
    if os.path.exists(path):
        for line in open(path):
            try:
                seen.add(json.loads(line)["url"])
            except Exception:
                pass
    with sync_playwright() as p:
        try:
            browser = p.chromium.launch(headless=False, channel="chrome",
                                        args=["--disable-blink-features=AutomationControlled"])
        except Exception as e:
            print(f"[v2] chrome channel failed ({e}); bundled chromium", flush=True)
            browser = p.chromium.launch(headless=False)
        ctx = browser.new_context(viewport={"width": 1440, "height": 900}, locale="en-US")
        page = ctx.new_page()
        # establish Cloudflare clearance + hydration, then try the KNOWN body first
        page.goto("https://hackerone.com/hacktivity?order_direction=DESCENDING&order_field=disclosed_at",
                  wait_until="domcontentloaded", timeout=90000)
        time.sleep(6)
        try:
            page.mouse.wheel(0, 4000)
        except Exception:
            pass
        time.sleep(4)
        body_known = {
            "operationName": "HacktivitySearchQuery",
            "variables": {"queryString": "disclosed:true", "size": 25, "from": 0,
                          "sort": {"field": "disclosed_at", "direction": "DESC"}},
            "query": QUERY_KNOWN,
        }
        res = page.evaluate(JS_FETCH, body_known)
        j = res.get("json") or {}
        ok = bool(j.get("data", {}).get("search"))
        errs = j.get("errors")
        print(f"[v2] known-body fetch: status={res.get('status')} ok={ok} errors={json.dumps(errs)[:300] if errs else None}", flush=True)
        if ok:
            body = body_known
            json.dump(body, open(CAP, "w"), indent=1)
        else:
            body = capture_template(page)
            json.dump(body, open(CAP, "w"), indent=1)
        print(f"[v2] captured operationName={body.get('operationName')}", flush=True)
        qs = body["variables"].get("queryString", "")
        print(f"[v2] page query_string: {qs!r}", flush=True)
        if args.qs:
            new_qs = args.qs
        elif args.partition == "all":
            new_qs = qs
        else:
            base = qs or "disclosed:true"
            new_qs = f"{base} AND severity_rating:{args.partition}"
        if args.extra_qs:
            new_qs = f"({new_qs}) AND {args.extra_qs}"
        body2 = json.loads(json.dumps(body))
        body2["variables"]["queryString"] = new_qs
        body2["variables"]["size"] = args.size
        if args.asc:
            body2["variables"]["sort"] = {"field": "disclosed_at", "direction": "ASC"}
        if args.probe:
            body2["variables"]["from"] = 0
            res = page.evaluate(JS_FETCH, body2)
            total = None
            try:
                total = res["json"]["data"]["search"]["total_count"]
            except Exception:
                pass
            print(f"[probe] {tag}: status={res.get('status')} total={total}", flush=True)
            browser.close()
            return
        outf = open(path, "a")
        total = None
        frm = len(seen) - (len(seen) % 25)
        for i in range(args.pages):
            body2["variables"]["from"] = frm
            res = page.evaluate(JS_FETCH, body2)
            j = res.get("json")
            if not j or not j.get("data"):
                print(f"[v2] from={frm} bad response status={res.get('status')}; retrying once", flush=True)
                time.sleep(5)
                res = page.evaluate(JS_FETCH, body2)
                j = res.get("json")
                if not j or not j.get("data"):
                    print("[v2] giving up partition", flush=True)
                    break
            n, total = rows_from(j, outf, seen)
            if i == 0:
                print(f"[v2] partition={tag} total_count={total} query={new_qs!r}", flush=True)
            if i % 20 == 0:
                print(f"[v2] from={frm} +{n} cumulative={len(seen)}/{total}", flush=True)
            nodes = (j.get("data", {}).get("search", {}) or {}).get("nodes") or []
            if not nodes:
                print(f"[v2] exhausted at from={frm}", flush=True)
                break
            cap = 10000 - args.size
            if frm >= cap:
                print(f"[v2] hit offset cap at {frm}", flush=True)
                break
            frm += args.size
            time.sleep(args.delay)
        outf.close()
        browser.close()
        print(f"[v2] DONE partition={tag} rows_in_file={len(seen)} total_count={total}", flush=True)

if __name__ == "__main__":
    main()
