import json, os, time
from playwright.sync_api import sync_playwright
OUT = os.path.expanduser("~/h1scrape")
body0 = json.load(open(os.path.join(OUT, "capture.json")))
JS = """async (body) => { const r = await fetch('https://hackerone.com/graphql', {method:'POST', credentials:'include', headers:{'Content-Type':'application/json'}, body: JSON.stringify(body)}); let j=null; try{j=await r.json()}catch(e){}; return {status:r.status, json:j}; }"""
variants = [
    "severity:critical",
    "disclosed:true severity:critical",
    "severity_rating:critical",
    "disclosed:true AND severity_rating:critical",
    "disclosed_at:>2026-01-01",
    "disclosed:true AND disclosed_at:>2026-06-01",
    "disclosed:true AND disclosed_at:[2022-01-01 TO 2023-01-01]",
    "cve_ids:*",
]
with sync_playwright() as p:
    browser = p.chromium.launch(headless=False, channel="chrome", args=["--disable-blink-features=AutomationControlled"])
    ctx = browser.new_context(viewport={"width": 1440, "height": 900})
    page = ctx.new_page()
    page.goto("https://hackerone.com/hacktivity", wait_until="domcontentloaded", timeout=90000)
    time.sleep(6)
    for qs in variants:
        b = json.loads(json.dumps(body0))
        b["variables"]["queryString"] = qs
        b["variables"]["from"] = 0
        r = page.evaluate(JS, b)
        j = r.get("json") or {}
        total = None
        try: total = j["data"]["search"]["total_count"]
        except Exception: pass
        errs = json.dumps(j.get("errors"))[:220] if j.get("errors") else None
        print(f"QS {qs!r} -> status={r.get('status')} total={total} err={errs}", flush=True)
        time.sleep(1.2)
    browser.close()
