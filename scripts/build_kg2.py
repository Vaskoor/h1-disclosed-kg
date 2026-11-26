#!/usr/bin/env python3
"""h1_build_kg.py - Build an agent-ready knowledge-graph dataset from scraped
HackerOne reports (repo: Vaskoor/hackerone-reports scrape layout).

Input layout (produced by h1_scraper.py):
  <root>/reports/<id>/report.md      full report text w/ metadata table
  <root>/reports/<id>/meta.json      id,url,categories{TAG:rank},status,n_images,...
  <root>/reports/<id>/images/*       attachment screenshots
  <root>/categories/<TAG>/*.csv      ranked category listings

Output (agent + HuggingFace ready), all under <out>:
  data/reports.jsonl   one metadata row per report (points to text+images)
  data/nodes.jsonl     KG nodes  (report / bug_class / program)
  data/edges.jsonl     KG edges  (HAS_CLASS / FROM_PROGRAM / CHAINS_TO / IN_TOP100)
  graph/h1_kg.sqlite   FTS-searchable KG (reports, nodes, edges, chains)
  cards/<CLASS>.md     technique cards per bug class (stats+top+chains+PoC snippets)
  chains.json          data-derived chains + curated escalation ladders
  playbook/canva_playbook.md   cross-class playbook for Canva-like targets
  images/<id>/...      hardlinks (zero-copy) to raw report images
  README.md            HF dataset card (YAML frontmatter)
  PUSH_HF.md           exact commands to publish to Hugging Face
  INDEX.md             agent navigation entrypoint + query cookbook

stdlib-only. python3.9+. Idempotent: wipes and rebuilds <out>.
"""
import argparse, csv, json, os, re, sqlite3, sys, time, shutil, hashlib
from collections import Counter, defaultdict

BUG_TAGS = [
    "TOPXSS","TOPXXE","TOPCSRF","TOPIDOR","TOPRCE","TOPSQLI","TOPSSRF",
    "TOPRACECONDITION","TOPSUBDOMAINTAKEOVER","TOPOPENREDIRECT","TOPCLICKJACKING",
    "TOPDOS","TOPOAUTH","TOPACCOUNTTAKEOVER","TOPBUSINESSLOGIC","TOPAPI",
    "TOPGRAPHQL","TOPINFODISCLOSURE","TOPWEBCACHE","TOPSSTI","TOPUPLOAD",
    "TOPREQUESTSMUGGLING","TOPOPENID","TOPMOBILE","TOPFILEREADING",
    "TOPAUTHORIZATION","TOPAUTH","TOPMFA",
]
META_TAGS = {"TOP100UPVOTED", "TOPH1CTF"}
CLASS_LABELS = {
    "TOPXSS":"Cross-Site Scripting","TOPXXE":"XML External Entity","TOPCSRF":"CSRF",
    "TOPIDOR":"IDOR / BOLA","TOPRCE":"Remote Code Execution","TOPSQLI":"SQL Injection",
    "TOPSSRF":"Server-Side Request Forgery","TOPRACECONDITION":"Race Condition",
    "TOPSUBDOMAINTAKEOVER":"Subdomain Takeover","TOPOPENREDIRECT":"Open Redirect",
    "TOPCLICKJACKING":"Clickjacking","TOPDOS":"Denial of Service","TOPOAUTH":"OAuth Misconfig",
    "TOPACCOUNTTAKEOVER":"Account Takeover","TOPBUSINESSLOGIC":"Business Logic",
    "TOPAPI":"REST API Abuse","TOPGRAPHQL":"GraphQL","TOPINFODISCLOSURE":"Information Disclosure",
    "TOPWEBCACHE":"Web Cache Poisoning/Deception","TOPSSTI":"SSTI","TOPUPLOAD":"File Upload",
    "TOPREQUESTSMUGGLING":"HTTP Request Smuggling","TOPOPENID":"OpenID / OIDC",
    "TOPMOBILE":"Mobile","TOPFILEREADING":"File Reading / LFI","TOPAUTHORIZATION":"Authorization Bypass",
    "TOPAUTH":"Authentication Bypass","TOPMFA":"MFA Bypass",
}
EXTRA_FINE_LABELS = {
    "FINEXSSI":"XSSI (Cross-Site Script Inclusion)",
    "FINEHDRINJ":"HTTP Header / CRLF Injection",
    "FINEEMAIL":"Email-related Abuse",
    "FINEPRIVESC":"Local Privilege Escalation / Privesc",
    "FINEWAFBYPASS":"WAF / Security Feature Bypass",
    "FINECLOUD":"Cloud / Container Misconfiguration",
    "FINEPWN":"Memory Corruption / Binary Pwn",
    "FINECRYPTO":"Cryptographic Issues",
    "FINEPROTO":"Prototype Pollution",
    "FINEAI":"AI / LLM Abuse",
    "FINEXSLEAK":"XS-Leak / Side Channel / SOP",
    "FINESUPPLY":"CI/CD & Supply Chain",
    "FINENTAUTH":"Enterprise Auth (AD/LDAP/Kerberos)",
}
FINE_PATTERNS = [
    (r"cors|access-control-allow-origin", "FINECORS", "CORS Misconfiguration"),
    (r"postmessage|iframe.*sandbox|sandbox.*escape|cross[- ]origin", "FINEPOSTMESSAGE", "postMessage / iframe Sandbox"),
    (r"websocket|socket\.io", "FINEWEBSOCKET", "WebSocket"),
    (r"jwt|json web token", "FINEJWT", "JWT Issues"),
    (r"saml", "FINESAML", "SAML Issues"),
    (r"deserializ|unserializ|pickle\.loads|yaml\.load\b", "FINEDESER", "Insecure Deserialization"),
]
PROGRAM_NAMES = {
    "TOPHACKERONE":"HackerOne","TOPUSDEPTOFDEFENSE":"U.S. Dept of Defense",
    "TOPINTERNETBUGBOUNTY":"Internet Bug Bounty","TOPMAILRU":"Mail.ru","TOPXXAI":"xAI / X",
    "TOPVERIZONMEDIA":"Verizon Media","TOPNEWRELIC":"New Relic","TOPNEXTCLOUD":"Nextcloud",
    "TOPNODEJS":"Node.js","TOPNODEJSTHIRDPARTYMODULES":"Node.js Third-party Modules",
    "TOPSHOPIFY":"Shopify","TOPSHOPIFYSCRIPTS":"shopify-scripts","TOPGITLAB":"GitLab",
    "TOPUBER":"Uber","TOPCOINBASE":"Coinbase","TOPTIKTOK":"TikTok","TOPSLACK":"Slack",
    "TOPWORDPRESS":"WordPress","TOPVIMEO":"Vimeo","TOPVKCOM":"VK.com","TOPOWNCLOUD":"ownCloud",
    "TOPROCKETCHAT":"Rocket.Chat","TOPAUTOMATTIC":"Automattic","TOPOLX":"OLX",
}
SEV_ORDER = {"critical":4,"high":3,"medium":2,"low":1,"info":0,"informational":0,"none":-1,"n/a":-1,"":None,None:None}

CURATED_LADDERS = {
    "TOPSSRF": ["probe internal services (127.0.0.1, admin panels)","hit cloud metadata 169.254.169.254 / metadata.google.internal","harvest instance credentials / tokens","pivot to account or infra takeover"],
    "TOPIDOR": ["confirm single-object access with foreign ID","check ID guessability (sequential, weak uuid v1, leaked elsewhere)","enumerate / bulk-fetch via batch endpoints (?ids=, export)","escalate to write ops (edit, delete, role change)","frame impact: full PII of N users"],
    "TOPOAUTH": ["audit redirect_uri validation (path/query/subdomain laxity)","leak code/token via referrer, open redirect, log Injection","missing state -> login CSRF binding","token swap -> full account takeover"],
    "TOPXSS": ["find stored sinks rendered for admins/support","bypass CSP (jsonp, base-uri, nonce reuse)","admin session theft -> program-wide impact","DOM: audit postMessage listeners + iframe sandbox attrs"],
    "TOPUPLOAD": ["extension/mime/parser confusion (double ext, null byte, polyglot)","SVG/HTML upload -> stored XSS","filename path traversal / zip-slip","reach RCE via executable context or template engine"],
    "TOPGRAPHQL": ["introspection / field suggestions","hidden mutations & dangerous resolvers","object IDs in queries -> IDOR","query batching & aliases -> rate-limit bypass / DoS"],
    "TOPRACECONDITION": ["find state-changing single-use actions (vote, transfer, redeem, 2FA reset)","parallelize with N identical requests (single-packet race)","verify double-effect","frame: funds/votes/auth bypass"],
    "TOPAUTH": ["role/tenant confusion in session objects","mass assignment on profile/settings JSON","hidden admin endpoints keyed by client feature flags"],
    "TOPAUTHORIZATION": ["BFLA: admin actions callable by lower roles","BOLA: object-level checks missing behind role checks","function-level via method switch / param tampering"],
    "TOPACCOUNTTAKEOVER": ["password reset: host-header poisoning -> token leak","reset token in referrer / URL logs","pre-account takeover via unverified email + signup overlap"],
    "TOPREQUESTSMUGGLING": ["CL.TE / TE.CL / TE.TE probes","desync -> cache poison -> stored XSS","front-end request ACL bypass"],
    "TOPSUBDOMAINTAKEOVER": ["dangling CNAME scan","verify unique response fingerprint","takeover -> cookie scope / OAuth redirect abuse on parent domain"],
    "TOPOPENID": ["issuer confusion / aud validation missing","id_token signature alg none/key confusion","OIDC redirect_uri laxity"],
    "TOPMFA": ["OTP rate-limit / brute force","OTP response tampering (success:true)","reset flow skips MFA"],
    "TOPCSRF": ["state-changing actions w/o SameSite","login CSRF -> account binding","CSRF on OAuth authorize"],
    "TOPOPENREDIRECT": ["open redirect + OAuth code interception","tabnabbing on auth flows","redirect_uri allowlist escape via redirector"],
    "TOPINFODISCLOSURE": ["tokens/PII in responses, logs, referrers, public S3/GitHub","debug endpoints / verbose errors","chain leak -> ATO or IDOR"],
    "TOPSSTI": ["detect {{7*7}} / ${7*7} in templates","engine fingerprint","reach RCE via sandbox escape payloads"],
    "TOPXXE": ["OOB detection via DNS/HTTP","file read via xinclude","pivot to SSRF + cloud metadata"],
    "TOPFILEREADING": ["LFI traversal with wrappers (php://filter)","read config/creds","chain to RCE (log poisoning, session files)"],
    "TOPDOS": ["amplify: expensive regex/queries, huge allocations","no rate limit on costly endpoints","frame impact honestly: availability, not data"],
    "TOPMOBILE": ["exported components / deep links","secrets in APK/IPA, logs, screenshots","insecure local storage / webview config"],
    "TOPAPI": ["BOLA on /v1..vN object ids","mass assignment on POST/PATCH","broken pagination -> mass export"],
    "TOPBUSINESSLOGIC": ["negative/zero/max values in amounts & counts","duplicate/replay actions","workflow step skip (state machine bypass)"],
    "TOPSQLI": ["order/groupBy & IN() injection where WHERE is parameterized","second-order via stored values","auth-bypass sqli first"],
    "TOPWEBCACHE": ["unkeyed header probes (X-Forwarded-Host etc.)","cache deception: path confusion for PII","poison -> XSS at scale"],
    "TOPCLICKJACKING": ["sensitive one-click actions in iframes","drag-drop / multi-step clickjack","combine with CSRF for state change"],
}


def clean_program(tag):
    if tag in PROGRAM_NAMES: return PROGRAM_NAMES[tag]
    name = tag[4:] if tag.startswith("TOP") else tag
    name = name.replace("(IBB)", "(IBB)").replace("!", "")
    return name.title().replace("Xai", "xAI").replace("Mail.Ru", "Mail.ru")

def norm_sev(s):
    if not s: return None
    s = s.strip().lower()
    if s.startswith("crit"): return "critical"
    if s.startswith("high"): return "high"
    if s.startswith("med"): return "medium"
    if s.startswith("low"): return "low"
    if s.startswith("info"): return "info"
    if s in ("n/a","none",""): return None
    return None

def parse_md_table(text):
    fields = {}
    for m in re.finditer(r"^\|\s*(Source|Program|Reported by|Severity|Upvotes|State|Weakness|Asset|Submitted|Disclosed|Repo category tag)\s*\|\s*(.*?)\s*\|\s*$", text, re.M):
        key, val = m.group(1), m.group(2)
        val = re.sub(r"\[.*?\]\((.*?)\)", r"\1", val)      # md links -> url
        val = re.sub(r"`", "", val)
        fields[key] = val.strip()
    return fields

def extract_endpoints(body, cap=6):
    seen, out = set(), []
    for m in re.finditer(r"(?<![\w./\-])(/[a-zA-Z0-9_][a-zA-Z0-9_\-./]{3,60})", body[:3000]):
        ep = m.group(1).rstrip("./")
        low = ep.lower()
        if low.startswith(("/users/","/usr","/var/","/opt/","/library","/system","/etc","/applications","/private","/code")): continue
        if ep.count("/") > 6 or ".." in ep: continue
        if ep not in seen:
            seen.add(ep); out.append(ep)
        if len(out) >= cap: break
    return out

def extract_params(body, cap=8):
    ps = re.findall(r"[?&]([a-zA-Z_][a-zA-Z0-9_]{2,20})=", body[:3000])
    return list(dict.fromkeys(ps))[:cap]

def first_code_blocks(body, n=1, cap=400):
    blocks = re.findall(r"```[a-zA-Z0-9]*\n(.*?)```", body, re.S)
    return [b[:cap] for b in blocks[:n]]

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--maxbody", type=int, default=400000)
    ap.add_argument("--extra", action="append", default=[], help="extra writeup root (reports/ + meta.json layout)")
    args = ap.parse_args()
    root, out = os.path.expanduser(args.root), os.path.expanduser(args.out)
    repdir = os.path.join(root, "reports")
    if os.path.isdir(out): shutil.rmtree(out)
    for d in ["data","graph","cards","playbook","images"]: os.makedirs(os.path.join(out,d), exist_ok=True)
    t0 = time.time()
    log = lambda *a: print(f"[{time.strftime('%H:%M:%S')}]", *a, flush=True)

    manifest_titles = {}
    mpath = os.path.join(root, "manifest.csv")
    if os.path.exists(mpath):
        with open(mpath, newline="", encoding="utf-8", errors="replace") as f:
            for row in csv.DictReader(f):
                manifest_titles[row["id"]] = row.get("title") or ""
    log(f"manifest titles: {len(manifest_titles)}")

    # authoritative category memberships + upvote/bounty from categories/<TAG>/<TAG>.csv
    best, tagmap = {}, {}
    catdir = os.path.join(root, "categories")
    for tag in os.listdir(catdir):
        f = os.path.join(catdir, tag, tag + ".csv")
        if not os.path.exists(f): continue
        try:
            with open(f, newline="", encoding="utf-8", errors="replace") as fh:
                for r in csv.DictReader(fh):
                    rid = r.get("id")
                    if not rid: continue
                    tagmap.setdefault(rid, {})[tag] = int(r.get("rank") or 999999)
                    try: u, b = int(r.get("upvotes") or 0), int(float(r.get("bounty") or 0))
                    except Exception: u, b = 0, 0
                    rank = int(r.get("rank") or 999999)
                    cur = best.get(rid)
                    score_new = (b, u, -rank)
                    score_cur = (cur[0], cur[1], -cur[2]) if cur else None
                    if cur is None or score_new > score_cur:
                        best[rid] = (b, u, rank, tag)
        except Exception: pass
    log(f"category CSVs: {sum(len(v) for v in tagmap.values())} memberships over {len(tagmap)} ids")

    reports, all_programs = [], Counter()
    chain_pairs = defaultdict(lambda: {"count":0, "examples":[]})
    n_buggy = 0
    ids = sorted(os.listdir(repdir), key=lambda x: (len(x), x))
    log(f"report dirs: {len(ids)}")
    for i, rid in enumerate(ids, 1):
        rdir = os.path.join(repdir, rid)
        if not os.path.isdir(rdir): continue
        try: meta = json.load(open(os.path.join(rdir,"meta.json"), encoding="utf-8"))
        except Exception: meta = {}
        md_path = os.path.join(rdir, "report.md")
        try: body = open(md_path, encoding="utf-8", errors="replace").read(args.maxbody)
        except Exception: body = ""
        tbl = parse_md_table(body[:4000])
        status = meta.get("status") or "ok"
        title = (meta.get("title") if meta.get("title") is not None else None) or manifest_titles.get(rid, "") or ""
        if title.startswith("HackerOne report #"): title = ""
        cmap = dict(meta.get("categories") or {})
        cmap.update(tagmap.get(rid, {}))
        bug_tags = sorted([t for t in cmap if t in BUG_TAGS], key=lambda t: cmap[t])
        fine_tags, fine_names = [], []
        tl = title.lower() + " " + tbl.get("Weakness","").lower() + " " + body[:4000].lower()
        for pat, tag, label in FINE_PATTERNS:
            if re.search(pat, tl) and tag not in bug_tags:
                fine_tags.append(tag); fine_names.append(label)
        sev = norm_sev(tbl.get("Severity"))
        sub = tbl.get("Submitted",""); year = sub[:4] if re.match(r"^\d{4}", sub) else None
        disc = tbl.get("Disclosed","")
        prog_raw = tbl.get("Program","")
        prog_tags = [t for t in cmap if t not in BUG_TAGS and t not in META_TAGS]
        program = prog_raw.split(" (")[0] if prog_raw else (clean_program(prog_tags[0]) if prog_tags else "unknown")
        program = re.sub(r"^https?://\S+/", "", program).strip() or "unknown"
        all_programs[program] += 1
        imgs = []
        idir = os.path.join(rdir, "images")
        if os.path.isdir(idir):
            imgs = sorted(os.listdir(idir))
        has_poc = ("```" in body) or ("{F" in body) or re.search(r"steps? (to reproduce|of reproduction)", body, re.I) is not None
        row = {
            "id": int(meta.get("id") or rid), "title": title, "status": status,
            "program": program, "severity": sev, "weakness": tbl.get("Weakness") or None,
            "classes": bug_tags, "fine_classes": fine_tags, "url": meta.get("url") or f"https://hackerone.com/reports/{rid}",
            "submitted": sub or None, "disclosed": disc or None, "year": year,
            "upvotes": None, "bounty": None,
            "n_images": len(imgs), "image_dir": f"images/{rid}", "has_poc": has_poc,
            "asset": tbl.get("Asset") or None, "text_chars": len(body),
            "endpoints": extract_endpoints(body), "params": extract_params(body),
            "md_path": f"text/{rid[-1]}/{rid}.md", "report_md": f"text/{rid[-1]}/{rid}.md", "local_md": f"../reports/{rid}/report.md",
            "origin": "h1", "abs_md": md_path, "abs_imgdir": idir, "domain": None, "h1_id": None,
        }
        reports.append(row)
        if bug_tags or fine_tags: n_buggy += 1
        if len(bug_tags) >= 2:
            ordered = sorted(bug_tags, key=lambda t: cmap[t])
            for a, b in zip(ordered, ordered[1:]):
                p = chain_pairs[(a,b)]
                p["count"] += 1
                p["examples"].append(row["id"])
        if i % 1000 == 0: log(f"parsed {i}/{len(ids)}")
    log(f"parsed all in {time.time()-t0:.0f}s; with-classes={n_buggy}")

    for row in reports:
        info = best.get(str(row["id"]))
        if info:
            row["bounty"], row["upvotes"] = info[0], info[1]
            if info[3] == "TOP100UPVOTED": row["top100"] = True
    log(f"upvote/bounty enriched: {len(best)}")

    # ---------- external writeup sources (marco repo + pentester.land + curated lists) ----------
    h1_ids = {str(r["id"]) for r in reports}
    all_domains = Counter()
    origin_counter = Counter()
    n_writeups = 0
    for ex in args.extra:
        exroot = os.path.expanduser(ex)
        exrep = os.path.join(exroot, "reports")
        if not os.path.isdir(exrep):
            log(f"extra root missing: {exroot}"); continue
        for rid in sorted(os.listdir(exrep)):
            wdir = os.path.join(exrep, rid)
            if not os.path.isdir(wdir): continue
            try: wmeta = json.load(open(os.path.join(wdir, "meta.json"), encoding="utf-8"))
            except Exception: continue
            try: body = open(os.path.join(wdir, "report.md"), encoding="utf-8", errors="replace").read(args.maxbody)
            except Exception: body = ""
            cats = wmeta.get("categories") or {}
            bug_tags = sorted([t for t in cats if t in BUG_TAGS], key=lambda t: cats.get(t, 99))
            fine_tags = [t for t in cats if t not in BUG_TAGS]
            tl = (wmeta.get("title") or "").lower() + " " + body[:4000].lower()
            for pat, tag, label in FINE_PATTERNS:
                if re.search(pat, tl) and tag not in bug_tags and tag not in fine_tags:
                    fine_tags.append(tag)
            dom = wmeta.get("domain") or wmeta.get("program") or "unknown"
            prog_name = wmeta.get("program") or wmeta.get("program_name")
            if not prog_name or prog_name in ("-", "", "unknown"):
                program = f"{dom} (blog)"
            else:
                program = str(prog_name).strip()
            sub = wmeta.get("submitted")
            year = wmeta.get("year") or (sub[:4] if sub and re.match(r"^\d{4}", str(sub)) else None)
            origin = wmeta.get("source") or "writeup"
            origin_counter[origin] += 1
            all_domains[dom] += 1
            wid = wmeta.get("id") or rid
            reports.append({
                "id": wid, "title": wmeta.get("title") or wmeta.get("url") or rid,
                "status": wmeta.get("status") or "ok", "program": program,
                "severity": norm_sev(wmeta.get("severity")), "weakness": None,
                "classes": bug_tags, "fine_classes": fine_tags,
                "url": wmeta.get("url") or "", "submitted": sub, "disclosed": wmeta.get("disclosed"),
                "year": year, "upvotes": None, "bounty": wmeta.get("bounty"),
                "n_images": wmeta.get("n_images") or 0, "image_dir": f"images/{rid}", "has_poc": True,
                "asset": None, "text_chars": len(body),
                "endpoints": extract_endpoints(body), "params": extract_params(body),
                "md_path": f"text/{rid[-1]}/{rid}.md", "report_md": f"text/{rid[-1]}/{rid}.md",
                "local_md": os.path.relpath(os.path.join(wdir, "report.md"), out),
                "origin": origin, "abs_md": os.path.join(wdir, "report.md"),
                "abs_imgdir": os.path.join(wdir, "images"), "domain": dom, "h1_id": wmeta.get("h1_id"),
            })
            if bug_tags or fine_tags: n_buggy += 1
            row = reports[-1]
            if len(bug_tags) >= 2:
                ordered = sorted(bug_tags, key=lambda t: cats.get(t, 99))
                for a, b in zip(ordered, ordered[1:]):
                    p = chain_pairs[(a,b)]
                    p["count"] += 1
                    p["examples"].append(str(row["id"]))
            n_writeups += 1
    log(f"writeups ingested: {n_writeups} (origins={dict(origin_counter)}, domains={len(all_domains)})")

    # ---------- KG nodes & edges ----------
    sev_rank = lambda s: SEV_ORDER.get(s, -1) if s else -1
    byclass = defaultdict(list)
    for row in reports:
        for c in row["classes"] + row["fine_classes"]:
            byclass[c].append(row)
    nodes, edges = [], []
    for row in reports:
        rid = f"report:{row['id']}"
        nodes.append({"id": rid, "type": "report", "label": row["title"] or f"report {row['id']}",
                      "props": {"status":row["status"],"severity":row["severity"],"program":row["program"],
                                "bounty":row["bounty"],"upvotes":row["upvotes"],"year":row["year"],
                                "classes":row["classes"]+row["fine_classes"],"url":row["url"],
                                "origin":row.get("origin"),"domain":row.get("domain")}})
        for c in row["classes"]:
            edges.append({"src": rid, "dst": f"class:{c}", "type": "HAS_CLASS", "weight": 1})
        for c in row["fine_classes"]:
            edges.append({"src": rid, "dst": f"class:{c}", "type": "HAS_CLASS", "weight": 1})
        edges.append({"src": rid, "dst": f"program:{row['program']}", "type": "FROM_PROGRAM", "weight": 1})
        if row.get("origin") and row["origin"] != "h1":
            edges.append({"src": rid, "dst": f"domain:{row['domain']}", "type": "FROM_DOMAIN", "weight": 1})
        if row.get("h1_id") and str(row["h1_id"]) in h1_ids:
            edges.append({"src": rid, "dst": f"report:{row['h1_id']}", "type": "SAME_AS", "weight": 1})
        if row.get("top100"):
            edges.append({"src": rid, "dst": "class:TOP100UPVOTED", "type": "IN_TOP100", "weight": 1})
    for tag, rows_ in sorted(byclass.items()):
        label = CLASS_LABELS.get(tag) or EXTRA_FINE_LABELS.get(tag) or next((l for _,t,l in FINE_PATTERNS if t==tag), tag)
        nodes.append({"id": f"class:{tag}", "type": "bug_class", "label": label,
                      "props": {"n_reports": len(rows_), "tag": tag}})
    for pname, cnt in all_programs.most_common():
        nodes.append({"id": f"program:{pname}", "type": "program", "label": pname, "props": {"n_reports": cnt}})
    for dname, cnt in all_domains.most_common():
        nodes.append({"id": f"domain:{dname}", "type": "domain", "label": dname, "props": {"n_reports": cnt}})
    chains = {}
    for (a,b), v in chain_pairs.items():
        ex = v["examples"][:5]
        chains.setdefault(a, {})[b] = {"count": v["count"], "examples": ex}
        edges.append({"src": f"class:{a}", "dst": f"class:{b}", "type": "CHAINS_TO", "weight": v["count"]})
    for a, ladder in CURATED_LADDERS.items():
        if ladder: chains.setdefault(a, {})["__ladder__"] = ladder
    with open(os.path.join(out,"chains.json"),"w") as f: json.dump(chains, f, indent=1)

    def dump_jsonl(path, items):
        with open(path,"w",encoding="utf-8") as f:
            for it in items: f.write(json.dumps(it, ensure_ascii=False) + "\n")
    dump_jsonl(os.path.join(out,"data","reports.jsonl"), reports)
    dump_jsonl(os.path.join(out,"data","nodes.jsonl"), nodes)
    dump_jsonl(os.path.join(out,"data","edges.jsonl"), edges)
    log(f"jsonl written: reports={len(reports)} nodes={len(nodes)} edges={len(edges)}")

    # ---------- SQLite ----------
    dbpath = os.path.join(out,"graph","h1_kg.sqlite")
    db = sqlite3.connect(dbpath)
    db.execute("CREATE TABLE IF NOT EXISTS reports(id TEXT PRIMARY KEY, title TEXT, status TEXT, program TEXT, severity TEXT, weakness TEXT, classes TEXT, fine_classes TEXT, bounty INTEGER, upvotes INTEGER, year TEXT, n_images INTEGER, has_poc INTEGER, url TEXT, md_path TEXT, text_chars INTEGER, origin TEXT)")
    db.execute("CREATE TABLE IF NOT EXISTS nodes(id TEXT PRIMARY KEY, type TEXT, label TEXT, props TEXT)")
    db.execute("CREATE TABLE IF NOT EXISTS edges(src TEXT, dst TEXT, type TEXT, weight REAL)")
    db.execute("CREATE INDEX IF NOT EXISTS ix_e_src ON edges(src,type)")
    db.execute("CREATE INDEX IF NOT EXISTS ix_e_dst ON edges(dst,type)")
    db.execute("CREATE INDEX IF NOT EXISTS ix_r_class ON reports(classes)")
    fts_ok = True
    try:
        db.execute("CREATE VIRTUAL TABLE IF NOT EXISTS reports_fts USING fts5(id UNINDEXED, title, body)")
    except Exception as e:
        fts_ok = False; log("FTS5 unavailable, fallback to LIKE:", e)
    db.executemany("INSERT OR REPLACE INTO nodes VALUES(?,?,?,?)",
                   [(n["id"], n["type"], n["label"], json.dumps(n["props"], ensure_ascii=False)) for n in nodes])
    db.executemany("INSERT INTO edges VALUES(?,?,?,?)", [(e["src"],e["dst"],e["type"],e["weight"]) for e in edges])
    db.executemany("INSERT OR REPLACE INTO reports VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        [(str(r["id"]),r["title"],r["status"],r["program"],r["severity"],r["weakness"],
          ",".join(r["classes"]),",".join(r["fine_classes"]),r["bounty"],r["upvotes"],
          r["year"],r["n_images"],1 if r["has_poc"] else 0,r["url"],r["report_md"],r["text_chars"],r.get("origin")) for r in reports])
    if fts_ok:
        for r in reports:
            if r["text_chars"] > 250:
                try:
                    body = open(r.get("abs_md") or os.path.join(repdir, str(r["id"]), "report.md"), encoding="utf-8", errors="replace").read(20000)
                    body = re.sub(r"\|\s*\w+\s*\|[^|]*\|", " ", body[:1200])
                    db.execute("INSERT INTO reports_fts(id,title,body) VALUES(?,?,?)", (str(r["id"]), r["title"], body))
                except Exception: pass
    db.commit(); db.close()
    log(f"sqlite written (fts={fts_ok})")

    # ---------- images + report text hardlink clone (zero-copy, self-contained) ----------
    n_img = n_txt = 0
    txtdir = os.path.join(out, "text"); os.makedirs(txtdir, exist_ok=True)
    for row in reports:
        rid = str(row["id"])
        src_md = row.get("abs_md") or os.path.join(repdir, rid, "report.md")
        os.makedirs(os.path.join(txtdir, rid[-1]), exist_ok=True)
        dst_md = os.path.join(txtdir, rid[-1], rid + ".md")
        if os.path.exists(src_md) and not os.path.exists(dst_md):
            try: os.link(src_md, dst_md)
            except OSError: shutil.copy2(src_md, dst_md)
            n_txt += 1
        src_pdf = os.path.join(os.path.dirname(src_md), "report.pdf")
        dst_pdf = os.path.join(txtdir, rid[-1], rid + ".pdf")
        if os.path.exists(src_pdf) and not os.path.exists(dst_pdf):
            try: os.link(src_pdf, dst_pdf)
            except OSError: shutil.copy2(src_pdf, dst_pdf)
        src = row.get("abs_imgdir") or os.path.join(repdir, rid, "images")
        if not os.path.isdir(src) or row["n_images"] == 0: continue
        dst = os.path.join(out, "images", str(row["id"]))
        os.makedirs(dst, exist_ok=True)
        for fn in os.listdir(src):
            s, d = os.path.join(src, fn), os.path.join(dst, fn)
            if not os.path.exists(d):
                try: os.link(s, d)
                except OSError: shutil.copy2(s, d)
            n_img += 1
        if n_img and n_img % 4000 < 20: log(f"images linked ~{n_img}")
    log(f"images linked: {n_img}; texts linked: {n_txt}")

    # ---------- cards ----------
    CANVA_CLASSES = ["TOPIDOR","TOPSSRF","TOPOAUTH","TOPGRAPHQL","TOPUPLOAD","TOPAUTHORIZATION",
                     "TOPINFODISCLOSURE","TOPBUSINESSLOGIC","TOPAPI","TOPACCOUNTTAKEOVER","TOPXSS","TOPOPENREDIRECT"]
    for tag in sorted(set(list(byclass.keys()))):
        rows_ = sorted(byclass[tag], key=lambda r: (-(r["bounty"] or 0), -(r["upvotes"] or 0)))
        okr = [r for r in rows_ if r["status"]=="ok"]
        label = CLASS_LABELS.get(tag) or EXTRA_FINE_LABELS.get(tag) or next((l for _,t,l in FINE_PATTERNS if t==tag), tag)
        L = [f"# {label} ({tag})\n", f"\n**{len(rows_)} reports** ({len(okr)} viewable) in dataset.\n"]
        sev_c = Counter(r["severity"] for r in rows_)
        L.append("Severity: " + ", ".join(f"{k or 'unknown'}={v}" for k,v in sev_c.most_common() if k) + "\n")
        ladder = CURATED_LADDERS.get(tag)
        if ladder:
            L.append("\n## Escalation ladder (distilled from dataset patterns)\n")
            for i, s in enumerate(ladder, 1): L.append(f"{i}. {s}")
            L.append("")
        ch = chains.get(tag, {})
        tos = {k:v for k,v in ch.items() if k != "__ladder__"}
        if tos:
            L.append("\n## Chains into other classes (co-occurrence in same report)\n")
            for b, v in sorted(tos.items(), key=lambda kv: -kv[1]["count"])[:8]:
                L.append(f"- -> {CLASS_LABELS.get(b,b)} ({b}) x{v['count']} e.g. {v['examples'][:3]}")
        L.append("\n## Top reports (by bounty, then upvotes)\n")
        L.append("| # | Title | Program | Src | Sev | Bounty | Up | Status | Local | H1 |")
        L.append("|--:|---|---|---|---|--:|--:|---|---|---|")
        for i, r in enumerate(rows_[:15], 1):
            t = (r["title"] or "no title")[:90].replace("|","\\|")
            L.append(f"| {i} | {t} | {r['program']} | {r.get('origin') or 'h1'} | {r['severity'] or '?'} | ${r['bounty'] or 0} | {r['upvotes'] or 0} | {r['status']} | [md](../text/{str(r['id'])[-1]}/{r['id']}.md) | [#]({r['url']}) |")
        L.append("\n## Sample PoC snippets (from top viewable reports)\n")
        shown = 0
        for r in okr:
            if shown >= 3: break
            try: body = open(r.get("abs_md") or os.path.join(repdir, str(r["id"]), "report.md"), encoding="utf-8", errors="replace").read(120000)
            except Exception: continue
            blocks = first_code_blocks(body, 1, 350)
            if blocks:
                L.append(f"### [{r['id']}] {(r['title'] or '')[:80]} ({r['program']})\n```text\n{blocks[0]}\n```\n")
                shown += 1
        with open(os.path.join(out,"cards",tag+".md"),"w",encoding="utf-8") as f: f.write("\n".join(L))
    log(f"cards written: {len(byclass)}")

    # ---------- canva playbook ----------
    P = ["# Canva-shaped H1 Playbook (data-driven)\n",
         "Built from the H1 knowledge graph at `h1_kg/graph/h1_kg.sqlite`. "
         "Classes below were selected for Canva's attack surface: media/sharing, "
         "apps SDK (iframe/postMessage), OAuth, GraphQL, file processing.\n"]
    for tag in CANVA_CLASSES:
        rows_ = sorted(byclass.get(tag, []), key=lambda r: (-(r["bounty"] or 0), -(r["upvotes"] or 0)))
        if not rows_: continue
        progs = Counter(r["program"] for r in rows_).most_common(8)
        P.append(f"\n## {CLASS_LABELS.get(tag,tag)} ({tag}) - {len(rows_)} reports\n")
        P.append("Programs with most examples: " + ", ".join(f"{p}({c})" for p,c in progs))
        P.append("\nTop 5 references:\n")
        for r in rows_[:5]:
            P.append(f"- [{r['id']}] {(r['title'] or 'no title')[:95]} - {r['program']} - {r['severity'] or '?'} - {r['report_md']}")
    P.append("\n\n## Canva-specific vector mapping (from dataset patterns)\n")
    P.append("- `/_ajax/media?ids=<uuid>` batch reads -> TOPIDOR ladder: verify uuid guessability, cross-tenant read, then bulk enumeration -> PII impact framing.")
    P.append("- Apps SDK iframes/postMessage -> FINEPOSTMESSAGE + TOPXSS: audit every `window.addEventListener('message')` sink, origin validation, sandbox attrs.")
    P.append("- OAuth/social login & canva-apps.com redirectors -> TOPOAUTH ladder (redirect_uri laxity, referrer leaks).")
    P.append("- File/media processing -> TOPUPLOAD + TOPSSRF ladders (SVG XSS, metadata SSRF).")
    P.append("- GraphQL endpoints -> TOPGRAPHQL ladder (introspection, IDOR in resolvers, batching).")
    os.makedirs(os.path.join(out,"playbook"), exist_ok=True)
    with open(os.path.join(out,"playbook","canva_playbook.md"),"w",encoding="utf-8") as f: f.write("\n".join(P))

    # ---------- INDEX.md ----------
    n_h1 = sum(1 for r in reports if r.get("origin") == "h1")
    orig_str = ", ".join(f"{k}={v}" for k, v in origin_counter.most_common()) or "none"
    idx = ["# Bug Bounty Knowledge Graph - Agent Entry Point\n",
           f"{len(reports):,} documents in the graph: {n_h1:,} HackerOne reports (Vaskoor scrape) "
           f"+ {n_writeups:,} external writeups ({orig_str}). Classified, chained, searchable.\n",
           "Every document row carries an `origin` field (h1 / marco / pentesterland / writeup); "
           "blog-origin rows also carry a `domain` and are linked to their matching H1 report via "
           "SAME_AS edges when both exist.\n",
           "## Layout\n",
           "- `cards/<CLASS>.md` - START HERE for a bug class: ladder, chains, top reports, PoC snippets",
           "- `graph/h1_kg.sqlite` - queryable KG (FTS5 full-text over reports)",
           "- `data/reports.jsonl` - full metadata per report (HF-ready)",
           "- `data/nodes.jsonl`, `data/edges.jsonl` - graph export (HF-ready)",
           "- `chains.json` - class->class chains + curated escalation ladders",
           "- `playbook/canva_playbook.md` - Canva-targeted cross-class plan",
           "- `images/<report_id>/` - report screenshots (hardlinks to source dirs)",
           "- `text/<last-char-of-id>/<id>.md` - full report text (hardlinks to source dirs)\n",
           "## Query cookbook (sqlite3 graph/h1_kg.sqlite)\n",
           "```sql\n-- top reports of a class\nSELECT id,title,program,severity,bounty,upvotes,md_path FROM reports WHERE classes LIKE '%TOPIDOR%' AND status='ok' ORDER BY bounty DESC, upvotes DESC LIMIT 15;\n-- what does SSRF chain into?\nSELECT dst, weight FROM edges WHERE src='class:TOPSSRF' AND type='CHAINS_TO' ORDER BY weight DESC;\n-- all reports from a program in a class\nSELECT id,title,severity FROM reports WHERE program='Shopify' AND classes LIKE '%TOPIDOR%';\n-- blog writeups only\nSELECT id,title,domain FROM reports WHERE origin='pentesterland' AND classes LIKE '%TOPSSRF%' LIMIT 20;\n-- full-text search\nSELECT id,title,md_path FROM reports_fts WHERE reports_fts MATCH 'postMessage sandbox' LIMIT 20;\n```\n",
           "## Learn-a-class workflow (what to tell the agent)\n",
           "1. \"learn IDOR\" -> agent reads `cards/TOPIDOR.md`, pulls chains from edges, samples 5 full reports from `text/`",
           "2. arms wordlists from `endpoints`/`params` fields in `data/reports.jsonl` filtered by class",
           "3. hunts following the card ladder; escalates impact using the chain examples\n"]
    with open(os.path.join(out,"INDEX.md"),"w",encoding="utf-8") as f: f.write("\n".join(idx))

    # ---------- HF README + PUSH ----------
    n_ok = sum(1 for r in reports if r["status"]=="ok")
    n_h1 = sum(1 for r in reports if r.get("origin")=="h1")
    n_marco = origin_counter.get("marco", 0)
    n_pl = origin_counter.get("pentesterland", 0)
    readme = """---
license: other
license_name: public-disclosure-aggregation
task_categories:
- text-classification
- text-generation
- question-answering
language: [en]
pretty_name: Bug Bounty Disclosed Reports Knowledge Graph
size_categories:
- 10K<n<100K
tags:
- security
- bug-bounty
- vulnerability-reports
- knowledge-graph
- cybersecurity
configs:
- config_name: reports
  data_files: data/reports.jsonl
- config_name: graph_nodes
  data_files: data/nodes.jsonl
- config_name: graph_edges
  data_files: data/edges.jsonl
---

# Bug Bounty Disclosed Reports Knowledge Graph

Agent-ready dataset merging **{n_h1:,} HackerOne reports** (github.com/Vaskoor/hackerone-reports scrape; {n_ok} fully viewable, deleted/private ones keep metadata), **{n_marco:,} additional disclosed H1 reports** (bugbountywithmarco/bugbounty-disclosed-reports), and **{n_pl:,} curated pentester.land writeups** (blog articles + images; ids prefixed `PL-`). Every row has an `origin` field; blog rows carry `domain`, and writeups linking to an H1 report already in the dataset get a `SAME_AS` graph edge.

## What's inside
- **data/reports.jsonl** - one row per report: id, title, program, severity, weakness, bug classes (28 classes + 18 fine-grained), bounty, upvotes, year, endpoints, params, has_poc, image dir, pointer to full markdown text.
- **data/nodes.jsonl + data/edges.jsonl** - knowledge graph: `report --HAS_CLASS--> bug_class`, `report --FROM_PROGRAM--> program`, `writeup --FROM_DOMAIN--> domain`, `writeup --SAME_AS--> report` (blog writeup of the same H1 disclosure), `bug_class --CHAINS_TO--> bug_class` (co-occurrence within a report = how bugs chain), `report --IN_TOP100--> class:TOP100UPVOTED`.
- **cards/*.md** - per-bug-class technique cards: escalation ladder, chain stats, top reports, sample PoC snippets.
- **chains.json** - class chains + curated escalation ladders.
- **graph/h1_kg.sqlite** - single-file FTS5-searchable graph for fast agent queries.
- **images/<report_id>/** - report/writeup screenshots (png/jpg/webp), referenced via `image_dir` + `n_images`.
- **playbook/canva_playbook.md** - worked example of cross-class playbook for a rich-media SaaS target.

## Loading
```python
from datasets import load_dataset
ds = load_dataset("json", data_files="data/reports.jsonl", split="train")
```
Full report text lives at `text/<last-char-of-id>/<id>.md` (one hardlinked file per report). Images at `images/<id>/`. This repo is fully self-contained: text + images + graph + cards.

## Citation
Public HackerOne disclosures and public blog writeups; content belongs to the original authors and programs. Aggregated from the public Vaskoor/hackerone-reports and bugbountywithmarco/bugbounty-disclosed-reports collections and pentester.land/writeups.
""".format(n_h1=n_h1, n_ok=n_ok, n_marco=n_marco, n_pl=n_pl)
    with open(os.path.join(out,"README.md"),"w",encoding="utf-8") as f: f.write(readme)
    push = """# Publish to Hugging Face
```bash
cd ~/Desktop/datasets/h1_kg
pip install -U huggingface_hub
hf auth login            # paste your write token
# name the repo e.g. <your-user>/h1-disclosed-kg
hf upload <your-user>/h1-disclosed-kg . . --repo-type dataset
```
Large-image note: images are hardlinks to ../reports/<id>/images/ (same content). If your client dereferences them, size ~1.5GB; else only unique content uploads. Prefer `hf upload` which handles LFS automatically for binaries.
"""
    with open(os.path.join(out,"PUSH_HF.md"),"w",encoding="utf-8") as f: f.write(push)

    summary = {"reports": len(reports), "ok": n_ok, "deleted": len(reports)-n_ok,
               "classes": len(byclass), "programs": len(all_programs),
               "nodes": len(nodes), "edges": len(edges),
               "chain_pairs": sum(len({k for k in c if k!='__ladder__'}) for c in chains.values()),
               "images": n_img, "texts": n_txt, "writeups": n_writeups,
               "origins": dict(origin_counter), "fts": fts_ok, "seconds": round(time.time()-t0,1)}
    json.dump(summary, open(os.path.join(out,"build_summary.json"),"w"), indent=1)
    log("DONE", json.dumps(summary))

if __name__ == "__main__":
    main()
