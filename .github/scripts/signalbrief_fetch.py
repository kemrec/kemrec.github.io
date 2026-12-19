#!/usr/bin/env python3
"""Signal Brief feed builder.

Pulls five security feeds, runs every item through a three-question relevance
gate, and writes signal/brief.json. The static page reads that JSON; voting and
the learned topic weights live entirely in the browser (localStorage).

Stdlib only (urllib, xml, json, re). Each feed is isolated: one dead source
never breaks the build. An item that matches NONE of the three questions is
dropped and never reaches brief.json.

Edit CONFIG below to tune the questions, topic keywords, and feed lists.
"""
from __future__ import annotations
import json, re, sys, time, hashlib, urllib.request, urllib.error
from datetime import datetime, timezone, timedelta
from xml.etree import ElementTree as ET

# ------------------------------------------------------------------ CONFIG ---
# The three-question core filter. An item is kept only if its text matches at
# least one question's topic keywords. `why` records which question(s) passed.
# Finalise the wording to taste; the page shows these verbatim in the X Filter
# tab (it reads them back from brief.json meta, so they stay in sync).
QUESTIONS = [
    {
        "id": "q1",
        "label": "ICS/OT & critical infrastructure",
        "q": "Does it touch ICS/OT/SCADA/PLC/HMI or critical infrastructure "
             "(energy, water, rail, manufacturing, building/surveillance)?",
        "topics": ["ics", "ot", "scada", "plc", "hmi", "rtu", "ied",
                   "modbus", "dnp3", "profinet", "opc ua", "opc-ua", "bacnet",
                   "iec 61850", "iec-104", "camera", "surveillance", "cctv",
                   "nvr", "dvr", "railway", "rail", "substation", "inverter",
                   "building automation", "bms", "vfd", "historian",
                   "critical infrastructure", "water treatment", "power grid"],
    },
    {
        "id": "q2",
        "label": "AI / LLM attack & defense",
        "q": "Does it change how AI/LLMs are attacked or defended (prompt "
             "injection, jailbreak, model extraction, adversarial ML, "
             "agent/MCP security)?",
        "topics": ["prompt injection", "prompt-injection", "jailbreak",
                   "llm", "large language model", "adversarial", "adversarial ml",
                   "model extraction", "model stealing", "model poisoning",
                   "data poisoning", "rag", "retrieval augmented",
                   "agent security", "agentic", "mcp", "model context protocol",
                   "ai red team", "guardrail", "indirect prompt",
                   "tool poisoning", "membership inference"],
    },
    {
        "id": "q3",
        "label": "Red-team & lab velocity",
        "q": "Does it help red-team or build labs faster (offensive tooling, "
             "agent frameworks, automation, exploit tradecraft)?",
        "topics": ["red team", "red-team", "offensive", "c2", "command and control",
                   "exploit", "0day", "zero-day", "rce", "privilege escalation",
                   "agent framework", "automation", "fuzzing", "emulation",
                   "qemu", "payload", "evasion", "post-exploitation",
                   "lateral movement", "initial access", "detection engineering"],
    },
]

# KEV gets a tighter topic gate (the global KEV feed is huge). It uses the same
# question topics; an entry is kept only if it matches at least one.
FEEDS = {
    "kev": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "arxiv": "http://export.arxiv.org/api/query?search_query=cat:cs.CR&sortBy=submittedDate&sortOrder=descending&max_results=60",
    # CISA ICS advisories (RSS). Fallbacks tried in order until one parses.
    "cisa": [
        "https://www.cisa.gov/cybersecurity-advisories/ics-advisories.xml",
        "https://www.cisa.gov/cybersecurity-advisories/all.xml",
    ],
    # AI Red Team feeds — suggestions, prune/extend freely.
    "airt": [
        "https://embracethered.com/blog/index.xml",          # Johann Rehberger, prompt-injection/agent
        "https://simonwillison.net/atom/everything/",         # Simon Willison, LLM/prompt-injection (high volume, topic-gated)
        "https://blog.trailofbits.com/feed/",                 # Trail of Bits, ML/appsec
    ],
    # Researcher / offensive-security blogs — suggestions, prune/extend freely.
    "blog": [
        "https://portswigger.net/research/rss",               # PortSwigger Research
        "https://labs.watchtowr.com/rss/",                    # watchTowr Labs
        "https://googleprojectzero.blogspot.com/feeds/posts/default",  # Project Zero (Atom)
        "https://isc.sans.edu/rssfeed_full.xml",              # SANS Internet Storm Center
        "https://blog.rapid7.com/rss/",                       # Rapid7
    ],
}

KEEP_DAYS = 30          # default: drop items older than this
# Per-source window overrides. ICS KEV additions are infrequent but high-value,
# so KEV keeps a longer tail; the page's freshness weighting down-ranks old ones.
KEEP_DAYS_BY_SRC = {"kev": 60}
PER_SRC_CAP = 18        # max items kept per source (freshest first)
UA = "signal-brief/1.0 (+https://kearikan.com/signal/)"
OUT = "signal/brief.json"

ALL_TOPICS = []
for _q in QUESTIONS:
    ALL_TOPICS += _q["topics"]

# --------------------------------------------------------------- helpers -----
def fetch(url: str, timeout: int = 30) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "*/*"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()

def fetch_first(urls, timeout=30):
    """Return (url, bytes) for the first URL that fetches, else (None, None)."""
    if isinstance(urls, str):
        urls = [urls]
    for u in urls:
        try:
            return u, fetch(u, timeout)
        except Exception as e:  # noqa
            sys.stderr.write(f"  feed failed {u}: {e}\n")
    return None, None

def iid(*parts) -> str:
    return hashlib.sha1("|".join(parts).encode("utf-8", "replace")).hexdigest()[:12]

def clean(text: str, limit: int = 300) -> str:
    text = re.sub(r"<[^>]+>", " ", text or "")
    text = re.sub(r"&[a-z#0-9]+;", " ", text)
    text = re.sub(r"\s+", " ", text).strip()
    return text[:limit]

def _kw_hit(low: str, kw: str) -> bool:
    # token match, not substring: avoids "ot" inside "robot", "ics" in "metrics"
    return re.search(r"(?<![a-z0-9])" + re.escape(kw.lower()) + r"(?![a-z0-9])", low) is not None

def classify(text: str, only=None):
    """Return (topics, why_labels). Empty why => item fails the gate.
    `only` limits the gate to a set of question ids (e.g. {"q1"} for KEV)."""
    low = text.lower()
    topics, why = [], []
    for q in QUESTIONS:
        if only and q["id"] not in only:
            continue
        hit = False
        for kw in q["topics"]:
            if _kw_hit(low, kw):
                hit = True
                t = re.sub(r"[^a-z0-9]+", "-", kw.lower()).strip("-")
                if t not in topics:
                    topics.append(t)
        if hit:
            why.append(q["label"])
    return topics, why

def parse_date(s: str):
    if not s:
        return None
    s = s.strip()
    fmts = ["%a, %d %b %Y %H:%M:%S %z", "%a, %d %b %Y %H:%M:%S %Z",
            "%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%d",
            "%Y-%m-%dT%H:%M:%S"]
    for f in fmts:
        try:
            d = datetime.strptime(s.replace("GMT", "+0000"), f)
            if d.tzinfo is None:
                d = d.replace(tzinfo=timezone.utc)
            return d.astimezone(timezone.utc)
        except Exception:
            continue
    m = re.search(r"(\d{4})-(\d{2})-(\d{2})", s)
    if m:
        return datetime(int(m[1]), int(m[2]), int(m[3]), tzinfo=timezone.utc)
    return None

def tag(el):  # strip XML namespace
    return el.tag.split("}")[-1]

_AMP = re.compile(r"&(?!(?:amp|lt|gt|quot|apos|#\d+|#x[0-9a-fA-F]+);)")

def xml_root(raw: bytes):
    """Parse RSS/Atom bytes, repairing bare & that break strict XML."""
    try:
        return ET.fromstring(raw)
    except ET.ParseError:
        txt = raw.decode("utf-8", "replace")
        txt = _AMP.sub("&amp;", txt)
        return ET.fromstring(txt)

# ---------------------------------------------------------------- sources ----
def src_kev():
    _, raw = fetch_first(FEEDS["kev"])
    if not raw:
        return []
    data = json.loads(raw)
    out = []
    for v in data.get("vulnerabilities", []):
        text = " ".join(str(v.get(k, "")) for k in
                        ("cveID", "vendorProject", "product",
                         "vulnerabilityName", "shortDescription"))
        # KEV gate: all three questions. The brief emphasises ICS/OT for KEV,
        # but actively-exploited RCEs are also red-team signal, and ICS KEV
        # entries are rare — an all-three gate keeps the lane useful instead of
        # usually-empty. To restrict KEV to ICS/OT only, pass only={"q1"}.
        topics, why = classify(text)
        if not why:
            continue
        d = parse_date(v.get("dateAdded", ""))
        out.append({
            "src": "kev",
            "sev": "crit",   # KEV = actively exploited
            "title": f"{v.get('cveID','')}: {v.get('vulnerabilityName','')}".strip(": "),
            "sum": clean(v.get("shortDescription", "")),
            "topics": topics, "why": why,
            "date": (d or datetime.now(timezone.utc)).date().isoformat(),
            "url": f"https://nvd.nist.gov/vuln/detail/{v.get('cveID','')}",
            "id": iid("kev", v.get("cveID", "")),
        })
    return out

def src_arxiv():
    _, raw = fetch_first(FEEDS["arxiv"])
    if not raw:
        return []
    root = xml_root(raw)
    out = []
    for e in root.iter():
        if tag(e) != "entry":
            continue
        title = summ = link = date = ""
        for c in e:
            t = tag(c)
            if t == "title":
                title = c.text or ""
            elif t == "summary":
                summ = c.text or ""
            elif t == "published":
                date = c.text or ""
            elif t == "id":
                link = c.text or link
            elif t == "link" and c.get("rel") in (None, "alternate"):
                link = c.get("href") or link
        topics, why = classify(f"{title} {summ}")
        if not why:
            continue
        d = parse_date(date)
        out.append({
            "src": "arxiv", "sev": "med",
            "title": clean(title, 200), "sum": clean(summ, 320),
            "topics": topics, "why": why,
            "date": (d or datetime.now(timezone.utc)).date().isoformat(),
            "url": link, "id": iid("arxiv", link),
        })
    return out

def _rss_items(raw: bytes):
    """Yield (title, summary, link, date) for RSS or Atom."""
    root = xml_root(raw)
    for it in root.iter():
        t = tag(it)
        if t not in ("item", "entry"):
            continue
        title = summ = link = date = ""
        for c in it:
            ct = tag(c)
            if ct == "title":
                title = c.text or ""
            elif ct in ("description", "summary", "content", "encoded"):
                if not summ:
                    summ = c.text or ""
            elif ct == "link":
                href = c.get("href")
                link = href if href else (c.text or link)
            elif ct in ("pubDate", "published", "updated", "date"):
                if not date:
                    date = c.text or ""
        yield title, summ, link, date

def src_feedlist(name, sev_default="med"):
    out = []
    for url in FEEDS[name]:
        _, raw = fetch_first(url)
        if not raw:
            continue
        try:
            for title, summ, link, date in _rss_items(raw):
                topics, why = classify(f"{title} {summ}")
                if not why:
                    continue
                low = f"{title} {summ}".lower()
                sev = sev_default
                if any(k in low for k in ("actively exploited", "0day", "zero-day",
                                          "rce", "critical", "unauthenticated")):
                    sev = "high"
                d = parse_date(date)
                out.append({
                    "src": name, "sev": sev,
                    "title": clean(title, 200), "sum": clean(summ, 320),
                    "topics": topics, "why": why,
                    "date": (d or datetime.now(timezone.utc)).date().isoformat(),
                    "url": link, "id": iid(name, link or title),
                })
        except ET.ParseError as e:
            sys.stderr.write(f"  parse error {url}: {e}\n")
    return out

def src_cisa():
    url, raw = fetch_first(FEEDS["cisa"])
    if not raw:
        return []
    out = []
    try:
        for title, summ, link, date in _rss_items(raw):
            # the all.xml fallback carries non-ICS advisories; topic gate filters
            topics, why = classify(f"{title} {summ}")
            if not why:
                continue
            low = f"{title} {summ}".lower()
            sev = "high"
            if "critical" in low or "cvss v3 9" in low or "cvss 9" in low:
                sev = "crit"
            d = parse_date(date)
            out.append({
                "src": "cisa", "sev": sev,
                "title": clean(title, 200), "sum": clean(summ, 320),
                "topics": topics, "why": why,
                "date": (d or datetime.now(timezone.utc)).date().isoformat(),
                "url": link, "id": iid("cisa", link or title),
            })
    except ET.ParseError as e:
        sys.stderr.write(f"  cisa parse error: {e}\n")
    return out

# ------------------------------------------------------------------- main ----
def main():
    now = datetime.now(timezone.utc)
    sources = {
        "kev": src_kev, "cisa": src_cisa, "arxiv": src_arxiv,
        "airt": lambda: src_feedlist("airt"), "blog": lambda: src_feedlist("blog"),
    }
    items, counts = [], {}
    seen = set()
    for name, fn in sources.items():
        try:
            got = fn()
        except Exception as e:  # noqa
            sys.stderr.write(f"source {name} crashed: {e}\n")
            got = []
        days = KEEP_DAYS_BY_SRC.get(name, KEEP_DAYS)
        cutoff = (now - timedelta(days=days)).date().isoformat()
        got = [x for x in got if x.get("date", "0") >= cutoff and x.get("url")]
        got.sort(key=lambda x: x["date"], reverse=True)
        got = got[:PER_SRC_CAP]
        kept = []
        for x in got:
            if x["id"] in seen:
                continue
            seen.add(x["id"])
            kept.append(x)
        counts[name] = len(kept)
        items += kept
        sys.stderr.write(f"{name}: {len(kept)} kept\n")

    brief = {
        "generated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "meta": {
            "questions": [{"id": q["id"], "label": q["label"], "q": q["q"]}
                          for q in QUESTIONS],
            "counts": counts,
        },
        "items": items,
    }
    with open(OUT, "w", encoding="utf-8") as f:
        json.dump(brief, f, ensure_ascii=False, indent=1)
    sys.stderr.write(f"wrote {OUT}: {len(items)} items total\n")

if __name__ == "__main__":
    main()
