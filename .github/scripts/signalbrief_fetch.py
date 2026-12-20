#!/usr/bin/env python3
"""Signal Brief feed builder (AI edition).

Tracks the sector-defining AI labs and tooling orgs and surfaces their ORIGINAL
output: new models, frameworks, harnesses, evals and tools, plus AI red-teaming
research and agent/eval infrastructure. Every item runs through a three-question
relevance gate; an item matching NONE of the three questions is dropped and never
reaches signal/brief.json. The static page reads that JSON; voting and the
learned topic weights live entirely in the browser (localStorage).

Stdlib only (urllib, xml, json, re). Each feed is isolated: one dead source
never breaks the build. Edit CONFIG below to tune questions, keywords and feeds.
"""
from __future__ import annotations
import json, os, re, sys, hashlib, urllib.request, urllib.error
from datetime import datetime, timezone, timedelta
from xml.etree import ElementTree as ET

# ------------------------------------------------------------------ CONFIG ---
# The three-question core filter. An item is kept only if its text matches at
# least one question's topic keywords. `why` records which question(s) passed.
# The page shows these verbatim in the X Filter tab (read back from brief.json
# meta, so they stay in sync).
QUESTIONS = [
    {
        "id": "q1",
        "label": "Frontier release / original system",
        "q": "Is it an ORIGINAL release from a sector-defining lab/org — a new "
             "model, framework, harness, eval or tool (not commentary)?",
        "topics": ["model", "models", "release", "released", "launch",
                   "launching", "announcing", "introducing", "open-source",
                   "open source", "open-weight", "open weights", "weights",
                   "checkpoint", "foundation model", "frontier", "multimodal",
                   "reasoning model", "sdk", "framework", "gpt", "chatgpt",
                   "claude", "gemini", "llama", "mistral", "mixtral", "deepseek",
                   "qwen", "sora", "whisper", "embeddings", "fine-tune",
                   "fine-tuning", "distillation", "quantization"],
    },
    {
        "id": "q2",
        "label": "AI red teaming / attack & defense",
        "q": "Does it change how AI/LLMs/agents are attacked or defended "
             "(prompt injection, jailbreak, guardrail bypass, agent/tool abuse, "
             "poisoning, exfiltration)?",
        "topics": ["prompt injection", "prompt-injection",
                   "indirect prompt injection", "jailbreak", "jailbreaking",
                   "adversarial", "guardrail", "guardrails", "safety bypass",
                   "red team", "red-team", "red teaming", "exfiltration",
                   "data exfiltration", "model poisoning", "data poisoning",
                   "rag poisoning", "tool poisoning", "agent hijacking",
                   "llm security", "ai security", "ai safety", "alignment",
                   "backdoor", "membership inference", "model extraction",
                   "content filter", "unsafe", "injection"],
    },
    {
        "id": "q3",
        "label": "Agent harness / eval / infra",
        "q": "Does it advance agent harnesses, evals or agent infrastructure "
             "(frameworks, benchmarks, tool-use, MCP, orchestration, tracing)?",
        "topics": ["agent", "agents", "agentic", "harness", "eval", "evals",
                   "evaluation", "benchmark", "benchmarks", "tool use",
                   "tool-use", "function calling", "mcp", "model context protocol",
                   "orchestration", "multi-agent", "agent framework",
                   "observability", "tracing", "agent memory", "workflow",
                   "planner", "autonomy", "langgraph", "autogen", "crewai",
                   "scaffolding", "sandbox"],
    },
]

# Frontier-lab announcement blogs (RSS). q1-leaning. Verified feeds only.
LAB_FEEDS = [
    "https://openai.com/news/rss.xml",            # OpenAI
    "https://blog.google/technology/ai/rss/",     # Google (AI)
    "https://deepmind.google/blog/rss.xml",       # Google DeepMind
    "https://research.google/blog/rss/",          # Google Research
    "https://mistral.ai/rss.xml",                 # Mistral
    # Anthropic & Meta AI publish no usable public RSS; covered indirectly via
    # Simon Willison (Anthropic-heavy) + HF papers/models + GitHub release feeds.
]

# AI red-teaming / security practitioner blogs (RSS). q2-leaning.
# Simon Willison's firehose is replaced by his AI-specific tag feeds so his
# Datasette release notes and link-blog quotes don't leak in.
AIRT_FEEDS = [
    "https://embracethered.com/blog/index.xml",              # Johann Rehberger
    "https://simonwillison.net/tags/prompt-injection.atom",  # Simon Willison
    "https://simonwillison.net/tags/llms.atom",
    "https://simonwillison.net/tags/ai-agents.atom",
    "https://blog.trailofbits.com/feed/",                    # Trail of Bits
]

# Framework/tool orgs — the "original project/release drop" signal.
HF_BLOG   = "https://huggingface.co/blog/feed.xml"
HF_PAPERS = "https://huggingface.co/api/daily_papers"
HF_MODELS = "https://huggingface.co/api/models?sort=trendingScore&direction=-1&limit=25&full=false"
# GitHub release feeds (Atom, no auth needed) for flagship OSS repos.
GH_RELEASES = [
    "https://github.com/langchain-ai/langchain/releases.atom",
    "https://github.com/langchain-ai/langgraph/releases.atom",
    "https://github.com/run-llama/llama_index/releases.atom",
]
# GitHub orgs to watch for brand-new ORIGINAL repos (e.g. a new model/project).
GH_ORGS = ["langchain-ai", "run-llama", "openai", "anthropics",
           "google-deepmind", "huggingface", "meta-llama", "mistralai"]

# HF trending models: keep only drops from reputable, sector-defining orgs so
# community fine-tunes / uncensored quant re-uploads don't flood the release
# lane. Match against the model author (the part before "/").
REPUTABLE_HF = {"openai", "anthropic", "google", "google-deepmind", "deepmind",
                "meta-llama", "meta", "facebook", "facebookresearch",
                "mistralai", "nvidia", "deepseek-ai", "qwen", "microsoft",
                "ibm-granite", "allenai", "stabilityai", "cohereforai",
                "cohere", "xai-org", "black-forest-labs", "bigcode",
                "nousresearch", "databricks", "servicenow-ai"}

# arXiv, scoped to the security category (cs.CR) AND an AI term, so it stays
# AI-security focused instead of pulling general ML benchmark papers. General
# agent/eval papers come from the (curated) HF daily-papers feed instead.
ARXIV = ("http://export.arxiv.org/api/query?search_query="
         "cat:cs.CR+AND+%28abs:llm+OR+abs:agent+OR+abs:prompt+OR+"
         "abs:jailbreak+OR+abs:%22language+model%22+OR+"
         "abs:%22prompt+injection%22%29"
         "&sortBy=submittedDate&sortOrder=descending&max_results=40")

KEEP_DAYS = 21          # drop items older than this
PER_SRC_CAP = 16        # max items kept per source bucket (freshest first)
UA = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
      "signal-brief/2.0 (+https://kearikan.com/signal/)")
OUT = "signal/brief.json"
GH_TOKEN = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or ""

# --------------------------------------------------------------- helpers -----
def fetch(url: str, timeout: int = 30, headers=None) -> bytes:
    h = {"User-Agent": UA, "Accept": "*/*"}
    if headers:
        h.update(headers)
    req = urllib.request.Request(url, headers=h)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()

def fetch_json(url: str, timeout: int = 30, gh: bool = False):
    headers = {"Accept": "application/json"}
    if gh:
        headers["Accept"] = "application/vnd.github+json"
        if GH_TOKEN:
            headers["Authorization"] = f"Bearer {GH_TOKEN}"
    return json.loads(fetch(url, timeout, headers))

def fetch_first(urls, timeout=30):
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
    # token match, not substring: avoids "agent" inside "tangent", etc.
    return re.search(r"(?<![a-z0-9])" + re.escape(kw.lower()) + r"(?![a-z0-9])", low) is not None

def classify(text: str, only=None):
    """Return (topics, why_labels). Empty why => item fails the gate."""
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

Q1_LABEL = QUESTIONS[0]["label"]

def parse_date(s: str):
    if not s:
        return None
    s = s.strip()
    fmts = ["%a, %d %b %Y %H:%M:%S %z", "%a, %d %b %Y %H:%M:%S %Z",
            "%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%d",
            "%Y-%m-%dT%H:%M:%S", "%Y-%m-%dT%H:%M:%S.%fZ"]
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

def tag(el):
    return el.tag.split("}")[-1]

_AMP = re.compile(r"&(?!(?:amp|lt|gt|quot|apos|#\d+|#x[0-9a-fA-F]+);)")

def xml_root(raw: bytes):
    try:
        return ET.fromstring(raw)
    except ET.ParseError:
        txt = raw.decode("utf-8", "replace")
        txt = _AMP.sub("&amp;", txt)
        return ET.fromstring(txt)

def _rss_items(raw: bytes):
    root = xml_root(raw)
    for it in root.iter():
        if tag(it) not in ("item", "entry"):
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

def mk(src, sev, title, summ, topics, why, date, url, *idparts):
    return {
        "src": src, "sev": sev,
        "title": clean(title, 220), "sum": clean(summ, 340),
        "topics": topics, "why": why,
        "date": (date or datetime.now(timezone.utc)).date().isoformat()
                if isinstance(date, datetime) else (date or datetime.now(timezone.utc).date().isoformat()),
        "url": url, "id": iid(src, *(idparts or (url or title,))),
    }

# ---------------------------------------------------------------- sources ----
def src_feedlist(urls, src, sev_default, crit_kw):
    out = []
    for url in urls:
        _, raw = fetch_first(url)
        if not raw:
            continue
        try:
            for title, summ, link, date in _rss_items(raw):
                topics, why = classify(f"{title} {summ}")
                if not why:
                    continue
                low = f"{title} {summ}".lower()
                sev = "crit" if any(k in low for k in crit_kw) else sev_default
                out.append(mk(src, sev, title, summ, topics, why,
                              parse_date(date), link, link or title))
        except ET.ParseError as e:
            sys.stderr.write(f"  parse error {url}: {e}\n")
    return out

_RELEASE_VERB = re.compile(
    r"\b(introduc|announc|launch|releas|unveil|present|debut|now available|"
    r"open[- ]?sourc|rolling out|ships?|shipping|new model|available today)\b", re.I)

def src_lab():
    """Lab announcement blogs, de-fluffed: a customer/marketing story that only
    name-drops a brand (gpt/claude/gemini) is dropped. Keep an item only if its
    title reads like a release OR it also matches the red-team or agent-infra
    questions."""
    raw = src_feedlist(LAB_FEEDS, "lab", "high",
                       ("introducing", "launch", "announcing", "released",
                        "we're releasing", "open-sourc", "open sourc"))
    out = []
    for x in raw:
        has_verb = bool(_RELEASE_VERB.search(x["title"]))
        deeper = any(lbl in x["why"] for lbl in
                     (QUESTIONS[1]["label"], QUESTIONS[2]["label"]))
        if has_verb or deeper:
            out.append(x)
    return out

def src_airt():
    raw = src_feedlist(AIRT_FEEDS, "airt", "high",
                       ("prompt injection", "jailbreak", "exploit", "0day",
                        "zero-day", "bypass", "rce", "exfiltrat"))
    # Drop Simon Willison's link-blog "Quoting X" stubs: low-signal for a brief.
    return [x for x in raw if not x["title"].lower().startswith("quoting ")]

def src_arxiv():
    _, raw = fetch_first(ARXIV)
    if not raw:
        return []
    out = []
    for e in xml_root(raw).iter():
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
        sev = "high" if QUESTIONS[1]["label"] in why else "med"
        out.append(mk("paper", sev, title, summ, topics, why,
                      parse_date(date), link, link))
    return out

def src_hf_papers():
    try:
        data = fetch_json(HF_PAPERS)
    except Exception as e:  # noqa
        sys.stderr.write(f"  hf papers failed: {e}\n")
        return []
    out = []
    for row in data if isinstance(data, list) else []:
        p = row.get("paper", row)
        pid = p.get("id", "")
        title = p.get("title", "")
        summ = p.get("summary", "")
        topics, why = classify(f"{title} {summ}")
        if not why:
            continue
        sev = "high" if QUESTIONS[1]["label"] in why else "med"
        date = parse_date(p.get("publishedAt") or row.get("publishedAt", ""))
        out.append(mk("paper", sev, title, summ, topics, why, date,
                      f"https://huggingface.co/papers/{pid}", pid))
    return out

def src_hf_models():
    try:
        data = fetch_json(HF_MODELS)
    except Exception as e:  # noqa
        sys.stderr.write(f"  hf models failed: {e}\n")
        return []
    out = []
    for m in data if isinstance(data, list) else []:
        mid = m.get("id", "")
        if not mid:
            continue
        author = (m.get("author") or mid.split("/")[0]).lower()
        if author not in REPUTABLE_HF:
            continue
        likes = m.get("likes", 0) or 0
        pipe = m.get("pipeline_tag", "") or ""
        summ = f"Trending model · {likes} likes · {pipe}".strip(" ·")
        topics, why = classify(f"{mid} {pipe}")
        # a trending model from the hub IS an original release (q1) by nature
        if Q1_LABEL not in why:
            why = [Q1_LABEL] + why
        if "model" not in topics:
            topics = ["model"] + topics
        sev = "crit" if likes >= 1500 else "high"
        date = parse_date(m.get("createdAt") or m.get("lastModified", ""))
        out.append(mk("release", sev, mid, summ, topics, why, date,
                      f"https://huggingface.co/{mid}", mid))
    return out

def src_gh_releases():
    out = []
    for url in GH_RELEASES:
        repo = url.split("github.com/")[1].rsplit("/releases", 1)[0]
        _, raw = fetch_first(url)
        if not raw:
            continue
        try:
            for title, summ, link, date in _rss_items(raw):
                topics, why = classify(f"{repo} {title} {summ}")
                if Q1_LABEL not in why:
                    why = [Q1_LABEL] + why
                if "release" not in topics:
                    topics = ["release"] + topics
                ver = title.strip()
                sev = "crit" if re.search(r"\bv?\d+\.0\.0\b", ver) else "high"
                out.append(mk("release", sev, f"{repo} {title}".strip(), summ,
                              topics, why, parse_date(date), link, link or title))
        except ET.ParseError as e:
            sys.stderr.write(f"  gh releases parse error {url}: {e}\n")
    return out

def src_gh_repos():
    out = []
    cutoff = datetime.now(timezone.utc) - timedelta(days=KEEP_DAYS)
    for org in GH_ORGS:
        try:
            repos = fetch_json(
                f"https://api.github.com/orgs/{org}/repos"
                f"?sort=created&direction=desc&per_page=10", gh=True)
        except Exception as e:  # noqa
            sys.stderr.write(f"  gh repos failed {org}: {e}\n")
            continue
        for r in repos if isinstance(repos, list) else []:
            if r.get("fork") or r.get("archived"):
                continue
            desc = r.get("description") or ""
            if not desc:
                continue
            d = parse_date(r.get("created_at", ""))
            if not d or d < cutoff:
                continue
            name = r.get("full_name", "")
            topics, why = classify(f"{name} {desc}")
            if Q1_LABEL not in why:
                why = [Q1_LABEL] + why
            out.append(mk("release", "high",
                          f"New repo: {name}", desc, topics, why, d,
                          r.get("html_url", ""), name))
    return out

def src_hf_blog():
    return src_feedlist([HF_BLOG], "release", "high",
                        ("introducing", "launch", "announcing", "released"))

# ------------------------------------------------------------------- main ----
def main():
    now = datetime.now(timezone.utc)
    # Each source emits items tagged with one of 4 bucket keys: lab, airt,
    # paper, release. Multiple functions can feed the same bucket.
    producers = [src_lab, src_airt, src_arxiv, src_hf_papers,
                 src_hf_models, src_gh_releases, src_gh_repos, src_hf_blog]
    raw_items = []
    for fn in producers:
        try:
            got = fn()
        except Exception as e:  # noqa
            sys.stderr.write(f"producer {fn.__name__} crashed: {e}\n")
            got = []
        sys.stderr.write(f"{fn.__name__}: {len(got)}\n")
        raw_items += got

    cutoff = (now - timedelta(days=KEEP_DAYS)).date().isoformat()
    buckets, seen = {}, set()
    for x in raw_items:
        if not x.get("url") or x.get("date", "0") < cutoff:
            continue
        if x["id"] in seen:
            continue
        seen.add(x["id"])
        buckets.setdefault(x["src"], []).append(x)

    items, counts = [], {}
    for name, lst in buckets.items():
        lst.sort(key=lambda x: x["date"], reverse=True)
        lst = lst[:PER_SRC_CAP]
        counts[name] = len(lst)
        items += lst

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
    sys.stderr.write(f"wrote {OUT}: {len(items)} items, counts={counts}\n")

if __name__ == "__main__":
    main()
