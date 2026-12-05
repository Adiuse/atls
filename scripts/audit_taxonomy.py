#!/usr/bin/env python3
"""ATLS stage-one source extraction and deterministic coverage screening.

No language-model calls, no automatic taxonomy changes. Source-derived
candidate matches are not verified semantic decisions.
"""
import argparse
import base64
import collections
import csv
import datetime
import hashlib
import io
import json
import os
from pathlib import Path
import re
import sys
import tarfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile

ROOT = Path(__file__).resolve().parents[1]
CSO = "https://cso.kmi.open.ac.uk/download/version-3.5/CSO.3.5.owl.zip"
AW = "https://algorithm-wiki.org"
PWC = "https://paperswithcode.co/api/v1"
PINNED = {
    "ito_tasks": ("OpenBioLink/ITO", "ee69464eee2e5deae108b8db799462f8155e3bb9", "ai-process.json"),
    "ito_metrics": ("OpenBioLink/ITO", "79fd962b32baf05a4cf0e6f7722a5841bc64eed1", "performance-measure.json"),
    "aio": ("berkeleybop/artificial-intelligence-ontology", "b98578e3d7758e606ff28457cfb52571d09dca3e", "aio.obo"),
    "pwc_previous_tasks": ("huggingface/paperswithcode", "7520ddbbd351c660e4292af5787f9818f30928db", "backend/chat_sandbox_worker/TASK_CATALOG.md"),
    "agent_patterns": ("agentpatternscatalog/patterns", "c01edbc6f45acf04b9dc5e4b2ce7d6b11fa2f85d", "INDEX.md"),
    "ml_patterns": ("GoogleCloudPlatform/ml-design-patterns", "b93a3c50a51bf44bd24aad50368574a107d97970", "README.md"),
    "ai_engineering": ("chiphuyen/aie-book", "287fcecec66b08d6fd4f595d817619f228127127", "ToC.md"),
}
BRANCHES = {
    "KB01": "Scientific foundations and concepts",
    "KB02": "Fundamental problem or task (goal, not its solution)",
    "KB03": "Methods, techniques, algorithms, model families as methods",
    "KB04": "Concrete tools, solvers, libraries, frameworks, ready model families",
    "KB05": "System architecture, composition and design patterns",
    "KB06": "Evaluation, metrics, benchmarks, testing and verification",
}


def now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def js(data):
    return json.dumps(data, ensure_ascii=False, sort_keys=True)


def atomic(path, data):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_bytes(data)
    tmp.replace(path)


def save_json(path, obj):
    atomic(path, (json.dumps(obj, ensure_ascii=False, indent=2) + "\n").encode())


def save_lines(path, rows):
    atomic(path, "".join(js(x) + "\n" for x in rows).encode())


def load_lines(path):
    if not path.exists():
        return []
    with path.open(encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def read_taxonomy(path):
    rows = {}
    pattern = r"^\| (KB0[1-6]-\d+) \| (.*?) \| (اولیه|پیشنهادی) \| (.*?) \|$"
    for line in path.read_text(encoding="utf-8").splitlines():
        m = re.fullmatch(pattern, line)
        if not m:
            continue
        key, name, state, scope = m.groups()
        if key in rows:
            raise ValueError("Duplicate taxonomy id: " + key)
        rows[key] = {"id": key, "title": name, "scope": scope, "state": state,
                     "branch": BRANCHES[key[:4]]}
    actual = collections.Counter(k[:4] for k in rows)
    declared = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        m = re.fullmatch(r"\| (KB0[1-6]) — .*? \| \d+ \| \d+ \| (\d+) \|", line)
        if m:
            if m[1] in declared:
                raise ValueError("Duplicate taxonomy branch total: " + m[1])
            declared[m[1]] = int(m[2])
    if set(declared) != set(BRANCHES) or actual != declared:
        raise ValueError(f"Taxonomy table totals do not reconcile: actual={actual}; declared={declared}")
    for branch in BRANCHES:
        numbers = sorted(int(k.split("-")[1]) for k in rows if k.startswith(branch + "-"))
        if numbers != list(range(1, declared[branch] + 1)):
            raise ValueError("Missing or nonsequential taxonomy IDs: " + branch)
    return rows


class Fetch:
    def __init__(self, out):
        self.raw = out / "raw"
        self.raw.mkdir(parents=True, exist_ok=True)
        self.last_pwc = 0

    def bytes(self, url):
        key = sha(url.encode())
        target = self.raw / (key + ".bin")
        meta = self.raw / (key + ".json")
        if target.exists() and meta.exists():
            data = target.read_bytes()
            info = json.loads(meta.read_text())
            if info["url"] != url or info["sha256"] != sha(data):
                raise ValueError("Cache integrity failure: " + url)
            return data
        for attempt in range(5):
            if url.startswith(PWC + "/"):
                # Public API sustained list allowance is 60 requests/minute.
                time.sleep(max(0, 1.1 - (time.monotonic() - self.last_pwc)))
                self.last_pwc = time.monotonic()
            try:
                req = urllib.request.Request(url, headers={"User-Agent": "ATLS-taxonomy-audit/1", "Accept": "*/*"})
                with urllib.request.urlopen(req, timeout=120) as response:
                    data = response.read()
                    final = response.geturl()
                    ctype = response.headers.get("Content-Type")
                atomic(target, data)
                save_json(meta, {"url": url, "final_url": final, "retrieved_at": now(),
                                 "content_type": ctype, "bytes": len(data), "sha256": sha(data)})
                return data
            except urllib.error.HTTPError as e:
                if e.code not in {429, 500, 502, 503, 504} or attempt == 4:
                    raise
                delay = e.headers.get("Retry-After", "")
                time.sleep(max(float(delay) if delay.isdigit() else 0, 2 ** (attempt + 1)))
            except (urllib.error.URLError, TimeoutError):
                if attempt == 4:
                    raise
                time.sleep(2 ** attempt)
        raise RuntimeError(url)

    def json(self, url):
        return json.loads(self.bytes(url))

    def blob(self, source):
        repo, digest, path = PINNED[source]
        url = f"https://api.github.com/repos/{repo}/git/blobs/{digest}"
        response = self.bytes(url)
        # GitHub's JSON blob API normally returns base64; content-negotiating
        # proxies may instead deliver the raw blob. Validate bytes either way.
        try:
            body = json.loads(response)
        except (ValueError, UnicodeDecodeError):
            body = None
        if isinstance(body, dict) and body.get("encoding") == "base64" and isinstance(body.get("content"), str):
            data = base64.b64decode(body["content"])
        else:
            data = response
        got = hashlib.sha1(f"blob {len(data)}\0".encode() + data).hexdigest()
        if got != digest:
            raise ValueError("Pinned blob hash mismatch: " + path)
        return data.decode("utf-8"), url


def record(source, key, kind, name, url, raw, context=None):
    if not str(name).strip() or not str(key).strip():
        raise ValueError(f"Missing identity in {source}: {key!r}")
    return {"id": f"{source}:{key}", "source": source, "kind": kind,
            "name": str(name).strip(), "url": url, "context": context or {}, "raw": raw}


def extract_cso(fetch):
    from rdflib import Graph
    from rdflib.namespace import RDF, RDFS, SKOS, OWL
    with zipfile.ZipFile(io.BytesIO(fetch.bytes(CSO))) as z:
        files = [x for x in z.namelist() if x.lower().endswith((".owl", ".rdf", ".xml")) and not x.startswith("__MACOSX/")]
        if len(files) != 1:
            raise ValueError(f"Ambiguous CSO archive entries: {files}")
        graph = Graph()
        graph.parse(data=z.read(files[0]), format="xml")
    # Include every explicitly typed Topic, not only a selected AI branch.
    type_uris = {o for _, _, o in graph.triples((None, RDF.type, None))
                 if str(o).rstrip("/").endswith("/schema/cso#Topic")}
    if not type_uris:
        raise ValueError("CSO Topic class not found in RDF")
    topics = sorted({s for t in type_uris for s in graph.subjects(RDF.type, t)}, key=str)
    topic_set = set(topics)
    if not 13000 <= len(topics) <= 18000:
        raise ValueError(f"Unexpected CSO 3.5 topic count: {len(topics)}")
    def label(x):
        values = list(graph.objects(x, RDFS.label)) + list(graph.objects(x, SKOS.prefLabel))
        english = [str(v) for v in values if getattr(v, "language", None) in ("en", None)]
        return english[0] if english else (str(values[0]) if values else str(x).rsplit("/", 1)[-1].replace("_", " "))
    labels = {t: label(t) for t in topics}
    relations = collections.defaultdict(lambda: collections.defaultdict(set))
    for s, p, o in graph:
        rel = str(p).rsplit("#", 1)[-1].rsplit("/", 1)[-1]
        if s in topic_set and o in topic_set:
            if rel in {"superTopicOf", "narrower"}:
                relations[o]["parents"].add(s)
            elif rel in {"subTopicOf", "broader"}:
                relations[s]["parents"].add(o)
            elif rel in {"relatedEquivalent", "preferentialEquivalent"}:
                relations[s][rel].add(o)
                if rel == "relatedEquivalent":
                    relations[o][rel].add(s)
    rows = []
    for t in topics:
        rel = relations[t]
        ctx = {k: [{"id": str(x), "name": labels[x]} for x in sorted(v, key=str)]
               for k, v in rel.items()}
        literals = [str(v) for p in (RDFS.comment, SKOS.definition) for v in graph.objects(t, p)]
        raw = {"uri": str(t), "labels": [str(v) for v in graph.objects(t, RDFS.label)],
               "definitions": literals, "relations": ctx,
               "sameAs": [str(x) for x in graph.objects(t, OWL.sameAs)]}
        rows.append(record("cso", str(t), "topic", labels[t], str(t), raw,
                           {"definitions": literals, **ctx}))
    return rows, {"complete": True, "expected": "CSO 3.5 (~15,000 topics)",
                  "observed": len(rows), "rdf_triples": len(graph), "url": CSO,
                  "count_basis": "all explicitly typed CSO Topic resources"}


def walk_ito(root, source, kind, url):
    rows = []
    def visit(node, path, parents):
        if path:
            # Preserve source occurrences; identical labels are not identities.
            raw = {k: v for k, v in node.items() if k != "children"}
            key = ".".join(map(str, path))
            rows.append(record(source, key, kind, node["name"], url, raw,
                               {"ancestors": parents, "occurrence_path": key}))
        for i, child in enumerate(node.get("children", [])):
            visit(child, path + [i], parents + [node["name"]])
    visit(root, [], [])
    return rows


def extract_ito(fetch, source, kind, expected):
    s, url = fetch.blob(source)
    rows = walk_ito(json.loads(s), source, kind, url)
    return rows, {"complete": len(rows) == expected, "expected": expected,
                  "observed": len(rows), "url": url, "root_excluded": True}


def extract_aio(fetch):
    s, url = fetch.blob("aio")
    entries = []
    for block in re.split(r"(?m)^\[Term\]\s*$", s)[1:]:
        block = re.split(r"(?m)^\[.*?\]\s*$", block, maxsplit=1)[0]
        fields = collections.defaultdict(list)
        for line in block.splitlines():
            if ": " in line and not line.startswith("!"):
                key, value = line.split(": ", 1)
                fields[key].append(value)
        if not fields.get("id") or not fields.get("name"):
            raise ValueError("AIO term without id/name")
        entries.append(dict(fields))
    labels = {x["id"][0]: x["name"][0] for x in entries}
    rows = []
    for x in entries:
        key = x["id"][0]
        parents = [v.split(" ! ", 1)[0].split()[0] for v in x.get("is_a", [])]
        rows.append(record("aio", key, "ontology_concept", x["name"][0], url, x,
                           {"parents": [{"id": p, "name": labels.get(p, p)} for p in parents]}))
    return rows, {"complete": len(rows) == 442 and len(labels) == len(rows),
                  "expected": 442, "observed": len(rows), "url": url}


def extract_prior_pwc(fetch):
    s, url = fetch.blob("pwc_previous_tasks")
    section = s.split("## Complete task lookup index", 1)[1].split("## Complete framework lookup index", 1)[0]
    rows = [record("pwc_previous_tasks", key, "task", name, url,
                   {"slug": key, "name": name}) for key, name in re.findall(r"(?m)^- \x60([^\x60]+)\x60 — (.+)$", section)]
    return rows, {"complete": len(rows) == 319 and len({x["id"] for x in rows}) == 319,
                  "expected": 319, "observed": len(rows), "url": url,
                  "purpose": "Revisit every prior task, including unresolved lexical-screening cases"}


def extract_patterns(fetch):
    s, url = fetch.blob("agent_patterns")
    rows, category = [], ""
    for line in s.splitlines():
        if line.startswith("## "):
            category = line[3:].strip()
        m = re.match(r"^- \[(.+?)\]\(patterns/([^)]+)\)(.*)$", line)
        if m:
            name, key, description = m.groups()
            rows.append(record("agent_patterns", key, "architecture_pattern", name,
                               url, {"category": category, "index_entry": line, "description": description.strip()},
                               {"category": category}))
    return rows, {"complete": len(rows) == 565 and len({x["id"] for x in rows}) == 565,
                  "expected": 565, "observed": len(rows), "url": url}


def extract_ml_patterns(fetch):
    s, url = fetch.blob("ml_patterns")
    rows, category = [], ""
    for line in s.splitlines():
        if line.startswith("* "):
            category = line[2:].strip()
        m = re.match(r"\s+\* #(\d+) (.+)$", line)
        if m:
            key, name = m.groups()
            rows.append(record("ml_patterns", key, "architecture_pattern", name, url,
                               {"category": category, "entry": line.strip()}, {"category": category}))
    return rows, {"complete": len(rows) == 30 and len({x["id"] for x in rows}) == 30,
                  "expected": 30, "observed": len(rows), "url": url}


def extract_aie(fetch):
    s, url = fetch.blob("ai_engineering")
    rows, chapter, section = [], "", ""
    chapter_count = 0
    for i, line in enumerate(s.splitlines()):
        if not line.startswith("| "):
            continue
        title = line.split("|")[1].strip()
        heading = re.fullmatch(r"\*\*(\d+)\. (.+)\*\*", title)
        if heading:
            chapter = heading.group(2)
            section = ""
            chapter_count += 1
        elif not chapter or title.startswith("**") or not title or re.fullmatch(r"[-: ]+", title):
            continue
        elif not title.startswith("- "):
            section = title
        name = title.removeprefix("- ").strip("* ")
        rows.append(record("ai_engineering", str(i+1), "topic", name, url,
                           {"entry": line, "chapter": chapter, "section": section}))
    return rows, {"complete": chapter_count == 10, "expected_chapters": 10,
                  "observed_chapters": chapter_count, "observed": len(rows), "url": url}


def paged(fetch, endpoint, params=None):
    """No keyword filter or top-k; follow server next_page, reconcile all IDs/counts."""
    rows, seen, pages, counts = [], set(), set(), []
    page = 1
    while page is not None:
        if page in pages:
            raise ValueError(f"Pagination loop: {endpoint}, page {page}")
        pages.add(page)
        query = urllib.parse.urlencode({**(params or {}), "page": page, "page_size": 100})
        body = fetch.json(f"{PWC}/{endpoint}?{query}")
        if not isinstance(body.get("results"), list) or type(body.get("count")) is not int or "next_page" not in body:
            raise ValueError("Invalid page: " + endpoint)
        counts.append(body["count"])
        if not body["results"] and body["next_page"] is not None:
            raise ValueError("Empty non-final page: " + endpoint)
        for item in body["results"]:
            if item.get("id") is None:
                raise ValueError("Missing id: " + endpoint)
            key = str(item["id"])
            if key in seen:
                raise ValueError(f"Duplicate paginated ID {endpoint}:{key}")
            seen.add(key)
            rows.append(item)
        page = body["next_page"]
        if page is not None and (type(page) is not int or page < 1):
            raise ValueError("Invalid next_page: " + endpoint)
    if not counts or len(set(counts)) != 1 or len(rows) != counts[0]:
        raise ValueError(f"Count drift/incomplete catalog {endpoint}: observed={len(rows)}, counts={sorted(set(counts))}")
    return rows, {"expected": counts[0], "observed": len(rows), "pages": len(pages),
                  "complete": True, "url": f"{PWC}/{endpoint}"}


def pwc_url(endpoint, key):
    return f"{PWC}/{endpoint.rstrip('/')}/{urllib.parse.quote(str(key), safe='')}"


def extract_pwc(fetch, endpoint, source, kind):
    items, meta = paged(fetch, endpoint, {"ordering": "name"})
    by_id = {str(x["id"]): x for x in items}
    rows = []
    for item in items:
        key = str(item["id"])
        ctx = {}
        if kind == "task" and item.get("parent_id") is not None:
            parent = by_id.get(str(item["parent_id"]))
            ctx["parent"] = {"id": str(item["parent_id"]), "name": parent.get("name") if parent else None}
        rows.append(record(source, key, kind, item["name"], item.get("catalog_url") or pwc_url(endpoint, key), item, ctx))
    return rows, meta


def extract_pwc_frameworks(fetch):
    url = PWC + "/frameworks/"
    body = fetch.json(url)
    rows = []
    if not isinstance(body.get("domains"), list):
        raise ValueError("Invalid framework catalog")
    for d in body["domains"]:
        for c in d["categories"]:
            for f in c["frameworks"]:
                rows.append(record("pwc_frameworks", str(f["id"]), "tool", f["name"], url, f,
                                   {"domain": d["name"], "category": c["name"]}))
    return rows, {"complete": bool(rows) and len({r["id"] for r in rows}) == len(rows),
                  "observed": len(rows), "url": url, "count_basis": "all entries in domains/categories/frameworks"}


def enrich_benchmarks(fetch, tasks, datasets):
    """Preserve task context using the documented task-scoped dataset catalog.
    Not a stage-two recommendation link, and not a crawl of score/evaluation rows.
    """
    lookup = {str(r["raw"]["id"]): r for r in datasets}
    contexts = collections.defaultdict(list)
    errors = []
    for i, task in enumerate(tasks, 1):
        key = str(task["raw"]["id"])
        try:
            rows, _ = paged(fetch, "datasets/", {"task": key, "ordering": "name", "include_descendants": "false"})
            for item in rows:
                did = str(item["id"])
                if did not in lookup:
                    raise ValueError(f"Task-scoped dataset {did} absent from unfiltered catalog")
                contexts[did].append({"id": key, "name": task["name"]})
        except Exception as e:
            errors.append({"task": key, "error": str(e)})
        if i % 25 == 0:
            print(f"PWC benchmark context: {i}/{len(tasks)} tasks", flush=True)
    missing = []
    for did, r in lookup.items():
        r["context"]["source_tasks"] = contexts[did]
        n = r["raw"].get("task_count")
        if isinstance(n, int) and n != len(contexts[did]):
            missing.append({"id": did, "reported_task_count": n, "observed_task_count": len(contexts[did])})
    return {"complete": not errors and not missing, "task_errors": errors,
            "count_discrepancies": missing, "tasks": len(tasks), "datasets": len(datasets)}


def norm_header(s):
    return re.sub(r"[^a-z0-9]", "", str(s).casefold())


def pick(row, aliases):
    fields = {norm_header(k): v for k, v in row.items() if k is not None}
    for name in aliases:
        value = fields.get(norm_header(name))
        if value is not None and str(value).strip():
            return str(value).strip()
    return ""


def tabular_files(path):
    """Read the actual exported file, including CSV, XLSX or ZIP containers."""
    if zipfile.is_zipfile(path) and path.suffix.lower() != ".xlsx":
        with zipfile.ZipFile(path) as z:
            for filename in z.namelist():
                if filename.lower().endswith((".csv", ".tsv", ".xlsx")):
                    yield from table_bytes(filename, z.read(filename))
    else:
        yield from table_bytes(path.name, path.read_bytes())


def table_rows(headers, rows):
    # Retain all source columns even when a file contains blank/duplicate headers.
    keys = []
    for i, header in enumerate(headers, 1):
        key = str(header or "").strip() or f"__column_{i}"
        if key in keys:
            key = f"{key}__column_{i}"
        while key in keys:
            key += "_"
        keys.append(key)
    output = []
    for row in rows:
        values = ["" if v is None else str(v) for v in row]
        if not any(v.strip() for v in values):
            continue
        item = {key: values[i] if i < len(values) else "" for i, key in enumerate(keys)}
        if len(values) > len(keys):
            extra_key = "__extra_columns__"
            while extra_key in item:
                extra_key += "_"
            item[extra_key] = values[len(keys):]
        output.append(item)
    return output


def table_bytes(name, data):
    if name.lower().endswith(".xlsx"):
        from openpyxl import load_workbook
        wb = load_workbook(io.BytesIO(data), read_only=True, data_only=True)
        try:
            for sheet in wb:
                rows = iter(sheet.values)
                headers = next(rows, ())
                yield name + ":" + sheet.title, table_rows(headers, rows)
        finally:
            wb.close()
    else:
        s = data.decode("utf-8-sig")
        try:
            dialect = csv.Sniffer().sniff(s[:8192], delimiters=",\t;")
        except csv.Error:
            dialect = csv.excel_tab if name.endswith(".tsv") else csv.excel
        rows = csv.reader(io.StringIO(s), dialect=dialect)
        yield name, table_rows(next(rows, ()), rows)


def parse_aw_algorithms(path):
    rows = []
    for table, records in tabular_files(path):
        if not records:
            continue
        headers = {norm_header(k) for k in records[0] if k is not None}
        name_keys = {"algorithmname", "algorithm", "name", "algorithmtitle"}
        algorithm_keys = {"algorithmname", "algorithm", "algorithmtitle", "algoid", "algorithmid",
                          "timecomplexity", "timecomplexityworstonly", "spacecomplexity", "spacecomplexityauxiliary", "year"}
        if not headers.intersection(name_keys) or not headers.intersection(algorithm_keys):
            continue
        for i, item in enumerate(records, 1):
            name = pick(item, ["Algorithm Name", "Algorithm", "Name", "Algorithm Title"])
            key = pick(item, ["Algo ID", "Algorithm ID", "ID"])
            context = {"family": pick(item, ["Family Name", "Family", "Problem Family"]),
                       "variation": pick(item, ["Variation", "Variation Name", "Problem Variation"]),
                       "domains": pick(item, ["Domains", "Domain", "Domain Name"]),
                       "problem": pick(item, ["Problem Statement", "Problem", "Problem Name"]),
                       "source_algorithm_id": key}
            # The live export contains a real 2018 record with an empty Name.
            # The export row is the source identity; preserve missing names as null.
            row = record("algorithm_wiki_algorithms", f"{table}:{i}", "algorithm",
                         name or f"Unnamed source row {i}", AW + "/download", item, context)
            if not name:
                row["name"] = None
                row["identity_status"] = "missing_source_name"
            rows.append(row)
    return rows


CARD_JS = r"""
() => {
  const pattern = /^\s*([\d,]+)\s+Algorithms?\s*$/i;
  const nodes = [...document.querySelectorAll('body *')].filter(e => {
    return pattern.test(e.innerText || '') &&
      ![...e.children].some(c => pattern.test(c.innerText || ''));
  });
  const result = [];
  for (const n of nodes) {
    const m = (n.innerText || '').match(pattern);
    if (!m) continue;
    let p = n.parentElement, card = null;
    while (p && p !== document.body) {
      const t = (p.innerText || '').trim();
      const matches = t.match(/\b[\d,]+\s+Algorithms?\b/gi) || [];
      if (matches.length > 1) break;
      if (matches.length === 1 && t.replace(pattern, '').trim() !== (n.innerText || '').trim()
          && t.split(/\n/).filter(Boolean).length >= 2) {
        card = p;
        if (p.matches('a,button,[role=button]') ||
            p.querySelector('h2,h3,h4,[role=heading]')) break;
      }
      p = p.parentElement;
    }
    if (!card) continue;
    const raw = card.innerText.trim();
    const lines = raw.split(/\n/).map(x => x.trim()).filter(x => x && !pattern.test(x));
    const heading = card.querySelector('h2,h3,h4,[role=heading]');
    const title = heading?.innerText?.trim() || lines[lines.length-1];
    if (!title) continue;
    const anchor = card.closest('a[href]') || card.querySelector('a[href]');
    result.push({name:title, algorithm_count:Number(m[1].replace(/,/g,'')),
                 href:anchor?.href || null, text:raw});
  }
  return result;
}
"""


def page_cards(page, url):
    page.goto(url, wait_until="domcontentloaded", timeout=90000)
    page.get_by_text(re.compile(r"^\s*[\d,]+\s+Algorithms?\s*$", re.I)).first.wait_for(timeout=90000)
    previous = None
    stable = 0
    best = []
    # Handle lazy rendering / infinite scrolling without declaring a partial list complete.
    for _ in range(100):
        current = page.evaluate(CARD_JS)
        if len(current) >= len(best):
            best = current
        signature = js(current)
        stable = stable + 1 if signature == previous else 0
        if stable >= 4:
            break
        previous = signature
        page.evaluate("window.scrollTo(0, document.body.scrollHeight)")
        page.wait_for_timeout(750)
    return best


ANCHOR_CARD_JS = r"""
(level) => {
  const pattern = /^\s*([\d,]+)\s+Algorithms?\s*$/i;
  const route = level === 'variation'
    ? /^\/domains\/[^/]+\/families\/[^/]+\/variations\/[^/]+\/?$/
    : /^\/domains\/[^/]+\/families\/[^/]+\/?$/;
  const anchors = [...document.querySelectorAll('a[href]')].filter(a => {
    try { return new URL(a.href).origin === location.origin && route.test(new URL(a.href).pathname); }
    catch { return false; }
  });
  const result = [];
  for (const a of anchors) {
    // Keep distinct card occurrences even if the source reuses a URL.
    let card = a, counts = [];
    while (card && card !== document.body) {
      counts = (card.innerText || '').split(/\n/).map(x => x.trim())
        .filter(x => pattern.test(x));
      if (counts.length === 1) break;
      if (counts.length > 1 || (card !== a && card.querySelectorAll('a[href]').length > 1)) {
        card = null; break;
      }
      card = card.parentElement;
    }
    const raw = card && card !== document.body ? (card.innerText || '').trim() : (a.innerText || '').trim();
    const lines = raw.split(/\n/).map(x => x.trim()).filter(x => x && !pattern.test(x));
    const ownLines = (a.innerText || '').split(/\n/).map(x => x.trim()).filter(x => x && !pattern.test(x));
    const name = ownLines[ownLines.length-1] || lines[lines.length-1] || null;
    const match = counts.length === 1 ? counts[0].match(pattern) : null;
    result.push({name, href:a.href, text:raw, algorithm_count:match ? Number(match[1].replace(/,/g,'')) : null});
  }
  return result;
}
"""


UNNAMED_CARD_JS = r"""
(known) => {
  const pattern = /^\s*([\d,]+)\s+Algorithms?\s*$/i;
  const nodes = [...document.querySelectorAll('body *')].filter(e =>
    e.getClientRects().length && pattern.test(e.innerText || '') &&
    ![...e.children].some(c => c.getClientRects().length && pattern.test(c.innerText || '')));
  const counts = new Map();
  for (const n of nodes) for (let p = n; p; p = p.parentElement)
    counts.set(p, (counts.get(p) || 0) + 1);
  const norm = s => (s || '').trim().replace(/\s+/g, ' ');
  const knownText = new Set(known.filter(x => x.name).map(x => norm(x.text)));
  const signature = e => [e.tagName, e.getAttribute('class') || ''].join(':');
  const cards = nodes.map(n => {
    let card = n;
    while (card.parentElement && card.parentElement !== document.body && counts.get(card.parentElement) === 1)
      card = card.parentElement;
    return {n, card, text: (card.innerText || '').trim()};
  });
  return cards.filter(({n, card, text}) => {
    if (!/^0\s+Algorithms?$/i.test(text)) return false;
    // A real count-only card must be a peer of known named source cards,
    // not an unrelated total elsewhere on the page.
    return cards.filter(p => p.card !== card && p.card.parentElement === card.parentElement &&
      knownText.has(norm(p.text)) &&
      (signature(p.card) === signature(card) || signature(p.n) === signature(n))).length >= 2;
  }).map(({card, text}) => {
    const a = card.matches('a[href]') ? card : card.querySelector('a[href]');
    return {name:null, algorithm_count:0, href:a?.href || null, text,
      identity_status:'missing_source_name', extraction_method:'unnamed_peer_card',
      source_page:location.href, card_html:card.outerHTML};
  });
}
"""


def valid_aw_variation(card):
    count = card.get("algorithm_count")
    if type(count) is not int or count < 0:
        return False
    if card.get("name"):
        return bool(card.get("href"))
    # Missing names and links are retained only with captured source evidence.
    page = urllib.parse.urlparse(card.get("source_page") or "")
    return (count == 0 and card.get("name") is None
            and card.get("identity_status") == "missing_source_name"
            and card.get("extraction_method") == "unnamed_peer_card"
            and page.scheme == "https" and page.netloc == urllib.parse.urlparse(AW).netloc
            and page.path.rstrip("/") == "/variations"
            and bool(re.fullmatch(r"0\s+Algorithms?", card.get("text", "").strip(), re.I))
            and isinstance(card.get("card_html"), str) and bool(card["card_html"].strip()))


def reconcile_aw_variations(previous, candidate, expected, expected_algorithms):
    # Reconcile card occurrences, not distinct names/URLs; preserve old order
    # and IDs. Never add a placeholder merely to satisfy the advertised count.
    if (len(candidate) != expected or not all(valid_aw_variation(x) for x in candidate)
            or sum(x["algorithm_count"] for x in candidate) != expected_algorithms):
        return None
    def key(x):
        return (x.get("href"), x.get("name"), x.get("algorithm_count"))
    remaining = collections.Counter(key(x) for x in previous)
    additions = []
    for item in candidate:
        k = key(item)
        if remaining[k]:
            remaining[k] -= 1
        else:
            additions.append(item)
    if any(remaining.values()) or len(previous) + len(additions) != expected:
        return None
    return previous + additions


def repair_aw_problem_snapshot(snapshot, directory, metadata_path):
    """Retry only the incomplete listing; do not download the successful CSV again."""
    from playwright.sync_api import sync_playwright
    expected = snapshot["expected_problems"]
    previous = snapshot["variations"]
    if expected in (len(previous), len(previous) + len(snapshot["families"])):
        return snapshot
    with sync_playwright() as pw:
        browser = pw.chromium.launch(headless=True)
        try:
            page = browser.new_page()
            url = AW + "/variations"
            current = page_cards(page, url)
            anchors = page.evaluate(ANCHOR_CARD_JS, "variation")
            unnamed = page.evaluate(UNNAMED_CARD_JS, current)
            # Preserve the original evidence; do not replace it with a smaller,
            # differently counted or otherwise inconsistent extraction.
            backup = directory / "browser-snapshot-original.json"
            if not backup.exists():
                save_json(backup, snapshot)
            save_json(directory / "variation-recheck.json",
                      {"retrieved_at": now(), "url": url, "expected": expected,
                       "count_based_cards": current, "route_anchors": anchors,
                       "unnamed_peer_cards": unnamed})
            for candidate in (current, anchors, current + unnamed, anchors + unnamed):
                reconciled = reconcile_aw_variations(previous, candidate, expected,
                                                     snapshot["expected_algorithms"])
                if reconciled is not None:
                    snapshot = {**snapshot, "variations": reconciled, "listing_rechecked_at": now()}
                    save_json(metadata_path, snapshot)
                    return snapshot
            # The original listing remains authoritative until the discrepancy
            # is resolved; keep extra source evidence, never fabricate a card.
            return snapshot
        finally:
            browser.close()


def extract_algorithm_wiki(fetch, out):
    from playwright.sync_api import sync_playwright
    directory = out / "algorithm-wiki"
    directory.mkdir(parents=True, exist_ok=True)
    metadata_path = directory / "browser-snapshot.json"
    if metadata_path.exists():
        snapshot = json.loads(metadata_path.read_text(encoding="utf-8"))
        export = directory / snapshot["export"]
        if sha(export.read_bytes()) != snapshot["export_sha256"]:
            raise ValueError("Algorithm Wiki export hash mismatch")
    else:
        with sync_playwright() as pw:
            browser = pw.chromium.launch(headless=True)
            try:
                page = browser.new_page(accept_downloads=True)
                page.goto(AW, wait_until="domcontentloaded", timeout=90000)
                page.get_by_text("Problems", exact=True).first.wait_for(timeout=90000)
                body = page.locator("body").inner_text()
                def advertised(label):
                    m = re.search(r"\b" + label + r"\s+([\d,]+)\b", body, re.I)
                    if not m:
                        m = re.search(r"\b([\d,]+)\s+" + label + r"\b", body, re.I)
                    return int(m.group(1).replace(",", "")) if m else None
                expected_problems = advertised("Problems")
                expected_algorithms = advertised("Algorithms")
                families = page_cards(page, AW + "/families")
                variations = page_cards(page, AW + "/variations")
                page.goto(AW + "/download", wait_until="domcontentloaded", timeout=90000)
                page.get_by_text(re.compile(r"Displaying\s+[\d,]+\s+of\s+[\d,]+\s+algorithms", re.I)).first.wait_for(timeout=90000)
                display = page.locator("body").inner_text()
                m = re.search(r"Displaying\s+([\d,]+)\s+of\s+([\d,]+)\s+algorithms", display, re.I)
                displayed = int(m.group(2).replace(",", "")) if m else None
                button = page.get_by_text("Download all data", exact=True)
                with page.expect_download(timeout=120000) as event:
                    button.first.click(timeout=90000)
                download = event.value
                export = directory / Path(download.suggested_filename).name
                download.save_as(str(export))
                snapshot = {"retrieved_at": now(), "expected_problems": expected_problems,
                            "expected_algorithms": expected_algorithms, "displayed_algorithms": displayed,
                            "families": families, "variations": variations, "export": export.name,
                            "export_sha256": sha(export.read_bytes())}
                save_json(metadata_path, snapshot)
            finally:
                browser.close()
    listing_error = None
    try:
        snapshot = repair_aw_problem_snapshot(snapshot, directory, metadata_path)
    except Exception as e:
        # Keep all available problem records and the successful algorithm export.
        listing_error = str(e)
    expected = snapshot["expected_problems"]
    families, variations = snapshot["families"], snapshot["variations"]
    problems = []
    for kind, values in (("family", families), ("variation", variations)):
        for i, item in enumerate(values, 1):
            url = item.get("href") or AW + ("/families" if kind == "family" else "/variations")
            route = urllib.parse.urlparse(url).path.split("/")
            context = {"source_level": kind}
            if len(route) >= 5 and route[1] == "domains" and route[3] == "families":
                context["domain_slug"] = route[2]
                context["family_slug"] = route[4]
            row = record("algorithm_wiki_problems", f"{kind}:{i}", "problem",
                         item.get("name") or f"Unnamed source card {i}", url, item, context)
            if not item.get("name"):
                row["name"] = None
                row["identity_status"] = "missing_source_name"
            problems.append(row)
    # Both lists include entries with zero algorithms; preserve families even if
    # the site counter counts variations alone. Never infer the count from CSV.
    basis = ("families_plus_variations" if expected == len(problems) else
             "variations_only" if expected == len(variations) else "unreconciled")
    algorithm_rows = parse_aw_algorithms(export)
    # Attach the actual source problem statements and family/domain context
    # provided by the official export to the corresponding source card.
    # Do not synthesize missing statements, especially for zero-algorithm cases.
    problem_context = collections.defaultdict(list)
    for algo in algorithm_rows:
        ctx = algo["context"]
        for level, field in (("family", "family"), ("variation", "variation")):
            if ctx[field]:
                entry = {"statement": ctx["problem"], "family": ctx["family"],
                         "variation": ctx["variation"], "domain": ctx["domains"]}
                bucket = problem_context[(level, normalized(ctx[field]))]
                if entry not in bucket:
                    bucket.append(entry)
    for problem in problems:
        level = problem["context"]["source_level"]
        problem["context"]["export_context"] = problem_context.get((level, normalized(problem["name"])), [])
    ids = [r["context"]["source_algorithm_id"] for r in algorithm_rows]
    unique_ids = len(set(ids)) if all(ids) and ids else None
    observed = unique_ids if unique_ids is not None else len(algorithm_rows)
    expected_a = snapshot["expected_algorithms"]
    # Rows may repeat across problem variants. Preserve all source rows.
    complete_a = expected_a is not None and observed == expected_a and snapshot["displayed_algorithms"] == expected_a
    variation_counts_valid = (bool(variations) and all(valid_aw_variation(x) for x in variations)
                              and sum(x["algorithm_count"] for x in variations) == expected_a)
    problem_meta = {"complete": expected is not None and basis != "unreconciled" and bool(families) and variation_counts_valid,
                    "expected": expected, "observed": len(variations) if basis != "families_plus_variations" else len(problems),
                    "total_records_including_families": len(problems), "listing_recheck_error": listing_error,
                    "variation_algorithm_count_sum": sum(x["algorithm_count"] for x in variations if isinstance(x.get("algorithm_count"), int)),
                    "reused_variation_urls": {k: v for k, v in collections.Counter(x.get("href") for x in variations).items() if v > 1},
                    "families": len(families), "variations": len(variations), "count_basis": basis,
                    "variations_missing_source_name": sum(not x.get("name") for x in variations),
                    "variations_missing_source_url": sum(not x.get("href") for x in variations),
                    "variation_counts_valid": variation_counts_valid,
                    "records_with_export_context": sum(bool(r["context"]["export_context"]) for r in problems),
                    "records_with_source_problem_statement": sum(any(c["statement"] for c in r["context"]["export_context"]) for r in problems),
                    "context_limit": "Problem cards plus matching official export fields; a missing statement remains missing.",
                    "prior_reference": 608, "url": AW}
    algo_meta = {"complete": complete_a, "expected": expected_a, "observed": observed,
                 "source_rows": len(algorithm_rows), "unique_export_ids": unique_ids,
                 "missing_source_names": sum(r["name"] is None for r in algorithm_rows),
                 "identical_source_rows": len(algorithm_rows) - len({js(r["raw"]) for r in algorithm_rows}),
                 "records_with_family_or_variation": sum(bool(r["context"]["family"] or r["context"]["variation"]) for r in algorithm_rows),
                 "count_basis": "export IDs" if unique_ids is not None else "export rows (IDs unavailable)",
                 "prior_reference": 1918, "url": AW + "/download"}
    return (problems, problem_meta), (algorithm_rows, algo_meta)


def normalized(value):
    return " ".join(re.findall(r"[^\W_]+", str(value or "").casefold(), re.UNICODE))


# English equivalents of the existing families; these are screening aliases,
# not extra taxonomy families or verified assignments. The README remains the
# source of truth for scope. Keep type-specific candidate lanes.
FAMILY_LABELS = {
    "KB01": [
        "algorithm foundations|data structures|computability|computational complexity",
        "discrete mathematics|combinatorics|graph theory|set theory",
        "continuous mathematics|linear algebra|calculus|numerical analysis",
        "statistics|probability|statistical inference|hypothesis testing",
        "mathematical logic|propositional logic|first order logic",
        "operations research|queueing theory|system dynamics",
        "decision theory|game theory|utility theory",
        "control theory|dynamical systems|feedback control",
        "data science foundations|data types|data representation",
        "machine learning|learning theory|generalization",
        "deep learning|neural networks",
        "generative ai|foundation models|large language models",
        "natural language processing|computational linguistics",
        "information retrieval|search engines",
        "knowledge engineering|knowledge representation|ontology|knowledge graphs",
        "signal processing|image processing",
        "artificial intelligence|intelligent agents",
        "data systems|distributed computing|parallel computing",
    ],
    "KB02": [
        "search|pathfinding|routing|shortest path|graph traversal",
        "optimization|optimisation|resource allocation",
        "constraint satisfaction|feasibility|satisfiability",
        "scheduling|assignment|allocation",
        "logical reasoning|logical inference|theorem proving|reasoning",
        "probabilistic reasoning|uncertain inference|density estimation",
        "mathematical computation|equation solving|matrix computation|matrix multiplication",
        "information retrieval|document retrieval|search|ranking|reranking",
        "knowledge extraction|information extraction|entity recognition|relation extraction|link prediction",
        "external knowledge access|knowledge grounding|knowledge retrieval",
        "memory|context management|dialogue state tracking|long context",
        "prediction|forecasting|regression|estimation",
        "classification|recognition|detection|segmentation|tracking",
        "pattern discovery|clustering|pattern mining|topic modeling|community detection",
        "causal analysis|causal inference|causal discovery",
        "planning|decision making|decision analysis",
        "control|navigation|robotics",
        "simulation|scenario analysis|world modeling",
        "data processing|data cleaning|data integration|restoration|denoising|imputation",
        "data generation|data labeling|data annotation|synthetic data",
        "learning|model adaptation|domain adaptation|specialization",
        "knowledge transfer|transfer learning|distillation",
        "content understanding|question answering|language understanding|speech understanding|visual understanding",
        "content generation|text generation|image generation|speech synthesis|translation|summarization|code generation",
        "coordination|multi agent collaboration",
        "computational efficiency|compression|resource efficiency",
        "reliability|correctness|verification|robustness|safety",
        "recommendation|recommender systems|personalization|collaborative filtering",
        "matching|alignment|registration|entity resolution|record linkage",
        "representation learning|feature representation|dimensionality reduction|feature selection",
        "security|privacy|adversarial defense|information protection",
    ],
    "KB03": [
        "classical algorithms|sorting|searching|hashing|dynamic programming|automata|state machines|computational geometry|compression|coding",
        "graph algorithms|graph traversal|shortest path|network flow|minimum spanning tree|connected components",
        "numerical methods|numerical analysis|linear algebra|equation solving|matrix multiplication|root computation",
        "mathematical optimization|linear programming|integer programming|nonlinear programming|convex optimization|discrete optimization|interior point|simplex|branch and cut|quasi newton",
        "robust optimization|stochastic programming|optimization under uncertainty",
        "metaheuristics|genetic algorithms|particle swarm|simulated annealing",
        "constraint programming|constraint satisfaction|boolean satisfiability|satisfiability modulo theories",
        "symbolic inference|rule based reasoning|deduction|induction|abduction",
        "probabilistic inference|bayesian networks|markov models|monte carlo",
        "simulation|discrete event simulation|agent based simulation|queueing simulation|system dynamics|world models",
        "planning|classical planning|model predictive control|markov decision process|world models",
        "machine learning|regression|support vector machines|random forest|boosting|clustering",
        "deep learning|convolutional neural networks|recurrent neural networks|transformer|graph neural networks|self supervised learning",
        "reinforcement learning|q learning|policy gradient",
        "causal inference|causal discovery",
        "knowledge extraction|knowledge representation|named entity recognition|relation extraction|ontology learning",
        "information retrieval|bm25|dense retrieval|hybrid search|reranking",
        "retrieval augmented generation|graph rag|long context|memo",
        "context engineering|memory retrieval|context compression",
        "data processing|data cleaning|normalization|deduplication|semantic chunking",
        "data generation|synthetic data|data augmentation|self instruct|dataset distillation",
        "data labeling|active learning|weak supervision|pseudo labeling",
        "model specialization|fine tuning|parameter efficient fine tuning|lora|transfer learning|model unlearning",
        "knowledge transfer|knowledge distillation|teacher student",
        "adaptive learning|continual learning|meta learning|few shot learning|test time adaptation",
        "language model reasoning|chain of thought|tree of thoughts|self consistency|test time compute",
        "prompt engineering|structured output|tool calling",
        "multimodal learning|data fusion",
        "generative models|autoregressive models|diffusion models|generative adversarial networks|variational autoencoders",
        "inference optimization|quantization|pruning|caching|speculative decoding",
        "algorithm discovery|program synthesis|automated machine learning|neural architecture search",
        "representation learning|feature engineering|feature selection|dimensionality reduction|metric learning|contrastive learning",
        "recommendation algorithms|collaborative filtering|recommender systems",
        "matching algorithms|graph matching|entity alignment|image registration",
        "natural language processing|parsing|language analysis",
        "image processing|signal processing|audio processing|computer vision|image registration",
        "time series|state estimation|time series forecasting",
        "parallel algorithms|distributed algorithms|parallel computing|distributed processing",
        "ai security|adversarial defense|machine unlearning|model unlearning|privacy preserving learning",
        "decision analysis|risk analysis",
    ],
    "KB04": [
        "optimization solvers|scip|gurobi|highs|cplex",
        "mathematical modeling|pyomo|cvxpy|jump",
        "constraint solvers|z3|or tools|cp sat|minizinc",
        "rule engines|prolog|drools|rdf reasoners",
        "formal proof tools|lean|rocq|isabelle",
        "scientific computing|numpy|scipy|sympy",
        "graph libraries|networkx|igraph",
        "simulation tools|simpy|mesa",
        "machine learning libraries|scikit learn|xgboost|lightgbm",
        "deep learning frameworks|pytorch|tensorflow|jax",
        "model training|transformers|peft|trl",
        "language models|large language models|small language models|embedding models|rerankers|vision language models",
        "data processing tools|pandas|polars|apache arrow",
        "data annotation tools|label studio|snorkel|distilabel",
        "search engines|elasticsearch|opensearch|faiss",
        "knowledge bases|vector databases|qdrant|milvus|neo4j|rdf stores",
        "agent frameworks|langgraph|llamaindex|autogen|dspy",
        "inference engines|vllm|llama cpp|onnx runtime",
        "evaluation tools|ragas|deepeval|promptfoo",
        "observability tools|mlflow|langfuse|opentelemetry",
        "structured data tools|query engines|databases",
        "computer vision libraries|speech toolkits|audio libraries|time series libraries|natural language processing tools",
        "parallel computing tools|distributed computing frameworks",
    ],
    "KB05": [
        "deterministic systems|rule based systems|algorithmic systems",
        "symbolic architecture|symbolic engine|expert systems",
        "neuro symbolic ai|neuro symbolic architecture",
        "hybrid ai|ensemble|cascade",
        "retrieval augmented generation|graphrag|agentic rag|retrieval",
        "memory architecture|working memory|episodic memory|semantic memory|memory",
        "reasoning architecture|planner executor|reasoning|agent cognition",
        "agentic architecture|agentic ai|react|autonomous agents|harness engineering",
        "multi agent systems|supervisor|orchestrator workers|multi agent",
        "workflow architecture|planning control flow|workflow|orchestration",
        "tool augmented ai|tool use|function calling|model context protocol",
        "multimodal architecture|multimodal ai",
        "human in the loop|human oversight",
        "verification loops|evaluator optimizer|verification reflection",
        "machine learning systems|feature store|training pipeline|model serving|model versioning|checkpointing",
        "model routing|fallback|batch inference|routing composition",
        "trustworthy architecture|guardrails|observability|provenance|governance|safety control",
        "anti patterns|antipatterns",
        "data flow architecture|data pipeline|schema|structure data",
        "streaming|agent resumption|feedback|streaming ux",
    ],
    "KB06": [
        "data quality|data completeness|data coverage",
        "algorithm evaluation|algorithm correctness|computational complexity|convergence",
        "optimization evaluation|feasibility|optimality gap",
        "machine learning evaluation|accuracy|precision|recall|f1|mean absolute error|mean squared error",
        "retrieval evaluation|recall at k|mean reciprocal rank|ndcg",
        "generative model evaluation|generation quality|instruction following|bleu|rouge",
        "rag evaluation|groundedness|faithfulness|citation accuracy",
        "agent evaluation|task success|tool accuracy",
        "scientific validation|reproducibility",
        "formal verification|theorem proving",
        "software testing|unit testing|integration testing|regression testing|end to end testing",
        "empirical evaluation|benchmark|ablation|baseline|a b testing",
        "uncertainty evaluation|calibration|sensitivity analysis",
        "performance evaluation|latency|throughput|memory usage|flops|runtime",
        "trustworthiness|robustness|safety|explainability",
        "technology maturity|evidence quality|practical readiness",
        "fairness|bias",
        "security evaluation|privacy evaluation|adversarial robustness",
    ],
}
KIND_BRANCHES = {
    "task": {"KB02"}, "problem": {"KB02"}, "algorithm": {"KB03"},
    "method": {"KB03"}, "tool": {"KB04"}, "architecture_pattern": {"KB05"},
    "metric": {"KB06"}, "benchmark": {"KB06"},
}


def build_screen_index(taxonomy):
    index = collections.defaultdict(set)
    for branch, names in FAMILY_LABELS.items():
        for i, labels in enumerate(names, 1):
            target = f"{branch}-{i:02d}"
            if target not in taxonomy:
                continue
            for phrase in labels.split("|"):
                if normalized(phrase):
                    index[normalized(phrase)].add(target)
    # Include the exact Persian titles from the current source of truth and
    # English examples explicitly listed in the README. Do not infer aliases
    # from arbitrary fragments of definitions.
    for target, row in taxonomy.items():
        index[normalized(row["title"])].add(target)
        for part in re.split(r"[،؛]", row["scope"]):
            part = part.strip()
            if re.fullmatch(r"[A-Za-z][A-Za-z0-9 .&+()/#@-]{2,70}", part):
                phrase = normalized(part)
                if phrase:
                    index[phrase].add(target)
    return index


def evidence_fields(row):
    """Match only actual names/definitions/relationships, never URLs or field keys."""
    if row.get("name"):
        yield "name", row["name"]
    raw = row["raw"]
    def walk(value, field):
        if isinstance(value, str) and value.strip():
            yield field, value
        elif isinstance(value, list):
            for item in value:
                yield from walk(item, field)
        elif isinstance(value, dict):
            for k, v in value.items():
                if k not in {"id", "uri", "url", "href"}:
                    yield from walk(v, field + "." + k)
    for key in ("description", "short_description", "full_name", "aliases", "def", "synonym",
                "definitions", "category", "section", "chapter", "keywords"):
        if key in raw:
            yield from walk(raw[key], "source." + key)
    for key in ("ancestors", "parents", "parent", "family", "variation", "family_slug", "domain_slug",
                "problem", "domains", "domain", "category", "source_tasks", "export_context"):
        if key in row["context"]:
            yield from walk(row["context"][key], "context." + key)


def screen_record(row, index, max_words):
    if not row.get("name"):
        return {"status": "identity_missing", "candidates": [], "semantic_verified": False}
    branches = KIND_BRANCHES.get(row["kind"], set(BRANCHES))
    found = {}
    for field, value in evidence_fields(row):
        text = normalized(value)
        words = text.split()
        if not words:
            continue
        for start in range(len(words)):
            for size in range(1, min(max_words, len(words)-start)+1):
                phrase = " ".join(words[start:start+size])
                targets = index.get(phrase)
                if not targets:
                    continue
                rank = 3 if field == "name" and phrase == text else 2 if field == "name" else 1
                for target in targets:
                    if target[:4] not in branches:
                        continue
                    evidence = {"field": field, "source_text": value, "matched_phrase": phrase, "rank": rank}
                    old = found.get(target)
                    if old is None or (rank, len(phrase)) > (old["rank"], len(old["matched_phrase"])):
                        found[target] = evidence
    if row["kind"] == "benchmark" and "KB06-12" not in found:
        # Source API explicitly identifies it as a benchmark. This is a
        # structural candidate, not an assessment of benchmark quality.
        found["KB06-12"] = {"field": "source_type", "source_text": "benchmark",
                           "matched_phrase": "benchmark", "rank": 0}
    candidates = [{"target": t, **v} for t, v in sorted(found.items(),
                 key=lambda x: (-x[1]["rank"], -len(x[1]["matched_phrase"]), x[0]))]
    status = "no_candidate" if not candidates else "single_candidate" if len(candidates) == 1 else "multiple_candidates"
    return {"status": status, "candidates": candidates, "semantic_verified": False}


def screen_all(rows, taxonomy):
    index = build_screen_index(taxonomy)
    max_words = max(map(lambda x: len(x.split()), index), default=1)
    return [{"record": r, "decision": screen_record(r, index, max_words)} for r in rows]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=ROOT / ".atls-audit")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        self_test()
        return 0
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    taxonomy = read_taxonomy(ROOT / "README.md")
    save_json(out / "taxonomy.json", taxonomy)
    fetch = Fetch(out)
    sources, rows_by_source = {}, {}

    def run(name, fn):
        print(f"Extracting {name}", flush=True)
        cached_path = out / "sources" / (name + ".jsonl")
        meta_path = out / "sources" / (name + ".json")
        try:
            if cached_path.exists() and meta_path.exists():
                meta = json.loads(meta_path.read_text(encoding="utf-8"))
                if meta.get("complete") and meta.get("records_sha256") == sha(cached_path.read_bytes()):
                    rows = load_lines(cached_path)
                else:
                    rows, meta = fn()
            else:
                rows, meta = fn()
            if len({r["id"] for r in rows}) != len(rows) or not rows:
                meta["complete"] = False
                meta["error"] = "Empty or duplicate normalized identities"
            save_lines(cached_path, rows)
            meta["records_sha256"] = sha(cached_path.read_bytes())
            meta["records"] = len(rows)
            meta["source"] = name
            save_json(meta_path, meta)
        except Exception as e:
            # Preserve raw responses, do not report a failed source as zero coverage.
            rows, meta = [], {"complete": False, "error": str(e), "source": name, "records": 0}
            save_json(meta_path, meta)
        rows_by_source[name], sources[name] = rows, meta
        print(f"{name}: {len(rows)} records; complete={meta.get('complete')}", flush=True)
        if meta.get("error"):
            print(f"{name}: {meta['error']}", file=sys.stderr, flush=True)

    run("cso", lambda: extract_cso(fetch))
    aw_result = None
    def aw_part(index):
        nonlocal aw_result
        if aw_result is None:
            aw_result = extract_algorithm_wiki(fetch, out)
        return aw_result[index]
    run("algorithm_wiki_problems", lambda: aw_part(0))
    run("algorithm_wiki_algorithms", lambda: aw_part(1))
    run("pwc_tasks", lambda: extract_pwc(fetch, "tasks/", "pwc_tasks", "task"))
    run("pwc_methods", lambda: extract_pwc(fetch, "methods/", "pwc_methods", "method"))
    run("pwc_benchmarks", lambda: extract_pwc(fetch, "datasets/", "pwc_benchmarks", "benchmark"))
    run("pwc_frameworks", lambda: extract_pwc_frameworks(fetch))
    if sources["pwc_tasks"]["complete"] and sources["pwc_benchmarks"]["complete"]:
        try:
            context_file = out / "pwc-benchmark-context.json"
            enriched_file = out / "pwc-benchmarks-enriched.jsonl"
            input_hash = sha(js([sources["pwc_tasks"]["records_sha256"], sources["pwc_benchmarks"]["records_sha256"]]).encode())
            if context_file.exists() and enriched_file.exists():
                cm = json.loads(context_file.read_text(encoding="utf-8"))
            else:
                cm = {}
            if cm.get("complete") and cm.get("input_hash") == input_hash and cm.get("records_sha256") == sha(enriched_file.read_bytes()):
                rows_by_source["pwc_benchmarks"] = load_lines(enriched_file)
            else:
                cm = enrich_benchmarks(fetch, rows_by_source["pwc_tasks"], rows_by_source["pwc_benchmarks"])
                save_lines(enriched_file, rows_by_source["pwc_benchmarks"])
                cm.update({"input_hash": input_hash, "records_sha256": sha(enriched_file.read_bytes())})
                save_json(context_file, cm)
            sources["pwc_benchmarks"]["task_context"] = cm
        except Exception as e:
            sources["pwc_benchmarks"]["task_context"] = {"complete": False, "error": str(e)}
    else:
        sources["pwc_benchmarks"]["task_context"] = {"complete": False, "error": "Dependent catalog incomplete"}
    run("ito_tasks", lambda: extract_ito(fetch, "ito_tasks", "task", 1565))
    run("ito_metrics", lambda: extract_ito(fetch, "ito_metrics", "metric", 2011))
    run("aio", lambda: extract_aio(fetch))
    run("pwc_previous_tasks", lambda: extract_prior_pwc(fetch))
    run("agent_patterns", lambda: extract_patterns(fetch))
    run("ml_patterns", lambda: extract_ml_patterns(fetch))
    run("ai_engineering", lambda: extract_aie(fetch))
    rows = [r for v in rows_by_source.values() for r in v]
    if len({r["id"] for r in rows}) != len(rows):
        raise ValueError("Global normalized ID collision")
    save_lines(out / "records.jsonl", rows)
    save_json(out / "sources.json", sources)
    extracted_complete = all(x.get("complete") for x in sources.values())
    context_complete = sources["pwc_benchmarks"]["task_context"].get("complete", False)
    merged = screen_all(rows, taxonomy)
    save_lines(out / "mapping.jsonl", merged)
    unresolved = [m for m in merged if m["decision"]["status"] != "single_candidate"]
    save_lines(out / "unresolved.jsonl", unresolved)
    no_candidate = [m for m in merged if m["decision"]["status"] == "no_candidate"]
    save_lines(out / "no-candidate.jsonl", no_candidate)
    by_source = collections.defaultdict(collections.Counter)
    coverage = dict.fromkeys(taxonomy, 0)
    for m in merged:
        d = m["decision"]
        by_source[m["record"]["source"]][d["status"]] += 1
        for candidate in d["candidates"]:
            coverage[candidate["target"]] += 1
    status = collections.Counter(m["decision"]["status"] for m in merged)
    # A missing lexical candidate is not proof of a structural gap.
    # No record is treated as semantically verified by this script.
    complete = extracted_complete and context_complete and len(merged) == len(rows) and bool(rows)
    report = {"generated_at": now(), "taxonomy_families": len(taxonomy), "records": len(rows),
              "source_extraction_complete": extracted_complete, "benchmark_context_complete": context_complete,
              "screening_complete": len(merged) == len(rows) and bool(rows),
              "all_records_processed": complete, "semantic_review_complete": False,
              "scientific_coverage_confirmed": False, "status_counts": dict(status),
              "sources": sources, "source_status_counts": {k: dict(v) for k, v in by_source.items()},
              "family_candidate_counts": coverage, "semantic_review_pending": len(rows),
              "note": "Deterministic source-type and lexical screening only. All candidates require semantic review. "
                      "No-candidate records are not confirmed gaps. No automatic taxonomy change. "
                      "Prior snapshots retained. Live paginated catalogs are not transactional snapshots."}
    save_json(out / "report.json", report)
    lines = ["# ATLS stage-one audit", "", f"Records: {len(rows)}; families: {len(taxonomy)}",
             f"Extraction complete: {extracted_complete}; benchmark context complete: {context_complete}",
             f"All available records screened: {report['screening_complete']}; semantic review complete: False", "",
             "| Source | Extracted records | Source complete | Single candidate | Multiple candidates | No candidate | Missing identity |",
             "|---|---:|---|---:|---:|---:|---:|"]
    for name, info in sources.items():
        count = by_source[name]
        lines.append(f"| {name} | {info.get('records',0)} | {info.get('complete')} | {count['single_candidate']} | {count['multiple_candidates']} | {count['no_candidate']} | {count['identity_missing']} |")
    lines += ["", "See report.json, mapping.jsonl, unresolved.jsonl and no-candidate.jsonl.",
              "The proposed matches require semantic review; this report does not modify README.md."]
    atomic(out / "report.md", ("\n".join(lines) + "\n").encode())
    # A single portable evidence bundle; keep raw downloads and checkpoints
    # locally for resumability. No API credentials or virtual environment.
    bundle = out / "audit-results.tar.gz"
    tmp_bundle = out / "audit-results.tar.gz.tmp"
    with tarfile.open(tmp_bundle, "w:gz") as archive:
        for name in ("report.md", "report.json", "sources.json", "taxonomy.json",
                     "records.jsonl", "mapping.jsonl", "unresolved.jsonl", "no-candidate.jsonl"):
            archive.add(out / name, arcname=name)
        for manifest in sorted((out / "raw").glob("*.json")):
            archive.add(manifest, arcname="raw-manifests/" + manifest.name)
        for evidence in sorted((out / "algorithm-wiki").glob("*")):
            if evidence.is_file():
                archive.add(evidence, arcname="algorithm-wiki/" + evidence.name)
    tmp_bundle.replace(bundle)
    print(js({"out": str(out), "bundle": str(bundle), "all_records_processed": complete, "records": len(rows), "status_counts": dict(status)}), flush=True)
    return 0 if complete else 2


def self_test():
    import tempfile
    taxonomy = read_taxonomy(ROOT / "README.md")
    assert set(k[:4] for k in taxonomy) == set(BRANCHES)
    r = walk_ito({"name": "root", "children": [{"name": "Sorting"}, {"name": "Sorting"}]}, "fixture", "task", "fixture")
    assert len(r) == 2 and r[0]["id"] != r[1]["id"]
    class Mock:
        def __init__(self, pages):
            self.pages = pages
        def json(self, url):
            q = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)
            return self.pages[int(q["page"][0])]
    pages = {1: {"count": 2, "results": [{"id": 1}], "next_page": 2},
             2: {"count": 2, "results": [{"id": 2}], "next_page": None}}
    assert len(paged(Mock(pages), "methods/")[0]) == 2
    for broken in ({**pages, 2: {"count": 3, "results": [{"id": 2}], "next_page": None}},
                   {**pages, 2: {"count": 2, "results": [{"id": 1}], "next_page": None}}):
        try:
            paged(Mock(broken), "methods/")
        except ValueError:
            pass
        else:
            raise AssertionError("Incomplete/duplicate pagination accepted")
    index = build_screen_index(taxonomy)
    limit = max(len(k.split()) for k in index)
    algo = record("fixture", "1", "algorithm", "Sorting", "fixture", {"Name": "Sorting"})
    decision = screen_record(algo, index, limit)
    assert any(x["target"] == "KB03-01" for x in decision["candidates"])
    assert all(x["target"].startswith("KB03-") for x in decision["candidates"])
    assert not decision["semantic_verified"]
    assert screen_record({**algo, "name": None}, index, limit)["status"] == "identity_missing"
    unknown = {**algo, "name": "zzqxyv", "raw": {}}
    assert screen_record(unknown, index, limit)["status"] == "no_candidate"
    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / "fixture.csv"
        p.write_text("Algorithm Name,Algo ID,Family Name,Variation,Year\nSame,1,Sorting,Comparison,1990\nSame,2,Sorting,Comparison,1990\n,3,Sorting,Comparison,2018\n", encoding="utf-8")
        parsed = parse_aw_algorithms(p)
        assert len(parsed) == 3 and parsed[0]["id"] != parsed[1]["id"]
        assert parsed[2]["name"] is None and parsed[2]["identity_status"] == "missing_source_name"
        assert parsed[2]["raw"]["Algorithm Name"] == ""
        assert parsed[0]["context"]["family"] == "Sorting"
        assert parsed[1]["context"]["source_algorithm_id"] == "2"
        extra = table_rows(["name", "name", ""], [["a", "b", "c", "d"]])[0]
        assert list(extra.values()) == ["a", "b", "c", ["d"]]
    first = {"name": "Alpha", "href": AW + "/a", "algorithm_count": 1}
    second = {"name": "Beta", "href": AW + "/b", "algorithm_count": 2}
    anonymous = {"name": None, "href": None, "algorithm_count": 0, "text": "0 Algorithms",
                 "identity_status": "missing_source_name", "extraction_method": "unnamed_peer_card",
                 "source_page": AW + "/variations", "card_html": "<div><p>0 Algorithms</p></div>"}
    prior = [first, second]
    assert reconcile_aw_variations(prior, [second, anonymous, first], 3, 3) == prior + [anonymous]
    assert reconcile_aw_variations(prior, [first, second], 3, 3) is None
    assert reconcile_aw_variations(prior, [first, second, {**anonymous, "card_html": ""}], 3, 3) is None
    assert reconcile_aw_variations(prior, [first, second, {**anonymous, "algorithm_count": 1}], 3, 3) is None
    assert reconcile_aw_variations(prior, [first, first, anonymous], 3, 3) is None
    assert reconcile_aw_variations(prior, [first, {**second, "algorithm_count": 1}, anonymous], 3, 2) is None
    print("ATLS offline self-test: PASS (taxonomy, source identities, pagination, missing names, variation reconciliation, deterministic screening)")


if __name__ == "__main__":
    sys.exit(main())
