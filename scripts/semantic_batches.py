#!/usr/bin/env python3
"""ATLS stage-one review packets; no model, network, or new extraction."""
import argparse
import collections
import hashlib
import json
from pathlib import Path
import re
import tarfile

ROOT = Path(__file__).resolve().parents[1]
STATES = {"covered", "scope_extended", "new_family", "out_of_scope",
          "insufficient_evidence", "needs_review"}
SETTLED = {"covered", "scope_extended", "new_family", "out_of_scope"}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def dump(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def digest(data):
    return hashlib.sha256(data).hexdigest()


def write_json(path, obj):
    path.write_text(json.dumps(obj, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def lines(path):
    if path.exists():
        with path.open(encoding="utf-8") as f:
            yield from (json.loads(line) for line in f if line.strip())


def load_archive(path):
    with tarfile.open(path, "r:gz") as tar:
        report = json.load(tar.extractfile("report.json"))
        taxonomy = json.load(tar.extractfile("taxonomy.json"))
        rows = [json.loads(line) for line in tar.extractfile("records.jsonl")]
    records = {r["id"]: r for r in rows}
    require(len(records) == len(rows) == report["records"], "Archive record count/IDs do not reconcile")
    require(len(taxonomy) == report["taxonomy_families"], "Archive taxonomy count does not reconcile")
    return records, {k: {"title": v["title"], "scope": v["scope"]} for k, v in taxonomy.items()}, report


def prior_reviews(path, records):
    result = {}
    section = None
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.startswith("## "):
            section = "pwc_tasks" if "PWC" in line else "ito_tasks" if "ITO" in line else None
        if not section or not re.match(r"^\| \d", line):
            continue
        cells = [x.strip() for x in line.strip("|").split("|")]
        require(len(cells) == (5 if section == "pwc_tasks" else 4), "Unexpected prior-review row")
        for suffix in cells[0].split(","):
            rid = section + ":" + suffix.strip()
            require(rid in records and rid not in result, "Unknown/repeated prior review: " + rid)
            require(records[rid]["name"] == cells[1], "Prior review name differs: " + rid)
            result[rid] = {"destination_as_recorded": cells[2], "reason": cells[-1],
                           "source_quote_as_recorded": cells[3] if section == "pwc_tasks" else None}
    return result


def groups(records):
    parent = {rid: rid for rid in records}
    links = []

    def root(rid):
        while parent[rid] != rid:
            parent[rid] = parent[parent[rid]]
            rid = parent[rid]
        return rid

    def join(a, b, basis, evidence):
        x, y = root(a), root(b)
        if x != y:
            parent[max(x, y)] = min(x, y)
            links.append((a, b, basis, evidence))

    slugs = collections.defaultdict(list)
    identical = {}
    for rid, row in records.items():
        source, raw = row["source"], row["raw"]
        if source == "cso":
            for relation in ("preferentialEquivalent", "relatedEquivalent"):
                for peer in raw.get("relations", {}).get(relation, []):
                    other = "cso:" + peer["id"]
                    if other in records:
                        join(rid, other, relation, peer["id"])
        if source in {"pwc_tasks", "pwc_previous_tasks"} and raw.get("slug"):
            slugs[raw["slug"]].append(rid)
        # A name alone (or the same ancestor) is not evidence of equivalence.
        duplicate = row.get("name") and (source == "algorithm_wiki_algorithms" or
                    (source in {"ito_tasks", "ito_metrics"} and (raw.get("description") or raw.get("comment"))))
        if duplicate:
            key = (source, row["kind"], dump(raw))
            if key in identical:
                join(identical[key], rid, "identical_source_payload", digest(key[2].encode()))
            else:
                identical[key] = rid
    for slug, ids in slugs.items():
        if len(ids) == 2 and {records[i]["source"] for i in ids} == {"pwc_tasks", "pwc_previous_tasks"}:
            join(ids[0], ids[1], "same_pwc_slug", slug)
    members = collections.defaultdict(list)
    proof = collections.defaultdict(list)
    for rid in records:
        members[root(rid)].append(rid)
    for a, b, basis, evidence in links:
        proof[root(a)].append([a, b, basis, evidence])
    def sort_key(key):
        row = records[key]
        category = row["context"].get("category") or row["raw"].get("category") or ""
        return row["source"], dump(category), key
    for i, key in enumerate(sorted(members, key=sort_key), 1):
        yield f"G{i:05d}", members[key], proof[key]


# Display only source evidence relevant to stage one; the immutable archive retains
# every original field. No paraphrases or invented definitions are generated.
RAW_FIELDS = set("description short_description comment def definitions labels sameAs synonym is_a relationship has_input has_output hasExactSynonym hasNarrowSynonym full_name aliases category collection_name collection_description collection_parent source_title source_url chapter section entry index_entry slug allowed_metrics modalities task_count variant_type when_to_use docs_url repository parent_id".split())


def evidence_view(row, prior, common_urls):
    raw = row["raw"]
    if row["source"].startswith("algorithm_wiki_"):
        fields = {k: v for k, v in raw.items() if k != "card_html" and v not in (None, "", [], {})}
    else:
        fields = {k: v for k, v in raw.items() if k in RAW_FIELDS and v not in (None, "", [], {})}
    context = {k: v for k, v in row["context"].items()
               if k not in {"occurrence_path", "preferentialEquivalent", "relatedEquivalent", "definitions"}
               and v not in (None, "", [], {})}
    # Omit repeated display/provenance values, not source records. Exact URLs
    # shared by an entire source are stored in manifest.common_source_urls.
    if fields.get("labels") == [row["name"]]:
        fields.pop("labels")
    if fields.get("full_name") == row["name"]:
        fields.pop("full_name", None)
    if fields.get("description") and fields.get("index_entry"):
        fields.pop("index_entry")
    if context.get("category") == fields.get("category"):
        fields.pop("category", None)
    view = {"id": row["id"], "name": row["name"], "kind": row["kind"]}
    if row["source"] not in common_urls and row["id"] != "cso:" + row["url"]:
        view["url"] = row["url"]
    if fields:
        view["raw"] = fields
    if context:
        view["context"] = context
    if row.get("identity_status"):
        view["identity_status"] = row["identity_status"]
    if row["id"] in prior:
        view["prior_review"] = prior[row["id"]]
    return view


def prepare(args, records, taxonomy, report):
    out = args.out
    require(not out.exists(), "Packet directory already exists; use apply, never regenerate over progress")
    prior = prior_reviews(args.prior, records)
    urls = collections.defaultdict(set)
    for row in records.values():
        urls[row["source"]].add(row["url"])
    common_urls = {source: next(iter(values)) for source, values in urls.items() if len(values) == 1}
    packets, packet, size = [], [], 0
    group_count = 0
    for gid, ids, links in groups(records):
        obj = {"group": gid, "members": [evidence_view(records[rid], prior, common_urls) for rid in ids]}
        if links:
            # Links use indices into members, so all source record IDs remain intact.
            positions = {rid: i for i, rid in enumerate(ids)}
            obj["links"] = [[positions[a], positions[b], basis, e] for a, b, basis, e in links]
        line = dump(obj) + "\n"
        n = len(line.encode("utf-8"))
        require(n <= args.max_bytes, "One source group exceeds packet budget: " + gid)
        if packet and (len(packet) >= args.max_groups or size + n > args.max_bytes):
            packets.append(packet)
            packet, size = [], 0
        packet.append(line)
        size += n
        group_count += 1
    if packet:
        packets.append(packet)
    (out / "packets").mkdir(parents=True)
    for name in ("decisions", "rules", "applied"):
        (out / name).mkdir()
    hashes = {}
    for i, packet in enumerate(packets, 1):
        name = f"{i:04d}.jsonl"
        data = "".join(packet).encode("utf-8")
        (out / "packets" / name).write_bytes(data)
        hashes[name] = digest(data)
    manifest = {"archive_sha256": digest(args.archive.read_bytes()), "records": len(records),
                "source_extraction_complete": report["source_extraction_complete"],
                "groups": group_count, "prior_reviews_preserved": len(prior),
                "max_groups": args.max_groups, "max_utf8_bytes": args.max_bytes,
                "common_source_urls": common_urls, "packets": hashes}
    write_json(out / "manifest.json", manifest)
    write_json(out / "taxonomy.json", taxonomy)
    apply(args, records, taxonomy)


def field(row, path):
    value = row
    for key in path.split("."):
        value = value[int(key)] if isinstance(value, list) else value[key]
    return value


def evidence_valid(item, records):
    try:
        value = field(records[item["id"]], item["field"])
        if "quote" in item:
            return isinstance(value, str) and isinstance(item["quote"], str) and bool(item["quote"].strip()) and item["quote"] in value
        return "value" in item and value == item["value"]
    except (KeyError, IndexError, TypeError, ValueError):
        return False


def validate(decision, records, taxonomy, original, label):
    status = decision.get("status")
    targets = decision.get("targets")
    require(status in STATES and isinstance(targets, list) and all(t in taxonomy for t in targets), label + ": invalid status/targets")
    require(len(targets) == len(set(targets)), label + ": duplicate targets")
    require(bool(targets) == (status in {"covered", "scope_extended", "new_family"}), label + ": targets incompatible with status")
    if status == "scope_extended":
        require(any(t in original and taxonomy[t]["scope"] != original[t]["scope"] for t in targets), label + ": no changed scope")
    if status == "new_family":
        require(any(t not in original for t in targets), label + ": no new family")
    require(isinstance(decision.get("reason"), str) and bool(decision["reason"].strip()), label + ": missing reason")
    evidence = decision.get("evidence")
    require(isinstance(evidence, list) and bool(evidence) and all(evidence_valid(e, records) for e in evidence), label + ": invalid source evidence")


def cohort(records, where):
    return sorted((r for r in records.values() if matches(r, where)), key=lambda r: r["id"])


def cohort_sha(rows):
    return digest(dump(rows).encode("utf-8"))


def witness(row, path, where):
    if "*" in path:
        prefix = path.split(".*", 1)[0]
        for i in range(len(field(row, prefix))):
            concrete = path.replace("*", str(i), 1)
            if field(row, concrete) == where[path]:
                path = concrete
                break
        else:
            raise ValueError("Missing structural witness: " + path)
    return {"id": row["id"], "field": path, "value": field(row, path)}


def install_reviewed_rules(out, records):
    """Materialize only the reviewed, fingerprint-locked initial rule set."""
    path = out / "reviewed-rules.json"
    if not path.exists():
        return
    seed = json.loads(path.read_text(encoding="utf-8"))
    rules, fingerprints, ids = [], [], set()
    for spec in seed["rules"]:
        where = spec["where"]
        rows = cohort(records, where)
        require(bool(rows), "Reviewed rule has no matching records: " + dump(where))
        sha256 = cohort_sha(rows)
        fingerprints.append([where, spec["targets"], len(rows), sha256])
        ids.update(r["id"] for r in rows)
        rules.append({"where": where, "status": "covered", "targets": spec["targets"],
                      "reason": spec["reason"], "reviewer_confirmed": True,
                      "evidence": [witness(rows[0], spec["evidence_field"], where)],
                      "reviewed_match_count": len(rows), "reviewed_match_sha256": sha256})
    require(len(rules) == seed["expected_rule_count"] and len(ids) == seed["expected_unique_records"]
            and digest(dump(fingerprints).encode("utf-8")) == seed["expected_cohort_digest"],
            "Reviewed source cohorts differ; no initial rule installed")
    target = out / "rules" / "initial.jsonl"
    target.parent.mkdir(exist_ok=True)
    content = "".join(dump(rule) + "\n" for rule in rules)
    if target.exists():
        require(target.read_text(encoding="utf-8") == content, "Initial rule ledger changed")
    else:
        target.write_text(content, encoding="utf-8")


def candidate_predicates(row):
    """Propose review cohorts, never infer a semantic destination."""
    if not row.get("name"):
        return []
    source, raw, ctx = row["source"], row["raw"], row["context"]
    fields = []
    if source == "cso":
        fields += [{"context.parents.*.id": p["id"]} for p in ctx.get("parents", [])]
    elif source in {"ito_tasks", "ito_metrics"}:
        ancestors = ctx.get("ancestors", [])
        fields += [{"context.ancestors.*": a} for a in ancestors[1:]]
        fields += [{f"context.ancestors.{i}": ancestors[i] for i in range(1, end + 1)}
                   for end in range(1, len(ancestors))]
    elif source == "aio":
        fields += [{"raw.subset.*": a} for a in raw.get("subset", [])]
        fields += [{"context.parents.*.id": p["id"]} for p in ctx.get("parents", [])]
    elif source == "algorithm_wiki_problems" and ctx.get("family_slug"):
        fields.append({"context.family_slug": ctx["family_slug"]})
    elif source in {"agent_patterns", "ml_patterns", "pwc_frameworks"} and ctx.get("category"):
        fields.append({"context.category": ctx["category"]})
        if source == "pwc_frameworks" and ctx.get("domain"):
            fields.append({"context.category": ctx["category"], "context.domain": ctx["domain"]})
    elif source == "ai_engineering" and raw.get("chapter"):
        fields.append({"raw.chapter": raw["chapter"]})
        if raw.get("section"):
            fields.append({"raw.chapter": raw["chapter"], "raw.section": raw["section"]})
    elif source == "pwc_tasks" and raw.get("parent_id"):
        fields.append({"raw.parent_id": raw["parent_id"]})
    elif source == "pwc_methods" and raw.get("collection_name"):
        fields.append({"raw.collection_name": raw["collection_name"]})
    return [{"source": source, **f} for f in fields]


def next_review(args, records, manifest, decisions, derived, prior_ids, rules):
    """One current work view, not a second archive or hundreds of new packets."""
    out = args.out
    pending = set(records) - decisions.keys() - derived.keys()
    eligible = pending - prior_ids  # prior assessments remain separate from rule propagation
    origin, prior, groups_in_order = {}, {}, []
    for name in manifest["packets"]:
        for group in lines(out / "packets" / name):
            groups_in_order.append((name, group))
            for m in group["members"]:
                origin[m["id"]] = [name, group["group"]]
                if "prior_review" in m:
                    prior[m["id"]] = m["prior_review"]

    def recorded_state(rid):
        d = decisions.get(rid) or (derived[rid][1] if rid in derived else None)
        return [d["status"], d["targets"]] if d else (["prior_review", prior[rid]] if rid in prior else None)

    rejected = set()
    for path in sorted((out / "rejected-rules").glob("*.jsonl")):
        for rejection in lines(path):
            where = rejection["where"]
            require(isinstance(rejection.get("reason"), str) and rejection["reason"].strip(), "Missing rejection reason")
            rows = cohort(records, where)
            require(bool(rows) and cohort_sha(rows) == rejection["reviewed_match_sha256"], "Rejected cohort changed")
            rejected.add(frozenset(r["id"] for r in rows))
    accepted = {frozenset(ids) for _, _, ids in rules}
    buckets = collections.defaultdict(set)
    for row in records.values():
        for where in candidate_predicates(row):
            buckets[dump(where)].add(row["id"])
    # ITO top-level task branches are heterogeneous domains, not single
    # problem families. Review their narrower source subtrees instead.
    ito_roots = {r["context"]["ancestors"][1] for r in records.values()
                 if r["source"] == "ito_tasks" and len(r["context"]["ancestors"]) > 1}
    candidates, seen, potentially_grouped = [], set(), set()
    for key, ids in sorted(buckets.items()):
        group_ids = frozenset(ids)
        n = len(group_ids & eligible)
        where = json.loads(key)
        if where["source"] == "ito_metrics" and "Undetermined" in where.values():
            continue  # explicit unknown measure family, not a rule candidate
        if where["source"] == "ito_tasks" and (where.get("context.ancestors.*") in ito_roots
                or (len(where) == 2 and "context.ancestors.1" in where)):
            continue
        # A rule review should save more work than a small direct decision.
        if n < 8 or group_ids in accepted or group_ids in rejected or group_ids in seen:
            continue
        seen.add(group_ids)
        potentially_grouped.update(group_ids & eligible)
        candidates.append((n, key, group_ids))
    # Specific, typed source families precede CSO's looser topical links.
    rank = {"ito_metrics": 0, "algorithm_wiki_problems": 0, "aio": 0,
            "ito_tasks": 1, "pwc_tasks": 1, "pwc_frameworks": 1,
            "agent_patterns": 1, "ml_patterns": 1, "ai_engineering": 1}
    candidates.sort(key=lambda c: (rank.get(json.loads(c[1])["source"], 2), -c[0], len(c[2]), c[1]))
    view, chosen, size, oversized = [], set(), 0, 0
    for n, key, ids in candidates:
        new = (ids & eligible) - chosen
        if len(new) < 8 or (ids & chosen):
            continue
        where = json.loads(key)
        rows = [records[rid] for rid in sorted(ids)]
        # The candidate is never a decision; its exact full membership is
        # fingerprinted and checked again before an accepted rule can apply.
        require(all(matches(r, where) for r in rows), "Invalid source cohort index")
        details = []
        for r in rows:
            raw = r["raw"]
            evidence = {"raw." + k: raw[k] for k in ("description", "def", "comment", "entry")
                        if raw.get(k)}
            details.append([r["id"], r["name"], r["kind"], origin[r["id"]], recorded_state(r["id"]), evidence])
        path = next(k for k in where if k != "source")
        item = {"where": where, "reviewed_match_count": len(rows),
                "reviewed_match_sha256": cohort_sha(rows), "pending_count": n,
                "witness": witness(rows[0], path, where),
                "member_fields": ["id", "name", "kind", "origin_packet_and_group", "prior_or_recorded_state", "source_evidence"],
                "members": details}
        line = dump(item) + "\n"
        length = len(line.encode("utf-8"))
        # Never throw away definitions merely to fit a broad cohort. Prefer
        # narrower, fully evidenced cohorts and combine several in a view.
        if length > min(args.max_bytes, 16000):
            oversized += 1
            continue
        if size + length > args.max_bytes or len(view) >= args.max_groups:
            continue
        require({r["id"] for r in cohort(records, where)} == ids, "Incomplete candidate cohort")
        view.append(line)
        chosen.update(ids & eligible)
        size += length
    mode = "rules" if view else "records"
    if not view:
        for name, group in groups_in_order:
            members = [m for m in group["members"] if m["id"] in pending]
            if not members:
                continue
            item = {"origin_packet": name, "group": group["group"], "members": members,
                    "ids": [m["id"] for m in members]}
            if group.get("links"):
                all_members = group["members"]
                item["source_links"] = [[all_members[a]["id"], all_members[b]["id"], basis, e]
                                         for a, b, basis, e in group["links"]]
                item["recorded_peers"] = [[m["id"], recorded_state(m["id"])] for m in all_members if m["id"] not in pending]
            line = dump(item) + "\n"
            length = len(line.encode("utf-8"))
            if view and (size + length > args.max_bytes or len(view) >= args.max_groups):
                break
            require(length <= args.max_bytes, "Residual group exceeds view budget: " + group["group"])
            view.append(line)
            chosen.update(item["ids"])
            size += length
    data = "".join(view).encode("utf-8")
    (out / "next-view.jsonl").write_bytes(data)
    return {"review_mode": mode if view else "complete", "next_view": "next-view.jsonl" if view else None,
            "view_id": digest(data)[:16] if view else None, "view_records": len(chosen),
            "view_units": len(view), "view_utf8_bytes": len(data),
            "candidate_cohorts": len(candidates), "candidate_records_not_yet_settled": len(potentially_grouped),
            "oversized_candidate_cohorts": oversized, "rule_count": len(rules)}


def apply(args, records, original):
    out = args.out
    manifest = json.loads((out / "manifest.json").read_text(encoding="utf-8"))
    require(manifest["archive_sha256"] == digest(args.archive.read_bytes()), "Wrong source archive")
    taxonomy = json.loads((out / "taxonomy.json").read_text(encoding="utf-8"))
    if args.readme.exists():
        current = {}
        for line in args.readme.read_text(encoding="utf-8").splitlines():
            m = re.fullmatch(r"\| (KB0[1-6]-\d+) \| (.*?) \| (.*?) \| (.*?) \|", line)
            if m:
                current[m[1]] = {"title": m[2], "scope": m[4]}
        require(current == taxonomy, "Shared taxonomy and README must agree")
    (out / "applied").mkdir(exist_ok=True)
    all_ids, all_groups, prior_ids = set(), set(), set()
    packet_ids, decisions, rules = {}, {}, []
    require(all(p.name in manifest["packets"] for p in (out / "decisions").glob("*.jsonl")), "Unknown decision packet")
    for name, expected in manifest["packets"].items():
        path = out / "packets" / name
        require(digest(path.read_bytes()) == expected, "Packet changed: " + name)
        gmap = {}
        for group in lines(path):
            ids = [m["id"] for m in group["members"]]
            require(len(ids) == len(set(ids)) and not (set(ids) & all_ids) and set(ids) <= records.keys(), "Duplicate/unknown packet member")
            require(group["group"] not in all_groups, "Duplicate group ID")
            all_groups.add(group["group"])
            prior_ids.update(m["id"] for m in group["members"] if "prior_review" in m)
            gmap[group["group"]] = ids
            all_ids.update(ids)
        packet_ids[name] = [rid for ids in gmap.values() for rid in ids]
        for i, d in enumerate(lines(out / "decisions" / name), 1):
            label = f"decisions/{name}:{i}"
            require(d.get("group") in gmap, label + ": unknown group")
            group_ids = gmap[d["group"]]
            ids = d.get("ids", group_ids)
            require(isinstance(ids, list) and bool(ids) and len(ids) == len(set(ids)) and set(ids) <= set(group_ids), label + ": invalid member IDs")
            require(not (set(ids) & decisions.keys()), label + ": duplicate decision")
            validate(d, records, taxonomy, original, label)
            require(all(e["id"] in ids for e in d["evidence"]), label + ": evidence outside selected members")
            require(len(ids) == 1 or d.get("all_members_reviewed") is True, label + ": explicitly confirm shared coverage for every member")
            decisions.update({rid: d for rid in ids})
    require(all_ids == records.keys() and len(all_ids) == manifest["records"], "Packets do not partition the archive")
    require(len(all_groups) == manifest["groups"] and len(prior_ids) == manifest["prior_reviews_preserved"], "Group/prior-review count mismatch")
    install_reviewed_rules(out, records)
    for rule_path in sorted((out / "rules").glob("*.jsonl")):
        for i, rule in enumerate(lines(rule_path), 1):
            label = f"rules/{rule_path.name}:{i}"
            where = rule.get("where", {})
            require(isinstance(where, dict) and isinstance(where.get("source"), str) and len(where) >= 2, label + ": require source and structural condition")
            require(all(k in {"source", "kind"} or k.startswith(("raw.", "context.")) for k in where), label + ": invalid predicate")
            require(not any(k.split(".")[-1] in {"name", "description", "labels", "keywords", "slug"}
                            or k == "raw.id" for k in where), label + ": no label-only/text rules")
            validate(rule, records, taxonomy, original, label)
            require(rule["status"] in SETTLED, label + ": rules must be conclusive")
            require(all(matches(records[e["id"]], where) for e in rule["evidence"]), label + ": evidence does not satisfy predicate")
            require(rule.get("reviewer_confirmed") is True, label + ": rule is not reviewer-confirmed")
            members = cohort(records, where)
            require(rule.get("reviewed_match_count") == len(members) and bool(members)
                    and rule.get("reviewed_match_sha256") == cohort_sha(members), label + ": reviewed cohort mismatch")
            rules.append((label, rule, {r["id"] for r in members}))
    # Never overwrite manual decisions; conflicting rules remain unreviewed.
    derived, conflicts = {}, set()
    for rid, row in records.items():
        if rid in decisions or rid in prior_ids:
            continue
        found = [(label, r) for label, r, ids in rules if rid in ids]
        if not found:
            continue
        if len({(r["status"], tuple(sorted(r["targets"]))) for _, r in found}) != 1:
            conflicts.add(rid)
            continue
        label, rule = found[0]
        derived[rid] = (label, rule)
    counts = collections.Counter(d["status"] for d in decisions.values())
    counts.update(rule["status"] for _, rule in derived.values())
    next_packet = None
    for name, ids in packet_ids.items():
        by_rule = collections.defaultdict(list)
        for rid in ids:
            if rid in derived:
                by_rule[derived[rid][0]].append(rid)
            elif rid not in decisions and next_packet is None:
                next_packet = name
        path = out / "applied" / name
        if by_rule:
            path.write_text("".join(dump({"rule": label, "ids": ids}) + "\n" for label, ids in by_rule.items()), encoding="utf-8")
        elif path.exists():
            path.unlink()
    recorded = len(decisions) + len(derived)
    settled = sum(counts[s] for s in SETTLED)
    progress = {"records": len(records), "manual_decisions": len(decisions), "rule_applied_records": len(derived),
                "prior_reviews_preserved": manifest["prior_reviews_preserved"],
                "prior_reviews_not_transferred": len(prior_ids - decisions.keys()), "recorded": recorded,
                "settled": settled, "unreviewed": len(records) - recorded, "not_settled": len(records) - settled,
                "rule_conflicts": len(conflicts), "status_counts": dict(counts), "next_packet": next_packet,
                "semantic_review_complete": recorded == len(records),
                "scientific_coverage_confirmed": False}
    progress.update(next_review(args, records, manifest, decisions, derived, prior_ids, rules))
    write_json(out / "progress.json", progress)
    # Committed decisions and rule references are the compact ledger. The full
    # per-record expansion is local and reproducible; do not commit it again.
    ledger = args.ledger
    if ledger is not None:
        ledger.parent.mkdir(parents=True, exist_ok=True)
        with ledger.open("w", encoding="utf-8") as f:
            for rid in records:
                if rid in decisions:
                    d = decisions[rid]
                    result = {k: d[k] for k in ("group", "status", "targets", "reason", "evidence")}
                elif rid in derived:
                    label, d = derived[rid]
                    result = {k: d[k] for k in ("status", "targets", "reason", "evidence")}
                    result.update({"rule": label, "matched_fields": d["where"]})
                else:
                    result = {"status": "unreviewed", "rule_conflict": rid in conflicts,
                              "prior_review_preserved": rid in prior_ids}
                f.write(dump({"id": rid, **result}) + "\n")
    print(json.dumps({"packets": len(packet_ids), "groups": manifest["groups"], **progress}, ensure_ascii=False, indent=2))


def matches(row, where):
    # An unidentified concept must be reviewed independently, even if its
    # source family is known. Keep it out of all rule cohorts and evidence.
    if not row.get("name"):
        return False
    # A wildcard addresses members of a source list, never a text substring.
    def equals(value, keys, expected):
        if not keys:
            return value == expected
        key, *rest = keys
        if key == "*":
            return isinstance(value, list) and any(equals(v, rest, expected) for v in value)
        try:
            child = value[int(key)] if isinstance(value, list) else value[key]
        except (KeyError, IndexError, TypeError, ValueError):
            return False
        return equals(child, rest, expected)
    return all(equals(row, k.split("."), v) for k, v in where.items())


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("command", choices=("prepare", "apply"))
    p.add_argument("--archive", type=Path, default=ROOT / "docs/audit-results/audit-results.tar.gz")
    p.add_argument("--prior", type=Path, default=ROOT / "docs/audit-2026-12-05.md")
    p.add_argument("--readme", type=Path, default=ROOT / "README.md")
    p.add_argument("--out", type=Path, default=ROOT / "docs/semantic-audit")
    p.add_argument("--ledger", type=Path, default=ROOT / ".atls-audit/semantic-ledger.jsonl")
    p.add_argument("--max-groups", type=int, default=200)
    p.add_argument("--max-bytes", type=int, default=32000)
    args = p.parse_args()
    require(1 <= args.max_groups <= 200 and args.max_bytes > 0, "Invalid packet limits")
    records, taxonomy, report = load_archive(args.archive)
    if args.command == "prepare":
        prepare(args, records, taxonomy, report)
    else:
        apply(args, records, taxonomy)


if __name__ == "__main__":
    main()
