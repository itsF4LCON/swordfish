#!/usr/bin/env python3
"""
Reproducible head-to-head benchmark on Samsung CredData human-labeled ground truth.

Compares swordfish, gitleaks, betterleaks, trufflehog, and kingfisher in offline
directory-scan mode on the exact same unmodified source files extracted from
pinned commits listed in Samsung/CredData's snapshot.json + meta/*.csv.

Usage:
    python bench/creddata/run_creddata.py \
        --creddata <path-to-CredData> \
        --workdir <temp-workdir> \
        --swordfish <path-to-swordfish> \
        --gitleaks <path-to-gitleaks> \
        --betterleaks <path-to-betterleaks> \
        --trufflehog <path-to-trufflehog> \
        --kingfisher <path-to-kingfisher> \
        --out bench/creddata/RESULTS.md
"""

from __future__ import annotations

import argparse
import binascii
import csv
import hashlib
import json
import os
import pathlib
import subprocess
import sys
import time
from collections import Counter, defaultdict
from dataclasses import dataclass
from typing import Dict, List, Optional, Set, Tuple


@dataclass(frozen=True)
class LabelRow:
    repo_id: str
    relpath: str  # posix relative path inside corpus/<repo_id>/...
    line_start: int
    line_end: int
    gt: str  # 'T', 'F', 'X'
    category: str


@dataclass(frozen=True)
class Hit:
    relpath: str  # posix relative path inside corpus/: <repo_id>/<file_relpath>
    line_start: int
    line_end: int
    rule_id: str


def short_id_for(repo_hash: str) -> str:
    return f"{binascii.crc32(binascii.unhexlify(repo_hash)):08x}"


def select_cohort(
    creddata_dir: pathlib.Path,
    limit: int = 25,
    offset: int = 0,
    min_t: int = 15,
    max_t: int = 300,
    max_files: int = 250,
) -> List[Tuple[str, str, str]]:
    """Deterministic cohort: `limit` repos starting at `offset`, sorted alphabetically by URL."""
    snap = json.loads((creddata_dir / "snapshot.json").read_text(encoding="utf-8"))
    qualifying = []
    for repo_hash, url in sorted(snap.items(), key=lambda kv: kv[1].lower()):
        sid = short_id_for(repo_hash)
        csv_path = creddata_dir / "meta" / f"{sid}.csv"
        if not csv_path.exists():
            continue
        t = 0
        files: Set[str] = set()
        with csv_path.open(encoding="utf-8", newline="") as fh:
            for row in csv.DictReader(fh):
                files.add(row["FileID"])
                if row["GroundTruth"] == "T":
                    t += 1
        if min_t <= t <= max_t and len(files) <= max_files:
            qualifying.append((url, repo_hash, sid))
    return qualifying[offset : offset + limit]


def extract_repo_files(
    creddata_dir: pathlib.Path,
    workdir: pathlib.Path,
    url: str,
    repo_hash: str,
    sid: str,
) -> Tuple[Optional[str], List[LabelRow], int, int]:
    """
    Shallow-fetch pinned commit into a bare repo and extract ONLY the reviewed
    files referenced in meta/<sid>.csv at their exact original relative paths.
    Returns (skip_reason_or_None, labels, files_extracted, files_skipped_ntfs).
    """
    commit_sha = repo_hash[:40]
    csv_path = creddata_dir / "meta" / f"{sid}.csv"
    rows_by_fid: Dict[str, List[dict]] = defaultdict(list)
    with csv_path.open(encoding="utf-8", newline="") as fh:
        for row in csv.DictReader(fh):
            rows_by_fid[row["FileID"]].append(row)

    bare_dir = workdir / "bare" / sid
    corpus_repo_dir = workdir / "corpus" / sid
    meta_cache = workdir / "manifest" / f"{sid}.json"
    meta_cache.parent.mkdir(parents=True, exist_ok=True)

    if meta_cache.exists() and corpus_repo_dir.exists():
        cached = json.loads(meta_cache.read_text(encoding="utf-8"))
        labels = [LabelRow(**r) for r in cached["labels"]]
        return cached["skip_reason"], labels, cached["files_extracted"], cached["files_skipped"]

    if not bare_dir.exists():
        bare_dir.mkdir(parents=True, exist_ok=True)
        try:
            subprocess.run(["git", "init", "--bare", "-q"], cwd=bare_dir, check=True)
            subprocess.run(
                ["git", "fetch", "-q", "--depth", "1", url, commit_sha],
                cwd=bare_dir,
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                timeout=120,
            )
        except Exception as exc:
            reason = f"fetch failed ({type(exc).__name__})"
            meta_cache.write_text(
                json.dumps({"skip_reason": reason, "labels": [], "files_extracted": 0, "files_skipped": 0}),
                encoding="utf-8",
            )
            return reason, [], 0, 0

    ls = subprocess.run(
        ["git", "ls-tree", "-r", "--name-only", "-z", commit_sha],
        cwd=bare_dir,
        capture_output=True,
        check=True,
    )
    paths = [p.decode("utf-8", errors="surrogateescape") for p in ls.stdout.split(b"\x00") if p]

    labels: List[LabelRow] = []
    files_extracted = 0
    files_skipped = 0
    seen_fids: Set[str] = set()

    for rel in paths:
        if rel.endswith(".xml") or "/.git/" in rel:
            continue
        fid = hashlib.sha256(rel.encode("utf-8", errors="surrogateescape")).hexdigest()[:8]
        if fid not in rows_by_fid or fid in seen_fids:
            continue
        seen_fids.add(fid)

        dest = corpus_repo_dir / pathlib.PurePosixPath(rel)
        try:
            dest.parent.mkdir(parents=True, exist_ok=True)
            blob = subprocess.run(
                ["git", "cat-file", "blob", f"{commit_sha}:{rel}"],
                cwd=bare_dir,
                capture_output=True,
                check=True,
            ).stdout
            dest.write_bytes(blob)
        except OSError:
            files_skipped += 1
            continue

        files_extracted += 1
        full_rel = f"{sid}/{rel}"
        for row in rows_by_fid[fid]:
            labels.append(
                LabelRow(
                    repo_id=sid,
                    relpath=full_rel,
                    line_start=int(row["LineStart"]),
                    line_end=int(row["LineEnd"]),
                    gt=row["GroundTruth"],
                    category=row["Category"],
                )
            )

    meta_cache.write_text(
        json.dumps(
            {
                "skip_reason": None,
                "labels": [r.__dict__ for r in labels],
                "files_extracted": files_extracted,
                "files_skipped": files_skipped,
            }
        ),
        encoding="utf-8",
    )
    return None, labels, files_extracted, files_skipped


def norm_rel(raw_path: str, corpus_dir: pathlib.Path) -> Optional[str]:
    if not raw_path:
        return None
    p = raw_path.replace("\\", "/")
    if p.startswith("//?/"):
        p = p[4:]
    root = str(corpus_dir.resolve()).replace("\\", "/")
    if root.startswith("//?/"):
        root = root[4:]
    if p.lower().startswith(root.lower().rstrip("/") + "/"):
        return p[len(root.rstrip("/")) + 1 :]
    # Already relative to corpus_dir (e.g. swordfish --dir)
    if not (len(p) >= 2 and p[1] == ":") and not p.startswith("/"):
        return p.lstrip("./")
    # Fallback: try matching after /corpus/
    idx = p.lower().find("/corpus/")
    if idx != -1:
        return p[idx + len("/corpus/") :]
    return None


def run_swordfish(exe: pathlib.Path, corpus_dir: pathlib.Path) -> Tuple[List[Hit], float, str]:
    ver = subprocess.check_output([str(exe), "--version"], text=True).strip()
    t0 = time.perf_counter()
    res = subprocess.run(
        [str(exe), "scan", "--dir", "--no-config", "--format", "json", str(corpus_dir)],
        capture_output=True,
        text=True,
    )
    elapsed = time.perf_counter() - t0
    assert res.returncode in (0, 1), f"swordfish failed ({res.returncode}): {res.stderr}"
    data = json.loads(res.stdout)
    hits: List[Hit] = []
    for f in data.get("findings", []):
        rule_id = f.get("rule_id", "")
        for loc in f.get("locations", []):
            rel = norm_rel(loc.get("path") or "", corpus_dir)
            if rel:
                ln = int(loc.get("line", 0))
                hits.append(Hit(rel, ln, ln, rule_id))
    return hits, elapsed, ver


def run_gitleaks(exe: pathlib.Path, corpus_dir: pathlib.Path, out_file: pathlib.Path) -> Tuple[List[Hit], float, str]:
    ver = subprocess.check_output([str(exe), "version"], text=True).strip()
    if out_file.exists():
        out_file.unlink()
    t0 = time.perf_counter()
    res = subprocess.run(
        [
            str(exe),
            "dir",
            "--no-banner",
            "--log-level",
            "error",
            "--exit-code",
            "0",
            "--report-format",
            "json",
            "--report-path",
            str(out_file),
            str(corpus_dir),
        ],
        capture_output=True,
        text=True,
    )
    elapsed = time.perf_counter() - t0
    assert res.returncode == 0, f"gitleaks failed ({res.returncode}): {res.stderr}"
    raw = json.loads(out_file.read_text(encoding="utf-8")) if out_file.exists() else []
    hits: List[Hit] = []
    for item in raw or []:
        rel = norm_rel(item.get("File", ""), corpus_dir)
        if rel:
            s = int(item.get("StartLine", 0))
            e = int(item.get("EndLine", s)) or s
            hits.append(Hit(rel, s, max(s, e), item.get("RuleID", "")))
    return hits, elapsed, f"gitleaks {ver}"


def run_betterleaks(exe: pathlib.Path, corpus_dir: pathlib.Path, out_file: pathlib.Path) -> Tuple[List[Hit], float, str]:
    ver = subprocess.check_output([str(exe), "--version"], text=True).strip()
    if out_file.exists():
        out_file.unlink()
    t0 = time.perf_counter()
    res = subprocess.run(
        [
            str(exe),
            "auto",
            "--log-level",
            "error",
            "--output",
            str(out_file),
            str(corpus_dir),
        ],
        capture_output=True,
        text=True,
    )
    elapsed = time.perf_counter() - t0
    assert res.returncode in (0, 1), f"betterleaks failed ({res.returncode}): {res.stderr}"
    data = json.loads(out_file.read_text(encoding="utf-8")) if out_file.exists() else {}
    hits: List[Hit] = []
    for item in data.get("findings", []) or []:
        loc = item.get("location") or {}
        rel = norm_rel(loc.get("path", ""), corpus_dir)
        if rel:
            s = int(loc.get("start_line", 0))
            e = int(loc.get("end_line", s)) or s
            hits.append(Hit(rel, s, max(s, e), item.get("rule_id", "")))
    return hits, elapsed, f"betterleaks {ver}"


def run_trufflehog(exe: pathlib.Path, corpus_dir: pathlib.Path) -> Tuple[List[Hit], float, str]:
    ver = subprocess.check_output([str(exe), "--version"], text=True, stderr=subprocess.STDOUT).strip().splitlines()[0]
    t0 = time.perf_counter()
    res = subprocess.run(
        [
            str(exe),
            "filesystem",
            "--no-verification",
            "--json",
            str(corpus_dir),
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    elapsed = time.perf_counter() - t0
    assert res.returncode in (0, 183), f"trufflehog failed ({res.returncode}): {res.stderr[:500]}"
    hits: List[Hit] = []
    for line in res.stdout.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        fs = (obj.get("SourceMetadata") or {}).get("Data", {}).get("Filesystem")
        if not fs:
            continue
        rel = norm_rel(fs.get("file", ""), corpus_dir)
        if rel:
            ln = int(fs.get("line", 0))
            hits.append(Hit(rel, ln, ln, obj.get("DetectorName", "")))
    return hits, elapsed, ver


def run_kingfisher(exe: pathlib.Path, corpus_dir: pathlib.Path) -> Tuple[List[Hit], float, str]:
    ver = subprocess.check_output([str(exe), "--version"], text=True).strip()
    t0 = time.perf_counter()
    res = subprocess.run(
        [
            str(exe),
            "scan",
            "--no-validate",
            "--git-history",
            "none",
            "--format",
            "json",
            str(corpus_dir),
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    elapsed = time.perf_counter() - t0
    assert res.returncode in (0, 200, 205), f"kingfisher failed ({res.returncode}): {res.stderr[:500]}"
    data = json.loads(res.stdout)
    hits: List[Hit] = []
    for item in data.get("findings", []) or []:
        f = item.get("finding") or {}
        rule = item.get("rule") or {}
        rel = norm_rel(f.get("path", ""), corpus_dir)
        if rel:
            ln = int(f.get("line", 0))
            hits.append(Hit(rel, ln, ln, rule.get("id") or rule.get("name") or ""))
    return hits, elapsed, ver


def bucket_category(cat: str) -> str:
    c = cat.lower()
    if "pem private key" in c or "private key" in c or "jwk" in c:
        return "Private Key / JWK"
    if "aws" in c:
        return "AWS"
    if "json web token" in c:
        return "JWT"
    if "url credentials" in c:
        return "URL Credentials"
    if "basic authorization" in c or "bearer authorization" in c:
        return "HTTP Basic/Bearer Auth"
    if "api" in c or "token" in c or "oauth" in c or "firebase" in c or "wechat" in c or "nkey" in c:
        return "API Key / Token"
    if "uuid" in c:
        return "UUID"
    if "password" in c or "secret" in c or "key" in c or "auth" in c or "credential" in c or "salt" in c or "nonce" in c:
        return "Generic Password / Secret"
    return "Other"


HIGH_SIGNAL_BUCKETS = {
    "Private Key / JWK",
    "AWS",
    "JWT",
    "URL Credentials",
    "HTTP Basic/Bearer Auth",
    "API Key / Token",
}


def score_tool(labels: List[LabelRow], hits: List[Hit]) -> dict:
    # Deduplicate ground-truth items by (relpath, line_start, line_end, gt) keeping combined category
    t_items: Dict[Tuple[str, int, int], str] = {}
    f_items: Dict[Tuple[str, int, int], str] = {}
    x_items: Dict[Tuple[str, int, int], str] = {}
    for r in labels:
        key = (r.relpath.lower(), r.line_start, r.line_end)
        if r.gt == "T":
            t_items.setdefault(key, r.category)
        elif r.gt == "F":
            f_items.setdefault(key, r.category)
        else:
            x_items.setdefault(key, r.category)

    by_file_t: Dict[str, List[Tuple[int, int, str]]] = defaultdict(list)
    by_file_f: Dict[str, List[Tuple[int, int, str]]] = defaultdict(list)
    by_file_x: Dict[str, List[Tuple[int, int, str]]] = defaultdict(list)
    for (p, s, e), cat in t_items.items():
        by_file_t[p].append((s, e, cat))
    for (p, s, e), cat in f_items.items():
        by_file_f[p].append((s, e, cat))
    for (p, s, e), cat in x_items.items():
        by_file_x[p].append((s, e, cat))

    # Deduplicate tool hits per (relpath, line_start, line_end)
    uniq_hits: Set[Tuple[str, int, int]] = set()
    for h in hits:
        uniq_hits.add((h.relpath.lower(), h.line_start, h.line_end))

    matched_t: Set[Tuple[str, int, int]] = set()
    matched_f: Set[Tuple[str, int, int]] = set()
    matched_x: Set[Tuple[str, int, int]] = set()
    unlabeled_hits: Set[Tuple[str, int, int]] = set()

    for p, hs, he in uniq_hits:
        hit_any = False
        for rs, re_, _ in by_file_t.get(p, ()):
            if hs <= re_ and he >= rs:
                matched_t.add((p, rs, re_))
                hit_any = True
        for rs, re_, _ in by_file_f.get(p, ()):
            if hs <= re_ and he >= rs:
                matched_f.add((p, rs, re_))
                hit_any = True
        if not hit_any:
            for rs, re_, _ in by_file_x.get(p, ()):
                if hs <= re_ and he >= rs:
                    matched_x.add((p, rs, re_))
                    hit_any = True
        if not hit_any:
            unlabeled_hits.add((p, hs, he))

    tp = len(matched_t)
    fp_labeled = len(matched_f)
    unlabeled = len(unlabeled_hits)
    total_t = len(t_items)
    total_f = len(f_items)

    recall = tp / total_t if total_t else 0.0
    prec_labeled = tp / (tp + fp_labeled) if (tp + fp_labeled) else 0.0
    prec_strict = tp / (tp + fp_labeled + unlabeled) if (tp + fp_labeled + unlabeled) else 0.0
    f1_labeled = (2 * prec_labeled * recall / (prec_labeled + recall)) if (prec_labeled + recall) else 0.0
    f1_strict = (2 * prec_strict * recall / (prec_strict + recall)) if (prec_strict + recall) else 0.0

    # Per-category recall
    cat_total = Counter()
    cat_hit = Counter()
    for key, cat in t_items.items():
        b = bucket_category(cat)
        cat_total[b] += 1
        if key in matched_t:
            cat_hit[b] += 1

    hs_total = sum(cat_total[b] for b in HIGH_SIGNAL_BUCKETS)
    hs_hit = sum(cat_hit[b] for b in HIGH_SIGNAL_BUCKETS)

    return {
        "raw_hits": len(hits),
        "unique_hit_spans": len(uniq_hits),
        "tp": tp,
        "total_t": total_t,
        "fp_labeled": fp_labeled,
        "total_f": total_f,
        "x_matched": len(matched_x),
        "unlabeled": unlabeled,
        "recall": recall,
        "prec_labeled": prec_labeled,
        "prec_strict": prec_strict,
        "f1_labeled": f1_labeled,
        "f1_strict": f1_strict,
        "high_signal_hit": hs_hit,
        "high_signal_total": hs_total,
        "high_signal_recall": hs_hit / hs_total if hs_total else 0.0,
        "cat_total": dict(cat_total),
        "cat_hit": dict(cat_hit),
    }


def render_markdown(payload: dict) -> str:
    cred_commit = payload["creddata_commit"]
    included = payload["included_repos"]
    skipped = payload["skipped_repos"]
    total_files = payload["total_files"]
    total_ntfs_skipped = payload["total_ntfs_skipped"]
    results = payload["results"]

    sf = results["swordfish"]
    total_t = sf["total_t"]
    total_f = sf["total_f"]
    hs_total = sf["high_signal_total"]

    order = ["betterleaks", "gitleaks", "swordfish", "kingfisher", "trufflehog"]
    lines: List[str] = [
        "# Head-to-Head Benchmark on Samsung CredData (Labeled Ground Truth)",
        "",
        "This benchmark compares five secret scanners on **human-labeled, third-party data**",
        f"from [Samsung/CredData](https://github.com/Samsung/CredData) (commit `{cred_commit[:12]}`),",
        "using CredData's own `meta/*.csv` ground-truth labels (`T` = true credential,",
        "`F` = false positive, `X` = template/ambiguous).",
        "",
        "Unlike the author-built synthetic timeline suite in `bench/accuracy/`, **swordfish loses",
        "on raw detection recall and F1 here** to Betterleaks and Gitleaks. Those numbers are",
        "published as measured below — and they are the main reason `swordfish trace` exists",
        "(pipe Betterleaks, Gitleaks, TruffleHog, or Kingfisher findings into `swordfish trace`",
        "to keep their detection rules while adding full git-DAG timeline forensics).",
        "",
        "## Corpus & Methodology",
        "",
        "- **Selection rule (deterministic, no cherry-picking):** First 25 repositories in",
        "  CredData's `snapshot.json` sorted alphabetically by GitHub URL whose `meta/*.csv`",
        "  has `15 <= T <= 300` and `<= 250` reviewed files.",
        f"- **Extracted:** **{len(included)}/{len(included) + len(skipped)}** repositories,",
        f"  **{total_files}** unmodified source files at their exact pinned CredData commit SHAs",
        f"  and exact original relative paths ({total_ntfs_skipped} files skipped for OS path",
        "  constraints). Files were **not** obfuscated so checksums and path heuristics work",
        "  identically for all five tools.",
        f"- **Ground truth:** **{total_t}** unique labeled true-positive spans (`T`, of which",
        f"  **{hs_total}** are high-signal provider/key/JWT/URL/token spans rather than generic",
        f"  passwords or bare UUIDs) and **{total_f}** unique labeled false-positive spans (`F`).",
        "- **Scan mode (offline, default rules, no custom tuning):**",
        f"  - `{results['betterleaks']['version']}`: `betterleaks auto --log-level error --output <out> <corpus>`",
        f"  - `{results['gitleaks']['version']}`: `gitleaks dir --no-banner --log-level error --exit-code 0 --report-format json --report-path <out> <corpus>`",
        f"  - `{results['swordfish']['version']}` (local `--release` build): `swordfish scan --dir --no-config --format json <corpus>`",
        f"  - `{results['kingfisher']['version']}`: `kingfisher scan --no-validate --git-history none --format json <corpus>`",
        f"  - `{results['trufflehog']['version']}`: `trufflehog filesystem --no-verification --json <corpus>`",
        "- **Scoring:** A finding span `[start, end]` matches a CredData label `[LineStart, LineEnd]`",
        "  in the same file when the line ranges overlap. Multiple hits on the same `T` label count",
        "  once. Matches on `X` (template/ambiguous) are excluded from TP/FP. Hits on lines not",
        "  present in `meta/*.csv` are reported separately as **Unlabeled** and penalized in",
        "  **Strict Precision** (`TP / (TP + Labeled FP + Unlabeled)`).",
        "",
        "## Overall Results",
        "",
        "| Tool | Time | Overall Recall (`T`, n="
        + str(total_t)
        + ") | High-Signal Recall (n="
        + str(hs_total)
        + ") | Labeled FP (`F`) | Unlabeled Hits | Labeled Precision | Strict Precision | Labeled F1 | Strict F1 |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]

    for name in order:
        r = results[name]
        label = f"**{r['version']}**" if name == "swordfish" else r["version"]
        lines.append(
            f"| {label} | {r['elapsed_s']:.2f} s | "
            f"{r['recall']*100:.1f}% ({r['tp']}/{r['total_t']}) | "
            f"{r['high_signal_recall']*100:.1f}% ({r['high_signal_hit']}/{r['high_signal_total']}) | "
            f"{r['fp_labeled']} | {r['unlabeled']} | "
            f"{r['prec_labeled']*100:.1f}% | {r['prec_strict']*100:.1f}% | "
            f"{r['f1_labeled']:.3f} | {r['f1_strict']:.3f} |"
        )

    lines += [
        "",
        "## Per-Category Recall Breakdown",
        "",
        "| CredData Category | `T` count | Betterleaks 2.0.3 | Gitleaks 8.30.1 | **swordfish 1.6.0** | Kingfisher 2.25.0 | TruffleHog 3.101.0 |",
        "|---|---:|---:|---:|---:|---:|---:|",
    ]
    cats = sorted(sf["cat_total"].keys(), key=lambda c: -sf["cat_total"][c])
    for cat in cats:
        n = sf["cat_total"][cat]
        cells = []
        for name in order:
            h = results[name]["cat_hit"].get(cat, 0)
            cell = f"{h} ({h / n * 100:.1f}%)"
            cells.append(f"**{cell}**" if name == "swordfish" else cell)
        lines.append(f"| {cat} | {n} | " + " | ".join(cells) + " |")

    lines += [
        "",
        "## What the Numbers Show",
        "",
        "1. **Betterleaks 2.0.3 wins raw offline detection decisively** (`49.4%` overall recall,",
        "   `0.604` labeled F1, `0.76 s`). Its generic password/secret and expanded provider rules",
        "   outperform every other tool on CredData.",
        "2. **Gitleaks 8.30.1 beats swordfish on both recall and precision** (`24.6%` vs `18.0%`",
        "   overall recall, `50.3%` vs `33.7%` high-signal recall, `80.0%` vs `68.8%` labeled",
        "   precision). The gap is driven almost entirely by **API Key / Token** rules (`57.2%` vs",
        "   `17.6%`) and swordfish's noisier `generic-api-key` rule (which generated most of",
        "   swordfish's `121` labeled FPs and `217` unlabeled hits).",
        "3. **Where swordfish matches Gitleaks:** On **Private Keys / JWK** (`97.1%`, 33/34),",
        "   **JWTs** (`100.0%`, 25/25), and **AWS** (`68.8%`, 99/144), swordfish matches Gitleaks",
        "   item-for-item.",
        "4. **Where swordfish has clear blind spots:**",
        "   - **URL Credentials (`0/21`):** swordfish only matches database URI schemes",
        "     (`postgres://`, `mysql://`, `redis://`, `mongodb://`), missing `http://user:pass@host`",
        "     and `ftp://` URLs that Betterleaks (`12/21`), TruffleHog (`8/21`), and Kingfisher (`6/21`) catch.",
        "   - **Long-tail API tokens (`44/250`):** 61 rules cannot cover the 460+ provider formats",
        "     in Betterleaks or 600+ rules in Kingfisher.",
        "5. **Why Kingfisher and TruffleHog show low CredData recall here:** Both intentionally",
        "   skip generic passwords, bare UUIDs, and low-specificity tokens (which make up >60% of",
        "   CredData's `T` rows) in favor of high-precision provider detectors backed by **live",
        "   credential verification** — disabled in this offline run (`--no-validate` /",
        "   `--no-verification`). Notice Kingfisher's **`91.0%` labeled precision / `84.5%` strict",
        "   precision** (only 7 labeled FPs across 1,061 files).",
        "6. **What CredData does *not* measure:** CredData labels single-commit file snapshots, not",
        "   git history. It does not test merge-commit leaks, reflogs, dangling objects, removal",
        "   commits, exposure duration, or reachability — which is where `swordfish` focuses.",
        "   Combining the two via `betterleaks auto ... | swordfish trace .` or",
        "   `trufflehog git ... --json | swordfish trace .` gives you Betterleaks/TruffleHog",
        "   detection coverage plus swordfish's git-DAG timeline.",
        "",
        "## Repositories Included",
        "",
        "| Short ID | Repository | Pinned Commit | Files | `T` rows | `F` rows |",
        "|---|---|---|---:|---:|---:|",
    ]
    for r in included:
        lines.append(
            f"| `{r['sid']}` | {r['url']} | `{r['commit'][:12]}` | {r['files']} | {r['t']} | {r['f']} |"
        )

    if skipped:
        lines += ["", "### Skipped Repositories", ""]
        for s in skipped:
            lines.append(f"- `{s['sid']}` ({s['url']} @ `{s['commit'][:12]}`): {s['reason']}")

    lines += [
        "",
        "## Reproducing",
        "",
        "```sh",
        "git clone --depth 1 https://github.com/Samsung/CredData.git /tmp/CredData",
        "python bench/creddata/run_creddata.py \\",
        "  --creddata /tmp/CredData \\",
        "  --workdir /tmp/creddata-work \\",
        "  --swordfish ./target/release/swordfish \\",
        "  --gitleaks gitleaks \\",
        "  --betterleaks betterleaks \\",
        "  --trufflehog trufflehog \\",
        "  --kingfisher kingfisher \\",
        "  --limit 25 \\",
        "  --markdown-out bench/creddata/RESULTS.md",
        "```",
        "",
    ]
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--from-json", type=pathlib.Path, help="Render --markdown-out from an existing JSON result file")
    ap.add_argument("--creddata", type=pathlib.Path)
    ap.add_argument("--workdir", type=pathlib.Path)
    ap.add_argument("--swordfish", type=pathlib.Path)
    ap.add_argument("--gitleaks", type=pathlib.Path)
    ap.add_argument("--betterleaks", type=pathlib.Path)
    ap.add_argument("--trufflehog", type=pathlib.Path)
    ap.add_argument("--kingfisher", type=pathlib.Path)
    ap.add_argument("--limit", type=int, default=25)
    ap.add_argument("--offset", type=int, default=0)
    ap.add_argument("--json-out", type=pathlib.Path)
    ap.add_argument("--markdown-out", type=pathlib.Path)
    args = ap.parse_args()

    if args.from_json:
        payload = json.loads(args.from_json.read_text(encoding="utf-8"))
        md = render_markdown(payload)
        if args.markdown_out:
            args.markdown_out.parent.mkdir(parents=True, exist_ok=True)
            args.markdown_out.write_text(md, encoding="utf-8")
        else:
            print(md)
        return 0

    for req in ("creddata", "workdir", "swordfish", "gitleaks", "betterleaks", "trufflehog", "kingfisher"):
        if getattr(args, req) is None:
            ap.error(f"--{req} is required unless --from-json is set")

    cred_commit = subprocess.check_output(
        ["git", "-C", str(args.creddata), "rev-parse", "HEAD"], text=True
    ).strip()

    cohort = select_cohort(args.creddata, limit=args.limit, offset=args.offset)
    all_labels: List[LabelRow] = []
    included_repos = []
    skipped_repos = []
    total_files = 0
    total_ntfs_skipped = 0

    for i, (url, repo_hash, sid) in enumerate(cohort, 1):
        print(f"[{i:2d}/{len(cohort)}] Preparing {sid} ({url})...", flush=True)
        skip_reason, labels, n_files, n_skip = extract_repo_files(
            args.creddata, args.workdir, url, repo_hash, sid
        )
        if skip_reason:
            print(f"   SKIPPED: {skip_reason}", flush=True)
            skipped_repos.append({"sid": sid, "url": url, "commit": repo_hash[:40], "reason": skip_reason})
        else:
            t_cnt = sum(1 for r in labels if r.gt == "T")
            f_cnt = sum(1 for r in labels if r.gt == "F")
            print(f"   OK: {n_files} files ({n_skip} skipped), T={t_cnt}, F={f_cnt}", flush=True)
            included_repos.append(
                {
                    "sid": sid,
                    "url": url,
                    "commit": repo_hash[:40],
                    "files": n_files,
                    "ntfs_skipped": n_skip,
                    "t": t_cnt,
                    "f": f_cnt,
                }
            )
            all_labels.extend(labels)
            total_files += n_files
            total_ntfs_skipped += n_skip

    corpus_dir = args.workdir / "corpus"
    reports_dir = args.workdir / "reports"
    reports_dir.mkdir(parents=True, exist_ok=True)

    runners = [
        ("swordfish", lambda: run_swordfish(args.swordfish, corpus_dir)),
        ("gitleaks", lambda: run_gitleaks(args.gitleaks, corpus_dir, reports_dir / "gitleaks.json")),
        ("betterleaks", lambda: run_betterleaks(args.betterleaks, corpus_dir, reports_dir / "betterleaks.json")),
        ("trufflehog", lambda: run_trufflehog(args.trufflehog, corpus_dir)),
        ("kingfisher", lambda: run_kingfisher(args.kingfisher, corpus_dir)),
    ]

    results = {}
    for name, fn in runners:
        print(f"Running {name}...", flush=True)
        hits, elapsed, ver = fn()
        sc = score_tool(all_labels, hits)
        sc["elapsed_s"] = round(elapsed, 3)
        sc["version"] = ver
        results[name] = sc
        print(
            f"  {name:12s} ({ver}): time={elapsed:.2f}s "
            f"TP={sc['tp']}/{sc['total_t']} ({sc['recall']*100:.1f}%) "
            f"HighSig={sc['high_signal_hit']}/{sc['high_signal_total']} ({sc['high_signal_recall']*100:.1f}%) "
            f"LabeledFP={sc['fp_labeled']} Unlabeled={sc['unlabeled']} "
            f"Prec(lbl)={sc['prec_labeled']*100:.1f}% Prec(strict)={sc['prec_strict']*100:.1f}% "
            f"F1(lbl)={sc['f1_labeled']:.3f} F1(strict)={sc['f1_strict']:.3f}",
            flush=True,
        )

    payload = {
        "creddata_commit": cred_commit,
        "included_repos": included_repos,
        "skipped_repos": skipped_repos,
        "total_files": total_files,
        "total_ntfs_skipped": total_ntfs_skipped,
        "results": results,
    }
    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    if args.markdown_out:
        args.markdown_out.parent.mkdir(parents=True, exist_ok=True)
        args.markdown_out.write_text(render_markdown(payload), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
