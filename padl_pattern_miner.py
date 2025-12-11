#!/usr/bin/env python3
import json
import sys
from pathlib import Path
from collections import Counter, defaultdict
from typing import List, Tuple, Dict, Any, Iterable
from io import StringIO
import contextlib

# -------------------- CONFIG --------------------
# Minimum distinct tasks an n-gram must appear in to be considered a "candidate PADL pattern"
MIN_TASKS_FOR_CANDIDATE = 2

# Minimum total occurrences across all tasks for a candidate n-gram
MIN_TOTAL_OCCURRENCES = 3

# How many top APIs / n-grams to print in summary sections
TOP_APIS_LIMIT = 25
TOP_NGRAMS_LIMIT = 20

# Where to save the human-readable pattern miner report
PATTERN_REPORT_DIR = Path("/media/dkski0302/reports/Network")
PATTERN_REPORT_NAME = "padl_pattern_report.txt"

# Default input directory if no CLI args are given
DEFAULT_SEQUENCES_DIR = Path("/media/dkski0302/reports/Network/sequences")


# -------------------- CORE HELPERS --------------------
def load_padl_file(path: Path) -> Dict[str, Any]:
    """Load a single padl_*.json file."""
    with path.open("r", encoding="utf-8") as f:
        return json.load(f)


def iter_ngrams_with_meta(
    seq_apis: List[str],
    seq_categories: List[str],
    seq_mitre: List[List[str]],
    n: int
) -> Iterable[Tuple[Tuple[str, ...], List[str], List[List[str]]]]:
    """
    Yield (n-gram APIs, window categories, window mitre_techniques) for each n-sized window
    in the sequence.
    """
    if len(seq_apis) < n:
        return
    for i in range(len(seq_apis) - n + 1):
        ng = tuple(seq_apis[i : i + n])
        cats_window = seq_categories[i : i + n]
        mitre_window = seq_mitre[i : i + n]
        yield ng, cats_window, mitre_window


# -------------------- ANALYSIS --------------------
def analyze_padl_files(json_paths: List[Path]) -> Dict[str, Any]:
    """
    Ingest multiple PADL sequence JSON files and compute:

      - Global API frequencies
      - Per-task API frequencies
      - Global 2-gram and 5-gram frequencies (by API name)
      - Candidate PADL n-gram patterns (overlaps across tasks)
      - Aggregated categories and MITRE techniques per n-gram
    """
    api_counts_global = Counter()
    api_counts_per_task: Dict[str, Counter] = defaultdict(Counter)

    ngram_counts_global: Dict[int, Counter] = {
        2: Counter(),
        5: Counter(),
    }

    # For candidate patterns: n -> ngram -> set(task_ids)
    ngram_tasks: Dict[int, Dict[Tuple[str, ...], set]] = {
        2: defaultdict(set),
        5: defaultdict(set),
    }

    # Rich metadata per n-gram: n -> ngram -> {"categories": Counter, "mitre": Counter}
    ngram_meta: Dict[int, Dict[Tuple[str, ...], Dict[str, Counter]]] = {
        2: defaultdict(lambda: {"categories": Counter(), "mitre": Counter()}),
        5: defaultdict(lambda: {"categories": Counter(), "mitre": Counter()}),
    }

    task_metadata: Dict[str, Dict[str, Any]] = {}
    total_processes = 0
    total_calls = 0

    for path in json_paths:
        data = load_padl_file(path)

        task_id = str(data.get("task_id", path.stem))
        meta = data.get("metadata", {}) or {}
        task_metadata[task_id] = {
            "path": str(path),
            "metadata": meta,
        }

        processes = data.get("process_sequences", [])
        total_processes += len(processes)

        for proc in processes:
            # Build ordered sequences from events
            events = proc.get("events", []) or []

            seq_apis: List[str] = []
            seq_categories: List[str] = []
            seq_mitre: List[List[str]] = []

            for ev in events:
                api = ev.get("api")
                if not api:
                    continue

                category = ev.get("category") or "unknown"
                mitre_list = ev.get("mitre_techniques") or []

                seq_apis.append(api)
                seq_categories.append(category)
                # Ensure list type for mitre_list
                if isinstance(mitre_list, list):
                    seq_mitre.append(mitre_list)
                else:
                    # In case it's a single string or something odd
                    seq_mitre.append([str(mitre_list)])

                api_counts_global[api] += 1
                api_counts_per_task[task_id][api] += 1
                total_calls += 1

            # No events / no calls for this process
            if not seq_apis:
                continue

            # Build n-grams with metadata for this process
            for n in (2, 5):
                for ng, cats_window, mitre_window in iter_ngrams_with_meta(
                    seq_apis, seq_categories, seq_mitre, n
                ):
                    ngram_counts_global[n][ng] += 1
                    ngram_tasks[n][ng].add(task_id)

                    meta_entry = ngram_meta[n][ng]
                    # Aggregate categories and MITRE techniques across the window
                    for cat in cats_window:
                        if cat:
                            meta_entry["categories"][cat] += 1
                    for mitre_list in mitre_window:
                        if not mitre_list:
                            continue
                        for tech in mitre_list:
                            if tech:
                                meta_entry["mitre"][tech] += 1

    summary = {
        "total_tasks": len(task_metadata),
        "total_processes": total_processes,
        "total_calls": total_calls,
    }

    return {
        "api_counts_global": api_counts_global,
        "api_counts_per_task": api_counts_per_task,
        "ngram_counts_global": ngram_counts_global,
        "ngram_tasks": ngram_tasks,
        "ngram_meta": ngram_meta,
        "task_metadata": task_metadata,
        "summary": summary,
    }


# -------------------- REPORTING --------------------
def format_ngram(ng: Tuple[str, ...]) -> str:
    """Readable string for an n-gram."""
    return " -> ".join(ng)


def _format_meta_snippet(meta_entry: Dict[str, Counter], max_cats: int = 3, max_mitre: int = 5) -> str:
    cats = meta_entry["categories"]
    mitre = meta_entry["mitre"]

    cats_str = ", ".join(
        f"{cat}({cnt})" for cat, cnt in cats.most_common(max_cats)
    ) if cats else "none"

    mitre_str = ", ".join(
        f"{tech}({cnt})" for tech, cnt in mitre.most_common(max_mitre)
    ) if mitre else "none"

    return f"cats: {cats_str} | mitre: {mitre_str}"


def print_summary(results: Dict[str, Any]) -> None:
    api_counts_global: Counter = results["api_counts_global"]
    api_counts_per_task: Dict[str, Counter] = results["api_counts_per_task"]
    ngram_counts_global: Dict[int, Counter] = results["ngram_counts_global"]
    ngram_tasks: Dict[int, Dict[Tuple[str, ...], set]] = results["ngram_tasks"]
    ngram_meta: Dict[int, Dict[Tuple[str, ...], Dict[str, Counter]]] = results["ngram_meta"]
    task_metadata: Dict[str, Dict[str, Any]] = results["task_metadata"]
    summary: Dict[str, Any] = results["summary"]

    print("=" * 80)
    print("PADL PATTERN MINER SUMMARY")
    print("=" * 80)
    print()
    print(f"Total tasks analyzed  : {summary['total_tasks']}")
    print(f"Total processes       : {summary['total_processes']}")
    print(f"Total API calls       : {summary['total_calls']}")
    print()

    # ---------------- GLOBAL API FREQUENCIES ----------------
    print("-" * 80)
    print("GLOBAL TOP APIs")
    print("-" * 80)
    for api, count in api_counts_global.most_common(TOP_APIS_LIMIT):
        print(f"{api:<40} {count:>8}")
    print()

    # ---------------- PER-TASK TOP APIs ----------------
    print("-" * 80)
    print("PER-TASK TOP APIs")
    print("-" * 80)
    for task_id, counts in api_counts_per_task.items():
        meta = task_metadata.get(task_id, {})
        path_str = meta.get("path", "<unknown>")
        md = meta.get("metadata", {}) or {}
        sample_name = md.get("sample_name", "unknown_sample")
        sha256 = md.get("sha256", md.get("sha26", "unknown_sha"))

        print(f"[Task {task_id}] {path_str}")
        print(f"  sample_name: {sample_name}")
        print(f"  sha256     : {sha256}")
        for api, count in counts.most_common(min(TOP_APIS_LIMIT, 10)):
            print(f"    {api:<40} {count:>8}")
        print()

    # ---------------- N-GRAM ANALYSIS ----------------
    for n in (2, 5):
        print("-" * 80)
        print(f"TOP {n}-GRAMs (global)")
        print("-" * 80)
        ngram_counter = ngram_counts_global[n]
        meta_for_n = ngram_meta[n]

        for ng, count in ngram_counter.most_common(TOP_NGRAMS_LIMIT):
            tasks_for_ng = ngram_tasks[n].get(ng, set())
            meta_entry = meta_for_n.get(ng, {"categories": Counter(), "mitre": Counter()})
            meta_snip = _format_meta_snippet(meta_entry)
            print(f"{format_ngram(ng):<80} {count:>6}  (tasks: {len(tasks_for_ng)})")
            print(f"    {meta_snip}")
        print()

    # ---------------- CANDIDATE PATTERNS ----------------
    print("-" * 80)
    print("CANDIDATE PADL PATTERNS (shared across tasks)")
    print("-" * 80)
    print(
        f"Criteria: appears in >= {MIN_TASKS_FOR_CANDIDATE} tasks "
        f"AND total occurrences >= {MIN_TOTAL_OCCURRENCES}"
    )
    print()

    for n in (2, 5):
        print(f"Candidate {n}-grams:")
        counter = ngram_counts_global[n]
        tasks_map = ngram_tasks[n]
        meta_for_n = ngram_meta[n]

        candidates = []
        for ng, total_count in counter.items():
            tasks = tasks_map.get(ng, set())
            if len(tasks) >= MIN_TASKS_FOR_CANDIDATE and total_count >= MIN_TOTAL_OCCURRENCES:
                candidates.append((ng, total_count, tasks))

        if not candidates:
            print(f"  (no {n}-gram candidates met the criteria)")
            print()
            continue

        # Sort candidates by total_count desc, then by number of tasks desc
        candidates.sort(key=lambda x: (x[1], len(x[2])), reverse=True)

        for ng, total_count, tasks in candidates:
            meta_entry = meta_for_n.get(ng, {"categories": Counter(), "mitre": Counter()})
            meta_snip = _format_meta_snippet(meta_entry)
            print(
                f"  {format_ngram(ng):<80} total={total_count:>4} "
                f"tasks={len(tasks):>3}  ({', '.join(sorted(tasks))})"
            )
            print(f"      {meta_snip}")
        print()


# -------------------- FILE DISCOVERY --------------------
def discover_padl_files_from_args(args: List[str]) -> List[Path]:
    """
    If an argument is a directory, recursively find all padl_*.json within it.
    If it's a file, use it directly.
    """
    paths: List[Path] = []

    for arg in args:
        p = Path(arg).resolve()
        if p.is_dir():
            # Recursively search for padl_*.json
            for f in p.rglob("padl_*.json"):
                paths.append(f)
        elif p.is_file():
            paths.append(p)
        else:
            print(f"[!] Path not found or not a regular file/dir: {p}", file=sys.stderr)

    # De-duplicate while preserving order
    unique_paths: List[Path] = []
    seen = set()
    for p in paths:
        if p not in seen:
            seen.add(p)
            unique_paths.append(p)

    return unique_paths


# -------------------- MAIN --------------------
def main():
    """
    Analyze PADL sequence JSON files and produce a pattern mining report.

    If no arguments are provided, this script defaults to:
      /media/dkski0302/reports/Local/sequences

    You can also pass one or more files/directories explicitly:
      python3 padl_pattern_miner.py /path/to/padl_sequences_1.json /other/dir
    """
    if len(sys.argv) < 2:
        args = [str(DEFAULT_SEQUENCES_DIR)]
        print(f"[*] No arguments provided, defaulting to: {args[0]}")
    else:
        args = sys.argv[1:]

    json_paths = discover_padl_files_from_args(args)
    if not json_paths:
        print("[!] No padl_*.json files found from the given arguments.", file=sys.stderr)
        sys.exit(1)

    print(f"[*] Found {len(json_paths)} PADL JSON files to analyze.")
    for p in json_paths:
        print(f"    - {p}")
    print()

    results = analyze_padl_files(json_paths)

    # 1) Print to console
    print_summary(results)

    # 2) Capture the same summary text and write it to a report file
    buf = StringIO()
    with contextlib.redirect_stdout(buf):
        print_summary(results)
    report_text = buf.getvalue()

    PATTERN_REPORT_DIR.mkdir(parents=True, exist_ok=True)
    output_path = PATTERN_REPORT_DIR / PATTERN_REPORT_NAME
    with output_path.open("w", encoding="utf-8") as f:
        f.write(report_text)

    print(f"\n[+] Pattern miner report written to: {output_path}")


if __name__ == "__main__":
    main()
