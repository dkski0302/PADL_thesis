#!/usr/bin/env python3
import json
import sys
from pathlib import Path
from collections import Counter

ANALYSES_ROOT = Path("/opt/CAPEv2/storage/analyses")


def load_padl_sequences(task_dir: Path, explicit_json: Path | None = None) -> tuple[dict, Path]:
    """
    Load padl_<leaf>_sequences.json from the given task directory, unless an
    explicit JSON path is provided.
    Returns (doc, json_path).
    """
    if explicit_json is not None:
        json_path = explicit_json
    else:
        leaf = task_dir.name
        # Default: padl_<leaf>_sequences.json (e.g. padl_latest_sequences.json or padl_27_sequences.json)
        json_path = task_dir / f"padl_{leaf}_sequences.json"

    if not json_path.exists():
        raise FileNotFoundError(f"PADL sequences JSON not found at: {json_path}")

    with json_path.open("r", encoding="utf-8") as f:
        doc = json.load(f)

    return doc, json_path


def summarize_process_sequence(seq: dict, index: int) -> str:
    """
    Build a human-readable text summary for a single process sequence.
    """
    pid = seq.get("pid")
    ppid = seq.get("parent_pid")
    pname = seq.get("process_name")
    mpath = seq.get("module_path")
    length = seq.get("sequence_length", 0)

    api_sequence = seq.get("api_sequence", []) or []
    events = seq.get("events", []) or []

    # Basic stats
    unique_apis = len(set(a for a in api_sequence if a))
    api_counts = Counter(a for a in api_sequence if a)
    top_apis = api_counts.most_common(10)

    # MITRE techniques (if present)
    mitre_set = set()
    for ev in events:
        mts = ev.get("mitre_techniques") or []
        if isinstance(mts, str):
            mitre_set.add(mts)
        elif isinstance(mts, list):
            for t in mts:
                if t:
                    mitre_set.add(str(t))

    mitre_list = sorted(mitre_set)

    # First / last calls
    first_calls = events[:10]
    last_calls = events[-10:] if len(events) > 10 else []

    lines = []
    lines.append("-" * 76)
    lines.append(f"Process Sequence #{index + 1}")
    lines.append("-" * 76)
    lines.append(f"  PID          : {pid}")
    lines.append(f"  Parent PID   : {ppid}")
    lines.append(f"  Name         : {pname}")
    lines.append(f"  Module path  : {mpath}")
    lines.append(f"  Length       : {length} calls")
    lines.append(f"  Unique APIs  : {unique_apis}")
    lines.append("")

    # Top APIs
    lines.append("  Top 10 APIs by frequency:")
    if top_apis:
        for rank, (api, cnt) in enumerate(top_apis, start=1):
            lines.append(f"    {rank:2d}. {api or '<unknown>':30} {cnt:6d}")
    else:
        lines.append("    (no API calls recorded)")
    lines.append("")

    # MITRE techniques
    lines.append("  MITRE ATT&CK techniques observed:")
    if mitre_list:
        for t in mitre_list:
            lines.append(f"    - {t}")
    else:
        lines.append("    (none recorded)")
    lines.append("")

    # First calls
    lines.append("  First 5 calls:")
    if first_calls:
        for ev in first_calls:
            idx = ev.get("idx")
            ts = ev.get("timestamp")
            api = ev.get("api")
            cat = ev.get("category")
            lines.append(f"    [{idx}] {ts}  {api}  ({cat})")
    else:
        lines.append("    (no calls)")
    lines.append("")

    # Last calls
    lines.append("  Last 5 calls:")
    if last_calls:
        for ev in last_calls:
            idx = ev.get("idx")
            ts = ev.get("timestamp")
            api = ev.get("api")
            cat = ev.get("category")
            lines.append(f"    [{idx}] {ts}  {api}  ({cat})")
    else:
        lines.append("    (no calls)")
    lines.append("")

    return "\n".join(lines)


def build_summary_text(doc: dict) -> str:
    """
    Build the whole summary text for a PADL sequences document.
    """
    task_id = doc.get("task_id")
    meta = doc.get("metadata", {}) or {}
    seqs = doc.get("process_sequences", []) or []

    header_lines = []
    header_lines.append("=" * 80)
    header_lines.append("PADL PROCESS SEQUENCE SUMMARY")
    header_lines.append("=" * 80)
    header_lines.append(f"Task ID       : {task_id}")
    header_lines.append(f"Sample        : {meta.get('sample_name')}")
    header_lines.append(f"SHA256        : {meta.get('sha256')}")
    header_lines.append(f"File type     : {meta.get('file_type')}")
    header_lines.append(f"Analysis start: {meta.get('analysis_start')}")
    header_lines.append(f"Analysis end  : {meta.get('analysis_end')}")
    header_lines.append("")
    header_lines.append(f"Total process sequences: {len(seqs)}")
    header_lines.append("=" * 80)
    header_lines.append("")

    body_parts = []
    for i, seq in enumerate(seqs):
        body_parts.append(summarize_process_sequence(seq, i))

    return "\n".join(header_lines + body_parts)


def main():
    """
    Usage:

      python3 padl_summary.py
          -> uses /opt/CAPEv2/storage/analyses/latest
             and reads padl_latest_sequences.json
             writes padl_latest_summary.txt

      python3 padl_summary.py latest
          -> same as above

      python3 padl_summary.py /opt/CAPEv2/storage/analyses/27
          -> reads padl_27_sequences.json, writes padl_27_summary.txt

      python3 padl_summary.py /path/to/taskdir /path/to/padl_sequences.json
          -> explicit JSON path
    """
    args = sys.argv[1:]

    # Decide which task directory we're working on
    if not args or args[0].lower() == "latest":
        task_dir = ANALYSES_ROOT / "latest"
    else:
        task_dir = Path(args[0]).resolve()

    if not task_dir.exists() or not task_dir.is_dir():
        print(f"[!] Task directory is invalid: {task_dir}", file=sys.stderr)
        sys.exit(1)

    # Optional explicit JSON path
    if len(args) >= 2:
        json_path = Path(args[1]).resolve()
    else:
        json_path = None

    try:
        doc, json_path_resolved = load_padl_sequences(task_dir, json_path)
    except Exception as e:
        print(f"[!] Failed to load PADL sequences JSON: {e}", file=sys.stderr)
        sys.exit(1)

    summary_text = build_summary_text(doc)

    leaf = task_dir.name
    out_path = task_dir / f"padl_{leaf}_summary.txt"
    with out_path.open("w", encoding="utf-8") as f:
        f.write(summary_text)

    print(f"[*] Task directory      : {task_dir}")
    print(f"[*] Sequences JSON      : {json_path_resolved}")
    print(f"[*] Total sequences     : {len(doc.get('process_sequences', []))}")
    print(f"[*] Wrote summary TXT   : {out_path}")


if __name__ == "__main__":
    main()
