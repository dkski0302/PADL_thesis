#!/usr/bin/env python3
import json
import sys
from pathlib import Path

# Root CAPE analyses directory (directories like 1, 2, 27, and the "latest" symlink)
ANALYSES_ROOT = Path("/opt/CAPEv2/storage/analyses")


# ----------------- JSON SEARCH HELPERS ----------------- #

def _extract_process_sequences(container):
    """Try to pull a list of process sequences from a container."""
    # If it's already a list, assume it's the sequences
    if isinstance(container, list):
        return container

    if isinstance(container, dict):
        # Most common: {"process_sequences": [ ... ]}
        if isinstance(container.get("process_sequences"), list):
            return container["process_sequences"]

        # Variants like "process_sequence" or "sequences"
        for key in ("process_sequence", "sequences", "padl_sequences"):
            if isinstance(container.get(key), list):
                return container[key]

    return None


def _search_for_padl_sequences(obj):
    """
    Recursively search the whole report.json for a PADL-like structure:
    something containing process sequences (pid, module_name, module_path, etc.).

    Priority:
      - Any dict with key 'padl_sequences'
      - Any dict/list where _extract_process_sequences() returns a list
    """
    # 1) If this object is a dict, check for "padl_sequences" directly
    if isinstance(obj, dict):
        if "padl_sequences" in obj:
            seqs = _extract_process_sequences(obj["padl_sequences"])
            if isinstance(seqs, list) and seqs:
                return seqs

        # Also check if this dict itself looks like a sequence container
        seqs_here = _extract_process_sequences(obj)
        if isinstance(seqs_here, list) and seqs_here:
            return seqs_here

        # Recurse into values
        for v in obj.values():
            found = _search_for_padl_sequences(v)
            if found:
                return found

    # 2) If it's a list, recurse into each element
    if isinstance(obj, list):
        for item in obj:
            found = _search_for_padl_sequences(item)
            if found:
                return found

    return None


def find_padl_sequences(report: dict):
    """
    Public wrapper: return a list of process sequence dicts or [].
    """
    seqs = _search_for_padl_sequences(report)
    if isinstance(seqs, list):
        # Only keep dict-like entries
        return [s for s in seqs if isinstance(s, dict)]
    return []


def normalize_sequence(seq: dict) -> dict:
    """
    Normalize a single PADL sequence entry into a compact, PADL-friendly format.

    Output per process:
    {
      "pid": ...,
      "parent_pid": ...,
      "process_name": ...,
      "module_path": ...,
      "sequence_length": N,
      "api_sequence": [ "NtTestAlert", "LdrLoadDll", ... ],
      "events": [
        {
          "idx": 0,
          "timestamp": "...",
          "api": "NtTestAlert",
          "category": "threading",
          "mitre_techniques": [...]
        },
        ...
      ]
    }
    """

    pid = (
        seq.get("pid")
        or seq.get("process_id")
        or seq.get("ProcessIdentifier")
        or seq.get("processId")
    )

    parent_pid = (
        seq.get("parent_pid")
        or seq.get("ppid")
        or seq.get("ParentProcessIdentifier")
        or seq.get("parentId")
    )

    process_name = (
        seq.get("process_name")
        or seq.get("module_name")
        or seq.get("image")
        or seq.get("Image")
        or seq.get("ProcessName")
    )

    module_path = (
        seq.get("module_path")
        or seq.get("path")
        or seq.get("ModulePath")
        or seq.get("image_path")
        or seq.get("ImagePath")
    )

    # Possible keys where per-sequence events live
    events_container = (
        seq.get("events")
        or seq.get("calls")
        or seq.get("sequence")
        or seq.get("api_calls")
        or []
    )

    # 1) Collect events with their original index so we can sort but retain ordering
    tmp_events = []
    if isinstance(events_container, list):
        for idx, ev in enumerate(events_container):
            if not isinstance(ev, dict):
                continue

            timestamp = ev.get("timestamp") or ev.get("time") or ev.get("T")
            api = ev.get("api") or ev.get("ApiName") or ev.get("name")
            category = ev.get("category") or ev.get("Category")

            # MITRE info if present, otherwise empty list
            mitre = (
                ev.get("mitre")
                or ev.get("mitre_techniques")
                or ev.get("attack")
                or ev.get("ATTCK")
                or []
            )

            tmp_events.append({
                "orig_idx": idx,
                "timestamp": timestamp,
                "api": api,
                "category": category,
                "mitre_techniques": mitre,
            })

    # 2) Sort by timestamp if present, otherwise fallback to original index
    def _sort_key(e):
        ts = e.get("timestamp")
        if ts is None:
            # No timestamp, keep relative order
            return ("~", e["orig_idx"])
        return (str(ts), e["orig_idx"])

    tmp_events.sort(key=_sort_key)

    # 3) Build final api_sequence and light-weight events list
    api_sequence = []
    events_out = []

    for new_idx, ev in enumerate(tmp_events):
        api_sequence.append(ev["api"])
        events_out.append({
            "idx": new_idx,
            "timestamp": ev["timestamp"],
            "api": ev["api"],
            "category": ev["category"],
            "mitre_techniques": ev["mitre_techniques"],
        })

    return {
        "pid": pid,
        "parent_pid": parent_pid,
        "process_name": process_name,
        "module_path": module_path,
        "sequence_length": len(api_sequence),
        "api_sequence": api_sequence,
        "events": events_out,
    }


def build_padl_sequences_doc(task_dir: Path) -> dict:
    """
    Build a PADL sequences-only document for one analysis:

    {
      "task_id": "27",
      "metadata": {...},
      "process_sequences": [ ... ]
    }
    """
    report_path = task_dir / "reports" / "report.json"
    if not report_path.exists():
        raise FileNotFoundError(f"report.json not found at: {report_path}")

    with report_path.open("r", encoding="utf-8") as f:
        report = json.load(f)

    info = report.get("info", {}) or {}
    target = report.get("target", {}) or {}
    target_file = target.get("file", {}) or {}

    task_id = str(info.get("id") or task_dir.name)

    metadata = {
        "sample_name": target_file.get("name") or target.get("name"),
        "sha256": target_file.get("sha256") or target.get("sha256"),
        "file_type": target_file.get("type") or target.get("type"),
        "analysis_start": info.get("started"),
        "analysis_end": info.get("ended"),
    }

    raw_sequences = find_padl_sequences(report)
    process_sequences = [normalize_sequence(s) for s in raw_sequences]

    return {
        "task_id": task_id,
        "metadata": metadata,
        "process_sequences": process_sequences,
    }


# ----------------- MAIN ENTRYPOINT ----------------- #

def main():
    """
    Usage:

      python3 padl_extractor.py
          -> uses /opt/CAPEv2/storage/analyses/latest
             and writes padl_<leaf>_sequences.json inside *that* dir

      python3 padl_extractor.py latest
          -> same as above

      python3 padl_extractor.py /opt/CAPEv2/storage/analyses/27
          -> uses that task dir and writes padl_27_sequences.json there

      python3 padl_extractor.py /path/to/taskdir /path/to/output.json
          -> explicit override of output path
    """
    args = sys.argv[1:]

    # Decide which task directory we're working on
    if not args or args[0].lower() == "latest":
        task_dir = ANALYSES_ROOT / "latest"  # use the symlink directly
    else:
        task_dir = Path(args[0]).resolve()

    if not task_dir.exists():
        print(f"[!] Task directory does not exist: {task_dir}", file=sys.stderr)
        sys.exit(1)

    if not task_dir.is_dir():
        print(f"[!] Task path is not a directory: {task_dir}", file=sys.stderr)
        sys.exit(1)

    # Use the leaf name of the directory (e.g., '27' or 'latest')
    task_leaf = task_dir.name

    # Default output path: padl_<leaf>_sequences.json in the same directory
    if len(args) >= 2:
        out_path = Path(args[1]).resolve()
    else:
        out_path = task_dir / f"padl_{task_leaf}_sequences.json"

    try:
        padl_doc = build_padl_sequences_doc(task_dir)
    except Exception as e:
        print(f"[!] Failed to build PADL sequences doc from {task_dir}: {e}", file=sys.stderr)
        raise

    out_path.parent.mkdir(parents=True, exist_ok=True)

    with out_path.open("w", encoding="utf-8") as f:
        json.dump(padl_doc, f, indent=2, sort_keys=False)

    seq_count = len(padl_doc.get("process_sequences", []))

    print(f"[*] Task directory      : {task_dir}")
    print(f"[*] Task id             : {padl_doc.get('task_id')}")
    print(f"[*] Process sequences   : {seq_count}")
    print(f"[*] Wrote PADL JSON     : {out_path}")

    if seq_count == 0:
        print("[!] WARNING: No PADL process sequences found. "
              "Double-check the padl_sequences → process_sequences structure in report.json.")


if __name__ == "__main__":
    main()
