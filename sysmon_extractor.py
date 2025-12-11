#!/usr/bin/env python3
import json
from pathlib import Path
from collections import Counter

# -------------------------------------------------------------------
# CONFIG - adjust if needed
# -------------------------------------------------------------------

# Root of the removable media where each subfolder contains one or more Sysmon JSON files
SYSMON_ROOT = Path("/media/dkski0302/NEW VOLUME/evtx_sysmon")

# Where to write the compiled pattern report (TEXT file)
OUTPUT_DIR = Path("/media/dkski0302/reports/Local/SYSMON")
OUTPUT_REPORT = OUTPUT_DIR / "sysmon_pattern_report.txt"

# N-gram sizes for sequence analysis
NGRAM_SIZES = [2, 3, 4]


# -------------------------------------------------------------------
# Helpers
# -------------------------------------------------------------------

def load_sysmon_json(path: Path):
    """Load a Sysmon JSON file (array of events), handling UTF-8 BOM."""
    try:
        # NOTE: utf-8-sig strips BOM if present
        with path.open("r", encoding="utf-8-sig") as f:
            data = json.load(f)
        if isinstance(data, list):
            return data
        else:
            print(f"[!] {path} is not a JSON array, skipping.")
            return []
    except Exception as e:
        print(f"[!] Failed to load {path}: {e}")
        return []


def get_subdirs(root: Path):
    """Return all subdirectories under root, sorted by name."""
    if not root.is_dir():
        print(f"[!] Sysmon root does not exist: {root}")
        return []
    dirs = [d for d in root.iterdir() if d.is_dir()]
    dirs.sort(key=lambda p: p.name)
    return dirs


def build_token(event: dict) -> str:
    """
    Build a compact sequence token per event.
    For PADL-style correlation, focus on TechniqueId + EventId.

    token format: "Txxxx|E<EventId>" or "NO_TID|E<EventId>"
    """
    tech = event.get("TechniqueId") or "NO_TID"
    eid = event.get("EventId")
    eid_str = str(eid) if eid is not None else "NA"
    return f"{tech}|E{eid_str}"


def sort_events(events):
    """
    Sort events by TimeCreated (string) and then by RecordId.
    TimeCreated is ISO-like; lexical sort is good enough for ordering.
    """
    def key_fn(e):
        t = e.get("TimeCreated") or ""
        rid = e.get("RecordId")
        try:
            rid_int = int(rid) if rid is not None else 0
        except Exception:
            rid_int = 0
        return (t, rid_int)

    return sorted(events, key=key_fn)


def generate_ngrams(tokens, n):
    """Yield n-grams (as tuples) from a list of tokens."""
    if len(tokens) < n:
        return
    for i in range(len(tokens) - n + 1):
        yield tuple(tokens[i : i + n])


# -------------------------------------------------------------------
# Main analysis
# -------------------------------------------------------------------

def analyze_sysmon_sequences():
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    subdirs = get_subdirs(SYSMON_ROOT)
    if not subdirs:
        print("[!] No subdirectories found; nothing to do.")
        return

    # Global counters
    technique_counts = Counter()
    eventid_counts = Counter()
    ngram_counts = {n: Counter() for n in NGRAM_SIZES}

    # Per-file summaries
    file_summaries = []

    total_events = 0

    for d in subdirs:
        # All .json files in this subdirectory
        json_files = sorted(d.glob("*.json"))
        if not json_files:
            print(f"[!] No .json files found in {d}")
            continue

        for json_path in json_files:
            events = load_sysmon_json(json_path)
            if not events:
                continue

            events_sorted = sort_events(events)
            tokens = []

            file_techniques = Counter()
            file_eventids = Counter()

            for e in events_sorted:
                # Technique / EventId frequency
                tech = e.get("TechniqueId") or "NO_TID"
                eid = e.get("EventId")

                technique_counts[tech] += 1
                file_techniques[tech] += 1

                if eid is not None:
                    eventid_counts[str(eid)] += 1
                    file_eventids[str(eid)] += 1

                # Sequence token
                token = build_token(e)
                tokens.append(token)

            # N-grams for this file
            for n in NGRAM_SIZES:
                for gram in generate_ngrams(tokens, n):
                    ngram_counts[n][gram] += 1

            total_events += len(events_sorted)

            file_summaries.append({
                "folder": d.name,
                "file": json_path.name,
                "event_count": len(events_sorted),
                "techniques": file_techniques,
                "eventids": file_eventids,
            })

    # ----------------------------------------------------------------
    # Write report (TEXT)
    # ----------------------------------------------------------------
    with OUTPUT_REPORT.open("w", encoding="utf-8") as f:
        f.write("=" * 80 + "\n")
        f.write("SYSMON TECHNIQUE / SEQUENCE PATTERN REPORT\n")
        f.write("=" * 80 + "\n\n")

        f.write(f"Sysmon JSON root directory: {SYSMON_ROOT}\n")
        f.write(f"Number of JSON files       : {len(file_summaries)}\n")
        f.write(f"Total events analyzed      : {total_events}\n")
        f.write("\n\n")

        # Per-file summary
        f.write("PER-FILE SUMMARY (BY FOLDER AND FILE)\n")
        f.write("-" * 80 + "\n\n")
        for s in file_summaries:
            f.write(f"Folder: {s['folder']}  |  File: {s['file']}\n")
            f.write(f"  Events     : {s['event_count']}\n")

            top_techs = s["techniques"].most_common(5)
            if top_techs:
                f.write("  Top Techniques:\n")
                for tech, cnt in top_techs:
                    f.write(f"    {tech:10s} -> {cnt}\n")

            top_eids = s["eventids"].most_common(5)
            if top_eids:
                f.write("  Top EventIds:\n")
                for eid, cnt in top_eids:
                    f.write(f"    {eid:5s} -> {cnt}\n")
            f.write("\n")
        f.write("\n\n")

        # Global technique counts
        f.write("GLOBAL TECHNIQUE FREQUENCIES\n")
        f.write("-" * 80 + "\n\n")
        for tech, cnt in technique_counts.most_common():
            f.write(f"{tech:10s} -> {cnt}\n")
        f.write("\n\n")

        # Global EventId counts
        f.write("GLOBAL SYSMON EVENTID FREQUENCIES\n")
        f.write("-" * 80 + "\n\n")
        for eid, cnt in eventid_counts.most_common():
            f.write(f"EventId {eid:5s} -> {cnt}\n")
        f.write("\n\n")

        # N-gram patterns
        for n in NGRAM_SIZES:
            f.write(f"TOP {n}-GRAM SEQUENCES (TechniqueId|EventId)\n")
            f.write("-" * 80 + "\n\n")
            for gram, cnt in ngram_counts[n].most_common(50):
                seq_str = "  ->  ".join(gram)
                f.write(f"{cnt:5d}  {seq_str}\n")
            f.write("\n\n")

    print(f"[+] Sysmon pattern report written to: {OUTPUT_REPORT}")


if __name__ == "__main__":
    analyze_sysmon_sequences()
