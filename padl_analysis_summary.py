#!/usr/bin/env python3
"""
PADL + Sysmon AI-Style Analysis Summary

This script:
  - Parses a Sysmon malicious n-gram pattern file with PATTERN FAMILY / [x.y] blocks.
  - For each pattern, finds the first line that looks like an n-gram:
        Txxxx(.xxx)?|Eyy -> Txxxx|Eyy -> ...
    and treats that as the behavior/API sequence.
  - Derives MITRE techniques and Sysmon EventIds directly from the pattern block
    (no dependence on "Techniques (in order):" / "Events (in order):").
  - Parses the PADL pattern report, extracts MITRE IDs, Sysmon events, and
    sequence-like lines.
  - Connects Sysmon behavior families to PADL (shared MITRE, events, and sequences).
  - Outputs a human-readable, sectioned summary that includes explicit
    API/behavior sequences by behavior category.

Input:
  - /media/dkski0302/reports/Network/sysmon_malicious_ngrams.txt
  - /media/dkski0302/reports/Network/padl_pattern_report.txt

Output:
  - /media/dkski0302/reports/Network/padl_sysmon_ai_style_summary.txt
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from textwrap import fill, indent
from typing import Dict, List, Optional, Set
import re

# -------------------------------------------------------------------
# CONFIG
# -------------------------------------------------------------------

SYSMON_PATH = Path("/media/dkski0302/reports/Network/sysmon_malicious_ngrams.txt")
PADL_PATH = Path("/media/dkski0302/reports/Network/padl_pattern_report.txt")
OUTPUT_PATH = Path("/media/dkski0302/reports/Network/padl_sysmon_ai_style_summary.txt")

WRAP_WIDTH = 100
MAX_CONTEXT_SNIPPETS_PER_TECH = 3

# -------------------------------------------------------------------
# REGEXES / CONSTANTS
# -------------------------------------------------------------------

MITRE_REGEX = re.compile(r"T\d{4}(?:\.\d{3})?")
SYSMON_EVENT_REGEX = re.compile(r"\bE(\d{1,3})\b")

FAMILY_HEADER_RE = re.compile(r"^PATTERN FAMILY\s+\d+\s+[-–]\s+.*")
PATTERN_HEADER_RE = re.compile(r"^\[(\d+\.\d+)]\s+(.*)$")

# High-level behavior buckets
BEHAVIOR_CATEGORIES: Dict[str, Set[str]] = {
    "injection": {"T1055", "T1055.001"},
    "log_tampering": {"T1070", "T1070.001"},
    "persistence": {"T1543", "T1543.003", "T1053", "T1574", "T1574.002", "T1574.010"},
    "masquerading": {"T1036"},
    "proxy_execution": {"T1197", "T1218", "T1218.011"},
    "discovery": {"T1083"},
    "execution_script": {"T1059", "T1059.001", "T1059.003"},
}

# Sysmon event semantics
SYSMON_EVENT_LABELS: Dict[str, str] = {
    "1": "ProcessCreate",
    "3": "NetworkConnect",
    "5": "ProcessTerminate",
    "7": "ImageLoaded",
    "8": "CreateRemoteThread",
    "10": "ProcessAccess",
    "11": "FileCreate",
    "12": "RegistryObjectCreateDelete",
    "13": "RegistryValueSet",
    "17": "PipeEvent",
    "22": "DNS Query",
    "26": "FileDelete",
    "29": "FileDeleteDetected",
}

# -------------------------------------------------------------------
# DATA CLASSES
# -------------------------------------------------------------------

@dataclass
class SysmonPattern:
    pattern_id: str
    family_name: str
    title: str
    ngram: str  # raw "Tech|E -> Tech|E -> ..." string
    techniques: List[str] = field(default_factory=list)
    events: List[str] = field(default_factory=list)  # Sysmon event IDs as strings, e.g. ["11", "13"]
    behavior_summary: str = ""

    def behavior_categories(self) -> Set[str]:
        cats: Set[str] = set()
        for tech in self.techniques:
            base = tech.split(".")[0]
            for cat, tech_set in BEHAVIOR_CATEGORIES.items():
                if tech in tech_set or base in tech_set:
                    cats.add(cat)
        return cats


@dataclass
class SysmonCorpus:
    families: Dict[str, List[str]] = field(default_factory=dict)
    patterns: Dict[str, SysmonPattern] = field(default_factory=dict)

    def all_mitre(self) -> List[str]:
        techs: Set[str] = set()
        for p in self.patterns.values():
            techs.update(p.techniques)
        return sorted(techs)

    def all_events(self) -> List[str]:
        evts: Set[str] = set()
        for p in self.patterns.values():
            evts.update(p.events)
        return sorted(evts, key=lambda x: int(x))

    def patterns_for_technique(self, t: str) -> List[SysmonPattern]:
        return [p for p in self.patterns.values() if t in p.techniques]


@dataclass
class PadlSection:
    level: int
    title: str
    lines: List[str]


@dataclass
class PadlDocument:
    sections: List[PadlSection]
    raw_text: str

    def distinct_mitre(self) -> List[str]:
        return sorted(set(MITRE_REGEX.findall(self.raw_text)))

    def sysmon_events(self) -> List[str]:
        return sorted(set(SYSMON_EVENT_REGEX.findall(self.raw_text)), key=lambda x: int(x))

    def find_context_for_tech(self, technique: str, max_snippets: int = 3) -> List[str]:
        lines = self.raw_text.splitlines()
        snippets: List[str] = []
        for idx, line in enumerate(lines):
            if technique in line:
                start = max(0, idx - 1)
                end = min(len(lines), idx + 2)
                snippet = "\n".join(lines[start:end]).strip()
                if snippet and snippet not in snippets:
                    snippets.append(snippet)
                if len(snippets) >= max_snippets:
                    break
        return snippets

# -------------------------------------------------------------------
# UTILS
# -------------------------------------------------------------------

def wrap(text: str) -> str:
    return "\n".join(fill(line, width=WRAP_WIDTH) for line in text.splitlines())

def read_text(path: Path) -> str:
    if not path.exists():
        raise FileNotFoundError(f"File not found: {path}")
    return path.read_text(encoding="utf-8", errors="replace")

def map_tech_to_behavior_categories(tech: str) -> Set[str]:
    base = tech.split(".")[0]
    cats: Set[str] = set()
    for cat, techs in BEHAVIOR_CATEGORIES.items():
        if tech in techs or base in techs:
            cats.add(cat)
    return cats

def build_behavior_category_index(corpus: SysmonCorpus) -> Dict[str, List[SysmonPattern]]:
    idx: Dict[str, List[SysmonPattern]] = {}
    for p in corpus.patterns.values():
        cats = p.behavior_categories()
        if not cats:
            continue
        for c in cats:
            idx.setdefault(c, []).append(p)
    return idx

def summarize_behavior_category(cat: str) -> str:
    if cat == "injection":
        return "Process injection chains, typically involving ProcessAccess (E10) and often PipeEvent (E17)."
    if cat == "log_tampering":
        return "Indicator removal and log/data cleanup activity, often linked to FileDelete/FileDeleteDetected (E26/E29)."
    if cat == "persistence":
        return ("Persistence via scheduled tasks (T1053), hijacked service binaries (T1574.010), "
                "or DLL search order hijacking (T1574.002), indicated by FileCreate (E11), "
                "RegistryValueSet (E13), and ImageLoaded (E7) patterns.")
    if cat == "masquerading":
        return "Masqueraded or renamed binaries (T1036) that act as a host process for malicious behavior."
    if cat == "proxy_execution":
        return "Proxy and LOLBAS-style execution (T1197, T1218.*), abusing signed binaries to run payloads."
    if cat == "discovery":
        return "File/directory discovery (T1083) that precedes follow-on objectives such as exfiltration."
    if cat == "execution_script":
        return "Script-based execution via PowerShell or WSH (T1059.*) bridging into injection or persistence."
    return "Behavioral category derived from common MITRE techniques."

# -------------------------------------------------------------------
# SYSMON PATTERN PARSER (FROM ORIGINAL FILE)
# -------------------------------------------------------------------

def split_sysmon_into_blocks(text: str) -> List[Dict[str, List[str]]]:
    """
    Split Sysmon malicious n-gram file into blocks:
      - 'family' blocks: PATTERN FAMILY ... line
      - 'pattern' blocks: [x.y] pattern header + following lines

    Returns a list of dicts: { 'type': 'family'|'pattern', 'header': str, 'lines': [str, ...] }
    """
    blocks: List[Dict[str, List[str]]] = []
    current_block: Optional[Dict[str, List[str]]] = None

    for raw_line in text.splitlines():
        line = raw_line.rstrip("\n")

        if FAMILY_HEADER_RE.match(line.strip()):
            if current_block is not None:
                blocks.append(current_block)
            current_block = {"type": "family", "header": line, "lines": []}

        elif PATTERN_HEADER_RE.match(line.strip()):
            if current_block is not None:
                blocks.append(current_block)
            current_block = {"type": "pattern", "header": line, "lines": []}

        else:
            if current_block is None:
                continue
            current_block["lines"].append(line)

    if current_block is not None:
        blocks.append(current_block)

    return blocks


def parse_sysmon_ngrams(text: str) -> SysmonCorpus:
    """
    Robust parser for your original sysmon_malicious_ngrams.txt:

    For each [x.y] pattern block:
      - pattern_id: from header [x.y]
      - title: text after header
      - ngram: first line in block that contains an arrow (->, →, ⇒) and a '|' (Tech|Event)
      - techniques: any Txxxx(.xxx) found anywhere in the block
      - events: any E## found anywhere in the block
      - behavior_summary: the rest of the lines (non-empty) except the ngram line

    This avoids relying on "N-gram:" / "Techniques (in order):" / "Events (in order):" labels.
    """
    blocks = split_sysmon_into_blocks(text)
    corpus = SysmonCorpus()
    current_family_name: Optional[str] = None

    for block in blocks:
        btype = block["type"]
        header = block["header"]
        lines = block["lines"]

        if btype == "family":
            current_family_name = header.strip()
            corpus.families.setdefault(current_family_name, [])
            continue

        # Pattern block
        m = PATTERN_HEADER_RE.match(header.strip())
        if not m:
            continue

        pattern_id = m.group(1)
        title = m.group(2).strip()
        family_name = current_family_name or "Uncategorized"

        block_text = "\n".join(lines)

        # All techniques and events in this block
        techniques = sorted(set(MITRE_REGEX.findall(block_text)))
        events = sorted(set(SYSMON_EVENT_REGEX.findall(block_text)), key=lambda x: int(x))

        # First line with arrow and '|' is the n-gram behavior sequence
        ngram_line = ""
        for l in lines:
            s = l.strip()
            if not s:
                continue
            if ("->" in s or "→" in s or "⇒" in s) and "|" in s:
                ngram_line = s
                break

        # Behavior summary = all non-empty lines except the n-gram line
        behavior_lines: List[str] = []
        for l in lines:
            if l.strip() == ngram_line.strip():
                continue
            if l.strip():
                behavior_lines.append(l.strip())
        behavior_summary = "\n".join(behavior_lines).strip()

        p = SysmonPattern(
            pattern_id=pattern_id,
            family_name=family_name,
            title=title,
            ngram=ngram_line,
            techniques=techniques,
            events=events,
            behavior_summary=behavior_summary,
        )

        corpus.patterns[pattern_id] = p
        corpus.families.setdefault(family_name, []).append(pattern_id)

    return corpus


def format_ngram_with_events(ngram: str) -> str:
    """
    Turn a raw n-gram like:
        T1055.001|E10 -> NO_TID|E17 -> T1574.010|E11
    into:
        T1055.001|E10(ProcessAccess) -> NO_TID|E17(PipeEvent) -> T1574.010|E11(FileCreate)
    where event semantics are known.
    """
    if not ngram:
        return ""

    parts: List[str] = []
    for token in ngram.split("->"):
        t = token.strip()
        if "|" in t:
            tech, evt = [x.strip() for x in t.split("|", 1)]
            evt_id = evt[1:] if evt.startswith("E") else evt
            label = SYSMON_EVENT_LABELS.get(evt_id, "")
            if label:
                parts.append(f"{tech}|{evt}({label})")
            else:
                parts.append(f"{tech}|{evt}")
        else:
            parts.append(t)
    return " -> ".join(parts)

# -------------------------------------------------------------------
# PADL REPORT PARSER
# -------------------------------------------------------------------

def parse_padl_document(text: str) -> PadlDocument:
    """
    Treat lines starting with '#' as section headers and group everything
    else into sections.
    """
    sections: List[PadlSection] = []
    current_title = "Document"
    current_level = 1
    current_lines: List[str] = []

    for raw_line in text.splitlines():
        if raw_line.startswith("#"):
            m = re.match(r"^(#+)\s*(.*)$", raw_line)
            if m:
                if current_lines:
                    sections.append(PadlSection(level=current_level, title=current_title, lines=current_lines))
                    current_lines = []
                hashes = m.group(1)
                title = m.group(2).strip() or "Untitled"
                current_level = len(hashes)
                current_title = title
                continue
        current_lines.append(raw_line)

    if current_lines:
        sections.append(PadlSection(level=current_level, title=current_title, lines=current_lines))

    return PadlDocument(sections=sections, raw_text=text)

# -------------------------------------------------------------------
# PADL SEQUENCE EXTRACTION
# -------------------------------------------------------------------

def extract_sequence_lines(text: str, max_len: int = 300) -> List[str]:
    """
    Extract PADL sequence-like lines (behavior chains), but only keep lines that:
      - contain an arrow (->, →, ⇒) AND
      - also contain either:
          * a MITRE technique (Txxxx),
          * or a Sysmon event (E##),
          * or a '|E##' token.
    This avoids grabbing every random arrow in the document.
    """
    seq_lines: List[str] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if len(line) > max_len:
            continue
        if "->" not in line and "→" not in line and "⇒" not in line:
            continue

        has_mitre = bool(MITRE_REGEX.search(line))
        has_evt = bool(SYSMON_EVENT_REGEX.search(line)) or "|E" in line

        if not (has_mitre or has_evt):
            continue

        seq_lines.append(line)

    # Deduplicate while preserving order
    seen: Set[str] = set()
    uniq: List[str] = []
    for s in seq_lines:
        if s not in seen:
            seen.add(s)
            uniq.append(s)
    return uniq

# -------------------------------------------------------------------
# SUMMARY GENERATION
# -------------------------------------------------------------------

def generate_summary(sys_corpus: SysmonCorpus, padl_doc: PadlDocument) -> str:
    sys_mitre = sys_corpus.all_mitre()
    padl_mitre = padl_doc.distinct_mitre()
    shared_mitre = sorted(set(sys_mitre) & set(padl_mitre))

    sys_events = sys_corpus.all_events()
    padl_events = padl_doc.sysmon_events()
    shared_events = sorted(set(sys_events) & set(padl_events), key=lambda x: int(x))

    behavior_index = build_behavior_category_index(sys_corpus)

    # Sysmon sequences: per-pattern API/behavior n-grams
    sys_sequences = [p.ngram for p in sys_corpus.patterns.values() if p.ngram]

    # PADL sequences
    padl_sequences = extract_sequence_lines(padl_doc.raw_text)

    # Map PADL sequences to behavior categories using MITRE tags inside each line
    padl_seq_by_cat: Dict[str, List[str]] = {}
    for seq in padl_sequences:
        techs = MITRE_REGEX.findall(seq)
        cats: Set[str] = set()
        for t in techs:
            cats |= map_tech_to_behavior_categories(t)
        if not cats:
            continue
        for c in cats:
            padl_seq_by_cat.setdefault(c, []).append(seq)

    lines: List[str] = []

    # ------------------------------------------------------------------
    # 1. Overview
    # ------------------------------------------------------------------
    lines.append("# PADL + Sysmon Integrated Behavior/Sequence Analysis")
    lines.append("")
    lines.append("## 1. High-Level Overview")
    lines.append("")
    lines.append(wrap(
        "This summary fuses two sources of information: (1) a Sysmon malicious n-gram pattern file that "
        "encodes concrete process/file/registry/IPC behavior sequences, and (2) the PADL pattern report, "
        "which describes policy-adaptive detection using behavioral and sequence-based telemetry. "
        "The goal is to surface the actual behavior/API sequences that are most indicative of malicious "
        "activity and show how PADL can leverage them."
    ))
    lines.append("")
    lines.append("- Sysmon malicious n-gram file:")
    lines.append(f"  - Path: {SYSMON_PATH}")
    lines.append(f"  - Pattern families: {len(sys_corpus.families)}")
    lines.append(f"  - Patterns parsed: {len(sys_corpus.patterns)}")
    lines.append(f"  - Distinct MITRE techniques: {len(sys_mitre)} ({', '.join(sys_mitre) if sys_mitre else 'none'})")
    lines.append(f"  - Distinct Sysmon event IDs: {len(sys_events)} ({', '.join('E'+e for e in sys_events) if sys_events else 'none'})")
    lines.append("")
    lines.append("- PADL pattern report file:")
    lines.append(f"  - Path: {PADL_PATH}")
    lines.append(f"  - Distinct MITRE techniques: {len(padl_mitre)} ({', '.join(padl_mitre) if padl_mitre else 'none'})")
    lines.append(f"  - Distinct Sysmon-style event IDs: {len(padl_events)} ({', '.join('E'+e for e in padl_events) if padl_events else 'none'})")
    lines.append("")
    lines.append("- Shared MITRE techniques between Sysmon and PADL:")
    lines.append(f"  - Count: {len(shared_mitre)}")
    lines.append(f"  - {', '.join(shared_mitre) if shared_mitre else 'none'}")
    lines.append("")
    lines.append("- Shared Sysmon event IDs between Sysmon and PADL:")
    lines.append(f"  - Count: {len(shared_events)}")
    lines.append(f"  - {', '.join('E'+e for e in shared_events) if shared_events else 'none'}")
    lines.append("")
    lines.append("- Sequence-like patterns detected:")
    lines.append(f"  - Sysmon per-pattern n-gram behavior sequences: {len(sys_sequences)}")
    lines.append(f"  - PADL filtered sequence-like lines: {len(padl_sequences)}")
    lines.append("")

    # ------------------------------------------------------------------
    # 2. Sysmon behavioral families with explicit API/behavior sequences
    # ------------------------------------------------------------------
    lines.append("## 2. Sysmon Behavioral Families and API-Level Sequences")
    lines.append("")
    lines.append(wrap(
        "The Sysmon malicious n-gram file groups patterns into families. Each pattern contains an n-gram: "
        "a short chain of TechniqueId|EventId pairs that maps directly to concrete behavior (e.g., file "
        "create, registry write, process access, named pipe IPC). These sequences are the core behavioral "
        "atoms PADL should reason over."
    ))
    lines.append("")

    sorted_cats = sorted(behavior_index.keys())
    if not sorted_cats:
        lines.append(wrap(
            "No behavior categories could be inferred from the current Sysmon pattern file. This usually "
            "means either there are no MITRE tags (Txxxx) in the patterns or everything is tagged as NO_TID. "
            "Once techniques are present, this section will organize them into injection, persistence, "
            "log_tampering, etc."
        ))
        lines.append("")
    else:
        for idx_cat, cat in enumerate(sorted_cats, start=1):
            patterns = behavior_index[cat]
            if not patterns:
                continue
            # dedupe patterns by id
            unique = {p.pattern_id: p for p in patterns}
            exemplars = list(unique.values())[:5]

            lines.append(f"### 2.{idx_cat} {cat.upper()} Behavior")
            lines.append("")
            lines.append(wrap(summarize_behavior_category(cat)))
            lines.append("")
            lines.append("Representative Sysmon patterns and API/behavior sequences:")
            lines.append("")
            for p in exemplars:
                tech_str = ", ".join(p.techniques) if p.techniques else "none"
                evt_str = ", ".join("E"+e for e in p.events) if p.events else "none"
                seq_str = format_ngram_with_events(p.ngram) if p.ngram else "(no n-gram sequence captured)"

                lines.append(f"- Pattern [{p.pattern_id}] {p.title}")
                lines.append(f"  - Techniques: {tech_str}")
                lines.append(f"  - Events: {evt_str}")
                lines.append(f"  - API/behavior sequence:")
                lines.append(indent(wrap(seq_str), "    "))
                if p.behavior_summary:
                    lines.append("  - Textual behavior notes:")
                    lines.append(indent(wrap(p.behavior_summary), "    "))
            lines.append("")

    # ------------------------------------------------------------------
    # 3. MITRE ATT&CK alignment
    # ------------------------------------------------------------------
    lines.append("## 3. MITRE ATT&CK Alignment Between Sysmon and PADL")
    lines.append("")
    if not shared_mitre:
        lines.append(wrap(
            "No overlapping MITRE techniques were detected between the Sysmon malicious n-gram file and the "
            "PADL pattern report. Given your note that labeling is not yet complete, this likely reflects "
            "missing explicit MITRE tags in the PADL file rather than a true lack of overlap in behavior."
        ))
        lines.append("")
    else:
        lines.append(wrap(
            "The overlapping techniques below show where PADL is conceptually reasoning about the same "
            "behaviors that the Sysmon sequences encode. For each technique, we summarize Sysmon patterns "
            "and show local PADL context."
        ))
        lines.append("")

        for idx, tech in enumerate(shared_mitre, start=1):
            lines.append(f"### 3.{idx} Technique {tech}")
            lines.append("")
            cats = map_tech_to_behavior_categories(tech)
            if cats:
                lines.append(f"- Inferred behavior categories: {', '.join(sorted(cats))}")
            else:
                lines.append("- Inferred behavior categories: (not mapped to a specific high-level category)")
            lines.append("")
            # Sysmon side
            lines.append("**Sysmon malicious n-gram context**")
            sys_pats = sys_corpus.patterns_for_technique(tech)
            if not sys_pats:
                lines.append("- No Sysmon patterns explicitly reference this technique.")
            else:
                for p in sys_pats[:5]:
                    evt_str = ", ".join("E"+e for e in p.events) if p.events else "none"
                    seq_str = format_ngram_with_events(p.ngram) if p.ngram else "(no sequence)"
                    lines.append(f"- Pattern [{p.pattern_id}] {p.title}")
                    lines.append(f"  - Events: {evt_str}")
                    lines.append(f"  - API/behavior sequence:")
                    lines.append(indent(wrap(seq_str), "    "))
                    if p.behavior_summary:
                        lines.append("  - Behavior:")
                        lines.append(indent(wrap(p.behavior_summary), "    "))
            lines.append("")
            # PADL side
            lines.append("**PADL report context**")
            snippets = padl_doc.find_context_for_tech(tech, max_snippets=MAX_CONTEXT_SNIPPETS_PER_TECH)
            if not snippets:
                lines.append("- No direct textual snippet found in PADL report for this technique.")
            else:
                for j, snip in enumerate(snippets, start=1):
                    lines.append(f"- Snippet {j}:")
                    lines.append(indent(wrap(snip), "  "))
            lines.append("")

    # ------------------------------------------------------------------
    # 4. Events / telemetry
    # ------------------------------------------------------------------
    lines.append("## 4. Sysmon Events and Telemetry Flow")
    lines.append("")
    lines.append(wrap(
        "Sysmon events are where host behavior becomes visible as telemetry (process creation, file writes, "
        "registry changes, named pipes, etc.). The n-gram sequences define short chains of these events that "
        "correspond to higher-level malicious behaviors."
    ))
    lines.append("")
    if shared_events:
        lines.append("Shared Sysmon-style EventIds (in both Sysmon patterns and PADL text):")
        for e in shared_events:
            label = SYSMON_EVENT_LABELS.get(e, "Unknown")
            lines.append(f"- E{e}: {label}")
        lines.append("")
    else:
        lines.append(wrap(
            "No explicit overlapping Sysmon-style event IDs were detected between the Sysmon n-gram patterns "
            "and the PADL file. PADL may still conceptually refer to these events without naming them 'E1', 'E11', etc."
        ))
        lines.append("")

    # ------------------------------------------------------------------
    # 5. Sequenced pattern recognition (this is the PADL-critical part)
    # ------------------------------------------------------------------
    lines.append("## 5. Sequenced Behavior Patterns for PADL")
    lines.append("")
    lines.append(wrap(
        "This section focuses on sequence-level behavior patterns. For each high-value behavior category, "
        "we list Sysmon n-gram sequences (API/behavior level) and any PADL patterns that map to the same "
        "category via MITRE tags. These are the concrete chains PADL should treat as behavior macros."
    ))
    lines.append("")

    if not sorted_cats and not padl_seq_by_cat:
        lines.append(wrap(
            "No categorized sequences are currently available. Once the Sysmon file has MITRE tags and PADL "
            "contains labeled sequences, this section will surface injection, persistence, log tampering, "
            "and proxy-execution chains explicitly."
        ))
        lines.append("")
    else:
        for idx_cat, cat in enumerate(sorted_cats or ["injection", "persistence", "log_tampering"], start=1):
            sys_for_cat = [
                p for p in behavior_index.get(cat, [])
                if p.ngram
            ]
            padl_for_cat = padl_seq_by_cat.get(cat, [])

            if not sys_for_cat and not padl_for_cat:
                continue

            lines.append(f"### 5.{idx_cat} {cat.upper()} Sequence Archetypes")
            lines.append("")
            lines.append(wrap(summarize_behavior_category(cat)))
            lines.append("")

            if sys_for_cat:
                lines.append("**Sysmon API/behavior sequences (per-pattern n-grams):**")
                seen_sys: Set[str] = set()
                for p in sorted(sys_for_cat, key=lambda x: x.pattern_id)[:10]:
                    seq_str = format_ngram_with_events(p.ngram)
                    if not seq_str or seq_str in seen_sys:
                        continue
                    seen_sys.add(seq_str)
                    lines.append(f"- [{p.pattern_id}] {seq_str}")
                lines.append("")
            else:
                lines.append("**Sysmon API/behavior sequences:** none currently classified under this category.")
                lines.append("")

            if padl_for_cat:
                lines.append("**PADL sequence-like patterns (multi-source telemetry):**")
                seen_p: Set[str] = set()
                for s in padl_for_cat:
                    if s in seen_p:
                        continue
                    seen_p.add(s)
                    lines.append(f"- {s}")
                    if len(seen_p) >= 10:
                        break
                lines.append("")
            else:
                lines.append("**PADL sequence-like patterns:** none currently mapped to this category.")
                lines.append("")

            lines.append(wrap(
                "For PADL, these sequences should be turned into labeled behavior macros (e.g., "
                "INJECTION_CHAIN_REG_PRESTAGE_PIPE_IPC, LOG_TAMPERING_DELETE_STORM). The labels then get "
                "weights based on how strongly they correlate with AI-generated polymorphic behavior in the "
                "first 120 seconds of execution."
            ))
            lines.append("")

    # ------------------------------------------------------------------
    # 6. How this plugs into PADL
    # ------------------------------------------------------------------
    lines.append("## 6. Integrating These Sequences into PADL")
    lines.append("")
    lines.append(wrap(
        "At a practical level, each Sysmon n-gram sequence can be treated as a PADL rule template:\n"
        "  - Tokens like T1055.001|E10(ProcessAccess) map directly to API and ETW calls "
        "  - Chains like E13 → E10 → E17 capture how malware behaves over time rather than what bytes it carries\n\n"
        "PADL then becomes a scoring layer on top of these chains. Instead of asking 'does this hash match a "
        "known signature?', PADL asks 'is this sequence of registry writes, process access, named pipe creation, "
        "and log deletion consistent with benign admin tools, or does it match known malicious archetypes?'."
    ))
    lines.append("")
    lines.append(wrap(
        "The next step after this script is to choose a handful of the highest-value sequences in each category "
        "and assign PADL labels and weights. For example, you might treat an injection sequence with registry "
        "pre-staging and named pipe IPC as near-max risk when observed within the early 120-second window."
    ))
    lines.append("")

    return "\n".join(lines)

# -------------------------------------------------------------------
# MAIN
# -------------------------------------------------------------------

def main() -> None:
    sys_text = read_text(SYSMON_PATH)
    padl_text = read_text(PADL_PATH)

    sys_corpus = parse_sysmon_ngrams(sys_text)
    padl_doc = parse_padl_document(padl_text)

    summary = generate_summary(sys_corpus, padl_doc)

    OUTPUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT_PATH.write_text(summary, encoding="utf-8")
    print(f"[+] Sysmon patterns parsed: {len(sys_corpus.patterns)}")
    print(f"[+] Summary written to: {OUTPUT_PATH}")

if __name__ == "__main__":
    main()
