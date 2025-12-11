#!/usr/bin/env python3
import json
from pathlib import Path
from typing import Any, Dict, List
import re

JSON_REPORT_DIR = Path("/media/dkski0302/reports/Network/json_reports")
OUTPUT_DIR = Path("/media/dkski0302/reports/Network/MITRE")

MITRE_ID_RE = re.compile(r"T\d{4}(?:\.\d{3})?")


# ------------------------ Helpers ------------------------

def load_json(path: Path) -> Dict[str, Any]:
    try:
        with path.open("r", encoding="utf-8") as f:
            return json.load(f)
    except Exception as e:
        print(f"[!] Failed to load {path}: {e}")
        return {}


def extract_report_index(path: Path) -> str:
    """Extract numeric part from report#.json for naming output."""
    m = re.search(r"(\d+)", path.stem)
    return m.group(1) if m else path.stem


def to_list(v: Any) -> List[str]:
    if v is None:
        return []
    if isinstance(v, list):
        return [str(x) for x in v]
    return [str(v)]


def get_signatures_section(data: Dict[str, Any]) -> Any:
    """
    Try multiple common locations for signatures:
      - top-level "signatures"
      - "behavior.signatures"
    """
    sigs = data.get("signatures")
    if sigs is not None:
        return sigs
    behavior = data.get("behavior")
    if isinstance(behavior, dict):
        sigs = behavior.get("signatures") or behavior.get("signature")
        if sigs is not None:
            return sigs
    return None


def extract_sample_metadata(data: Dict[str, Any]) -> Dict[str, str]:
    """
    Prefer CAPE's target.file structure, fall back to metadata if needed.
    """
    meta: Dict[str, str] = {
        "sample_name": "unknown",
        "md5": "unknown",
        "sha1": "unknown",
        "sha256": "unknown",
        "sha512": "unknown",
        "file_type": "unknown",
    }

    # Primary: CAPE/Cuckoo target -> file
    target = data.get("target") or {}
    file_info = target.get("file") or {}
    if file_info:
        meta["sample_name"] = file_info.get("name") or meta["sample_name"]
        meta["md5"] = file_info.get("md5") or meta["md5"]
        meta["sha1"] = file_info.get("sha1") or meta["sha1"]
        meta["sha256"] = file_info.get("sha256") or meta["sha256"]
        meta["sha512"] = file_info.get("sha512") or meta["sha512"]
        meta["file_type"] = file_info.get("type") or meta["file_type"]

    # Fallback: metadata section if present
    md = data.get("metadata") or {}
    meta["sample_name"] = md.get("sample_name") or md.get("file_name") or meta["sample_name"]
    meta["sha256"] = md.get("sha256") or md.get("sha26") or meta["sha256"]
    meta["file_type"] = md.get("file_type") or md.get("mime_type") or meta["file_type"]

    return meta


# ------------------------ MITRE extraction ------------------------

def normalize_mitre_entries(mitre_section: Any) -> List[Dict[str, Any]]:
    """
    Normalize the 'mitre_attck' (or 'mitre_attack') section into a flat list of entries with:
      - category
      - t_id / tid
      - ttp_name
      - description
      - signature (from entry or section-level signature)
      - raw
    """
    results: List[Dict[str, Any]] = []

    def handle_item(cat: str, item: Any, default_sig: str = None):
        if not isinstance(item, dict):
            return
        t_id = item.get("t_id") or item.get("tid") or item.get("technique_id")
        ttp_name = item.get("ttp_name") or item.get("TTP_name") or item.get("name")
        desc = item.get("description") or item.get("desc")
        sig = (
            item.get("signature")
            or item.get("rule")
            or item.get("source")
            or default_sig
        )

        results.append({
            "category": cat or item.get("category") or "uncategorized",
            "t_id": t_id,
            "ttp_name": ttp_name,
            "description": desc,
            "signature": sig,
            "raw": item,
        })

    if isinstance(mitre_section, dict):
        # SECTION-LEVEL SIGNATURE (like "flare_capa_persistence")
        section_sig = None
        sig_val = mitre_section.get("signature")
        if isinstance(sig_val, list):
            if len(sig_val) == 1:
                section_sig = str(sig_val[0])
            elif len(sig_val) > 1:
                section_sig = ", ".join(str(s) for s in sig_val)
        elif isinstance(sig_val, str):
            section_sig = sig_val

        # Now iterate categories, but skip the 'signature' key itself
        for cat, value in mitre_section.items():
            if cat == "signature":
                continue
            if isinstance(value, list):
                for item in value:
                    handle_item(cat, item, default_sig=section_sig)
            else:
                handle_item(cat, value, default_sig=section_sig)

    elif isinstance(mitre_section, list):
        # Rare case: list of entries, category maybe inside each item
        for item in mitre_section:
            cat = item.get("category") if isinstance(item, dict) else None
            handle_item(cat, item, default_sig=None)

    return results


# ------------------------ TTPS (capa) extraction ------------------------

def normalize_ttps_entries(ttps_section: Any) -> List[Dict[str, Any]]:
    """
    Normalize the 'ttps' section into a flat list of entries with:
      - category
      - signature
      - ttps (list of T-IDs or capability tags)
      - mbcs (list)
      - raw
    """
    results: List[Dict[str, Any]] = []

    def handle_item(cat: str, item: Any):
        if not isinstance(item, dict):
            return
        sig = item.get("signature") or item.get("rule") or item.get("name")
        ttps = to_list(item.get("ttps"))
        mbcs = to_list(item.get("mbcs"))

        results.append({
            "category": cat or item.get("category") or "uncategorized",
            "signature": sig,
            "ttps": ttps,
            "mbcs": mbcs,
            "raw": item,
        })

    if isinstance(ttps_section, dict):
        for cat, value in ttps_section.items():
            if isinstance(value, list):
                for item in value:
                    handle_item(cat, item)
            else:
                handle_item(cat, value)

    elif isinstance(ttps_section, list):
        for item in ttps_section:
            cat = item.get("category") if isinstance(item, dict) else None
            handle_item(cat, item)

    return results


# ------------------------ SIGNATURES (capa + sandbox) extraction ------------------------

def normalize_signature_entries(signatures_section: Any) -> List[Dict[str, Any]]:
    """
    Normalize the 'signatures' section into a flat list:

      - name
      - description
      - categories (list)
      - severity
      - weight
      - confidence
      - reference
      - families (list)
      - data (as-is, plus short sha256 summary if present)
      - techniques (any MITRE T-IDs found anywhere in the signature)
      - raw
    """
    results: List[Dict[str, Any]] = []

    if not isinstance(signatures_section, list):
        return results

    for sig in signatures_section:
        if not isinstance(sig, dict):
            continue

        name = sig.get("name")
        desc = sig.get("description")
        cats_raw = sig.get("categories")
        categories = [str(c) for c in cats_raw] if isinstance(cats_raw, list) else to_list(cats_raw)

        severity = sig.get("severity")
        weight = sig.get("weight")
        confidence = sig.get("confidence")
        reference = sig.get("reference")
        families = sig.get("families") or []
        families = [str(f) for f in families] if isinstance(families, list) else to_list(families)

        data_field = sig.get("data") or []
        # Try to pull any SHA256 hashes or hints out of the data for a quick summary
        sha256_values: List[str] = []
        if isinstance(data_field, list):
            for item in data_field:
                if isinstance(item, dict):
                    for k, v in item.items():
                        k_str = str(k).lower()
                        if "sha256" in k_str:
                            sha256_values.extend(to_list(v))
                        else:
                            # also search values for SHA256-looking strings
                            if isinstance(v, str) and len(v) == 64 and all(ch in "0123456789abcdefABCDEF" for ch in v):
                                sha256_values.append(v)

        # find any MITRE technique IDs anywhere in the signature structure
        sig_str_blob = json.dumps(sig, ensure_ascii=False)
        techniques = sorted(set(MITRE_ID_RE.findall(sig_str_blob)))

        results.append({
            "name": name,
            "description": desc,
            "categories": categories,
            "severity": severity,
            "weight": weight,
            "confidence": confidence,
            "reference": reference,
            "families": families,
            "data": data_field,
            "sha256_summary": sha256_values,
            "techniques": techniques,
            "raw": sig,
        })

    return results


# ------------------------ Technique mapping (with flare_capa linkage) ------------------------

def build_combined_mapping(
    mitre_entries: List[Dict[str, Any]],
    ttps_entries: List[Dict[str, Any]],
    sig_entries: List[Dict[str, Any]],
) -> Dict[str, Dict[str, List[Dict[str, Any]]]]:
    """
    Build mapping:
      t_id -> {
        "mitre":         [ ...MITRE entries... ],
        "capa_ttps":     [ ...TTPS entries that mention this t_id in ttps... ],
        "capa_sigs":     [ ...signature entries mapped to this t_id... ]
      }

    Signatures are mapped to techniques in TWO ways:
      1) By explicit MITRE IDs found in the signature JSON (sig['techniques']).
      2) By matching MITRE entry 'signature' names (e.g. 'flare_capa_persistence')
         to signature['name'].
    """
    mapping: Dict[str, Dict[str, List[Dict[str, Any]]]] = {}

    def ensure_tid(tid: str):
        if tid not in mapping:
            mapping[tid] = {"mitre": [], "capa_ttps": [], "capa_sigs": []}

    # 1) Build lookup of signatures by name for flare_capa_* mapping
    sig_by_name: Dict[str, List[Dict[str, Any]]] = {}
    for sig in sig_entries:
        name = sig.get("name")
        if not name:
            continue
        sig_by_name.setdefault(name, []).append(sig)

    # 2) MITRE side: attach MITRE entries and link signatures by name
    for entry in mitre_entries:
        t_id = entry.get("t_id")
        if not t_id:
            continue
        ensure_tid(t_id)
        mapping[t_id]["mitre"].append(entry)

        mitre_sig = entry.get("signature")
        if not mitre_sig:
            continue

        if isinstance(mitre_sig, str):
            raw_names = [s.strip() for s in mitre_sig.split(",") if s.strip()]
        elif isinstance(mitre_sig, list):
            raw_names = [str(s).strip() for s in mitre_sig if str(s).strip()]
        else:
            raw_names = []

        for sname in raw_names:
            for sig in sig_by_name.get(sname, []):
                if sig not in mapping[t_id]["capa_sigs"]:
                    mapping[t_id]["capa_sigs"].append(sig)

    # 3) capa TTPS side: map TTPS entries that refer to this technique
    for entry in ttps_entries:
        for tag in entry.get("ttps", []):
            tag_str = str(tag)
            if not tag_str.startswith("T"):
                continue
            ensure_tid(tag_str)
            mapping[tag_str]["capa_ttps"].append(entry)

    # 4) Signature side: additional mapping by explicit technique IDs
    for sig in sig_entries:
        for tid in sig.get("techniques", []):
            ensure_tid(tid)
            if sig not in mapping[tid]["capa_sigs"]:
                mapping[tid]["capa_sigs"].append(sig)

    return mapping


# ------------------------ FAMILY ROLL-UP ------------------------

def build_family_rollup(
    sig_entries: List[Dict[str, Any]],
    technique_mapping: Dict[str, Dict[str, List[Dict[str, Any]]]],
) -> Dict[str, Dict[str, Any]]:
    """
    Build per-family rollup:

      family_name -> {
        "signatures": [sig_entries for this family],
        "techniques": set([Txxx]),
        "technique_details": {
            Txxx: {
                "mitre":        [...],
                "capa_ttps":    [...],
                "family_sigs":  [sig entries in this family that carry this Txxx],
            }
        }
      }
    """
    fam_map: Dict[str, Dict[str, Any]] = {}

    for sig in sig_entries:
        families = sig.get("families") or []
        if not families:
            families = ["(unlabeled_family)"]

        for fam in families:
            fam_map.setdefault(fam, {"signatures": [], "techniques": set()})
            fam_map[fam]["signatures"].append(sig)
            for tid in sig.get("techniques", []):
                fam_map[fam]["techniques"].add(tid)

    # Enrich with technique details
    for fam, info in fam_map.items():
        tech_details: Dict[str, Dict[str, Any]] = {}
        sigs = info["signatures"]
        for tid in sorted(info["techniques"]):
            tmap = technique_mapping.get(tid, {"mitre": [], "capa_ttps": [], "capa_sigs": []})
            fam_sigs_for_tid = [s for s in sigs if tid in (s.get("techniques") or [])]
            tech_details[tid] = {
                "mitre": tmap.get("mitre", []),
                "capa_ttps": tmap.get("capa_ttps", []),
                "family_sigs": fam_sigs_for_tid,
            }
        info["technique_details"] = tech_details

    return fam_map


# ------------------------ Output formatting ------------------------

def format_mitre_section(mitre_entries: List[Dict[str, Any]]) -> str:
    if not mitre_entries:
        return "[!] No MITRE ATT&CK metadata found.\n"

    lines: List[str] = []
    lines.append("MITRE ATT&CK TECHNIQUES")
    lines.append("-" * 80)
    lines.append("")

    by_cat: Dict[str, List[Dict[str, Any]]] = {}
    for e in mitre_entries:
        cat = e.get("category", "uncategorized")
        by_cat.setdefault(cat, []).append(e)

    for cat in sorted(by_cat.keys()):
        lines.append(f"[Category] {cat}")
        for e in by_cat[cat]:
            lines.append(f"  Technique ID : {e.get('t_id')}")
            lines.append(f"  TTP Name     : {e.get('ttp_name')}")
            lines.append(f"  Signature    : {e.get('signature')}")
            desc = e.get("description")
            if desc:
                lines.append(f"  Description  : {desc}")
            lines.append("")
        lines.append("")

    return "\n".join(lines)


def format_ttps_section(ttps_entries: List[Dict[str, Any]]) -> str:
    if not ttps_entries:
        return "[!] No flare-capa TTPS metadata found.\n"

    lines: List[str] = []
    lines.append("FLARE CAPA TTPS / CAPABILITIES")
    lines.append("-" * 80)
    lines.append("")

    by_cat: Dict[str, List[Dict[str, Any]]] = {}
    for e in ttps_entries:
        cat = e.get("category", "uncategorized")
        by_cat.setdefault(cat, []).append(e)

    for cat in sorted(by_cat.keys()):
        lines.append(f"[Category] {cat}")
        for e in by_cat[cat]:
            lines.append(f"  Signature : {e.get('signature')}")
            ttps = e.get("ttps") or []
            mbcs = e.get("mbcs") or []
            lines.append(f"  TTPS     : {', '.join(ttps) if ttps else 'none'}")
            lines.append(f"  MBCS     : {', '.join(mbcs) if mbcs else 'none'}")
            lines.append("")
        lines.append("")

    return "\n".join(lines)


def format_signatures_section(sig_entries: List[Dict[str, Any]]) -> str:
    if not sig_entries:
        return "[!] No signatures metadata found.\n"

    lines: List[str] = []
    lines.append("SIGNATURES (FLARE CAPA + SANDBOX)")
    lines.append("-" * 80)
    lines.append("")

    for sig in sig_entries:
        lines.append(f"Name       : {sig.get('name')}")
        lines.append(f"Description: {sig.get('description')}")
        cats = sig.get("categories") or []
        lines.append(f"Categories : {', '.join(cats) if cats else 'none'}")
        lines.append(f"Severity   : {sig.get('severity')}")
        lines.append(f"Weight     : {sig.get('weight')}")
        lines.append(f"Confidence : {sig.get('confidence')}")
        lines.append(f"Reference  : {sig.get('reference')}")
        fams = sig.get("families") or []
        lines.append(f"Families   : {', '.join(fams) if fams else 'none'}")

        sha_summ = sig.get("sha256_summary") or []
        if sha_summ:
            lines.append(f"SHA256     : {', '.join(sha_summ)}")
        techniques = sig.get("techniques") or []
        if techniques:
            lines.append(f"Techniques : {', '.join(techniques)}")
        lines.append("")
        lines.append("")

    return "\n".join(lines)


def format_combined_section(mapping: Dict[str, Dict[str, List[Dict[str, Any]]]]) -> str:
    if not mapping:
        return "[!] No overlapping MITRE / capa / signatures technique mapping found.\n"

    lines: List[str] = []
    lines.append("COMBINED MITRE ATT&CK + FLARE CAPA + SIGNATURE VIEW")
    lines.append("-" * 80)
    lines.append("")
    lines.append(
        "This section groups MITRE techniques and any capa TTPS or signatures that "
        "reference the same technique IDs to build a more complete capability picture."
    )
    lines.append("")

    for t_id in sorted(mapping.keys()):
        entry = mapping[t_id]
        mitre_list = entry.get("mitre", [])
        capa_ttps_list = entry.get("capa_ttps", [])
        capa_sigs_list = entry.get("capa_sigs", [])

        lines.append("=" * 80)
        lines.append(f"Technique ID: {t_id}")
        lines.append("=" * 80)
        lines.append("")

        # MITRE
        if mitre_list:
            lines.append("  [MITRE ATT&CK]")
            for m in mitre_list:
                lines.append(f"    Category   : {m.get('category', 'uncategorized')}")
                lines.append(f"    TTP Name   : {m.get('ttp_name')}")
                desc = m.get("description")
                if desc:
                    lines.append(f"    Description: {desc}")
                sig = m.get("signature")
                if sig:
                    lines.append(f"    Signature  : {sig}")
                lines.append("")
        else:
            lines.append("  [MITRE ATT&CK] No metadata for this technique in this report.")
            lines.append("")

        # capa TTPS
        if capa_ttps_list:
            lines.append("  [FLARE CAPA TTPS]")
            for c in capa_ttps_list:
                lines.append(f"    Category : {c.get('category', 'uncategorized')}")
                lines.append(f"    Signature: {c.get('signature')}")
                ttps = c.get("ttps") or []
                mbcs = c.get("mbcs") or []
                lines.append(f"    TTPS    : {', '.join(ttps) if ttps else 'none'}")
                lines.append(f"    MBCS    : {', '.join(mbcs) if mbcs else 'none'}")
                lines.append("")
        else:
            lines.append("  [FLARE CAPA TTPS] No capa TTPS entries mapped to this technique ID.")
        lines.append("")

        # Signatures
        if capa_sigs_list:
            lines.append("  [SIGNATURES]")
            for s in capa_sigs_list:
                lines.append(f"    Name       : {s.get('name')}")
                lines.append(f"    Description: {s.get('description')}")
                cats = s.get("categories") or []
                lines.append(f"    Categories : {', '.join(cats) if cats else 'none'}")
                lines.append(f"    Severity   : {s.get('severity')}")
                lines.append(f"    Confidence : {s.get('confidence')}")
                sha_summ = s.get("sha256_summary") or []
                if sha_summ:
                    lines.append(f"    SHA256     : {', '.join(sha_summ)}")
                fams = s.get("families") or []
                if fams:
                    lines.append(f"    Families   : {', '.join(fams)}")
                lines.append("")
        else:
            lines.append("  [SIGNATURES] No signatures mapped to this technique ID.")
        lines.append("")

    return "\n".join(lines)


def format_family_rollup_section(family_rollup: Dict[str, Dict[str, Any]]) -> str:
    if not family_rollup:
        return "[!] No family metadata found.\n"

    lines: List[str] = []
    lines.append("FAMILY-LEVEL ROLLUP")
    lines.append("-" * 80)
    lines.append("")
    lines.append(
        "This section aggregates capabilities per malware family, showing which "
        "techniques, MITRE mappings, and capa rules are associated with each family."
    )
    lines.append("")

    for fam in sorted(family_rollup.keys()):
        info = family_rollup[fam]
        sigs = info["signatures"]
        tech_details = info["technique_details"]

        lines.append("=" * 80)
        lines.append(f"Family: {fam}")
        lines.append("=" * 80)
        lines.append("")
        lines.append(f"  Signatures ({len(sigs)}):")
        for s in sigs:
            lines.append(f"    - {s.get('name')} (severity={s.get('severity')}, confidence={s.get('confidence')})")
        lines.append("")

        if not tech_details:
            lines.append("  No techniques associated with this family.\n")
            continue

        lines.append("  Techniques and mappings:")
        for tid, tinfo in tech_details.items():
            lines.append(f"    Technique: {tid}")
            # MITRE
            mitres = tinfo.get("mitre", [])
            if mitres:
                for m in mitres:
                    lines.append(f"      [MITRE] {m.get('category', 'uncategorized')} - {m.get('ttp_name')}")
            else:
                lines.append("      [MITRE] No MITRE metadata in this report for this technique.")

            # capa TTPS
            c_ttps = tinfo.get("capa_ttps", [])
            if c_ttps:
                lines.append("      [TTPS]")
                for c in c_ttps:
                    lines.append(f"        - {c.get('signature')} (cat={c.get('category', 'uncategorized')})")
            else:
                lines.append("      [TTPS] No capa TTPS mapped to this technique for this report.")

            # family-specific signatures for this technique
            fam_sigs = tinfo.get("family_sigs", [])
            if fam_sigs:
                lines.append("      [Family Signatures]")
                for s in fam_sigs:
                    lines.append(f"        - {s.get('name')} (severity={s.get('severity')}, confidence={s.get('confidence')})")
            lines.append("")
        lines.append("")

    return "\n".join(lines)


# ------------------------ Main per-report processing ------------------------

def process_report(path: Path):
    print(f"[*] Processing {path}")
    data = load_json(path)
    if not data:
        print(f"[!] Skipping {path} due to load error.")
        return

    # Use correct key: "mitre_attck" and fall back to "mitre_attack" just in case
    mitre_section = data.get("mitre_attck") or data.get("mitre_attack")
    ttps_section = data.get("ttps")
    signatures_section = get_signatures_section(data)

    mitre_entries = normalize_mitre_entries(mitre_section) if mitre_section is not None else []
    ttps_entries = normalize_ttps_entries(ttps_section) if ttps_section is not None else []
    sig_entries = normalize_signature_entries(signatures_section) if signatures_section is not None else []

    combined_mapping = build_combined_mapping(mitre_entries, ttps_entries, sig_entries)
    family_rollup = build_family_rollup(sig_entries, combined_mapping)

    meta = extract_sample_metadata(data)

    report_idx = extract_report_index(path)
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    out_path = OUTPUT_DIR / f"mitre_capa_report_{report_idx}.txt"

    with out_path.open("w", encoding="utf-8") as f:
        f.write("=" * 80 + "\n")
        f.write(f"MITRE ATT&CK + FLARE CAPA + SIGNATURE + FAMILY SUMMARY FOR REPORT {report_idx}\n")
        f.write("=" * 80 + "\n\n")

        f.write("Sample Metadata:\n")
        f.write(f"  sample_name : {meta['sample_name']}\n")
        f.write(f"  file_type   : {meta['file_type']}\n")
        f.write(f"  md5         : {meta['md5']}\n")
        f.write(f"  sha1        : {meta['sha1']}\n")
        f.write(f"  sha256      : {meta['sha256']}\n")
        f.write(f"  sha512      : {meta['sha512']}\n")
        f.write("\n\n")

        f.write(format_mitre_section(mitre_entries))
        f.write("\n\n")
        f.write(format_ttps_section(ttps_entries))
        f.write("\n\n")
        f.write(format_signatures_section(sig_entries))
        f.write("\n\n")
        f.write(format_combined_section(combined_mapping))
        f.write("\n\n")
        f.write(format_family_rollup_section(family_rollup))
        f.write("\n")

    print(f"[+] Wrote combined MITRE/capa/signature/family report -> {out_path}")


def main():
    if not JSON_REPORT_DIR.is_dir():
        print(f"[!] JSON report directory does not exist: {JSON_REPORT_DIR}")
        return

    json_files = sorted(JSON_REPORT_DIR.glob("report*.json"))
    if not json_files:
        print(f"[!] No report*.json files found in {JSON_REPORT_DIR}")
        return

    for path in json_files:
        process_report(path)


if __name__ == "__main__":
    main()
