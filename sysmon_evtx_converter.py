#!/usr/bin/env python3
import os
import xml.etree.ElementTree as ET
from pathlib import Path
from zipfile import ZipFile

from Evtx.Evtx import Evtx

# ------------------- CONFIG -------------------
ZIP_PATH = Path("/opt/CAPEv2/storage/analyses/*/evtx.zip")
EXTRACT_DIR = Path("/media/dkski0302/reports/Network/evtx_extracted")
OUTPUT_DIR = Path("/media/dkski0302/reports/Network/SYSMON")
OUTPUT_FILE = OUTPUT_DIR / "sysmon_events.txt"

EVTX_NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"


def ensure_dirs():
    EXTRACT_DIR.mkdir(parents=True, exist_ok=True)
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)


def extract_zip(zip_path: Path, extract_dir: Path):
    if not zip_path.is_file():
        raise FileNotFoundError(f"ZIP file not found: {zip_path}")
    with ZipFile(zip_path, "r") as zf:
        zf.extractall(extract_dir)


def find_sysmon_evtx(extract_dir: Path) -> Path:
    """Find the Sysmon EVTX file. Prefer names containing 'sysmon'; fallback to first .evtx."""
    evtx_files = list(extract_dir.rglob("*.evtx"))
    if not evtx_files:
        raise FileNotFoundError(f"No .evtx files found under {extract_dir}")

    # Prefer files with 'sysmon' in the name (case-insensitive)
    for f in evtx_files:
        if "sysmon" in f.name.lower():
            return f

    # Fallback: just use the first .evtx
    return evtx_files[0]


def parse_sysmon_evtx_to_text(evtx_path: Path, output_file: Path):
    print(f"[*] Parsing Sysmon EVTX: {evtx_path}")
    with Evtx(str(evtx_path)) as log, output_file.open("w", encoding="utf-8") as out:
        for record in log.records():
            try:
                xml = record.xml()
                root = ET.fromstring(xml)

                system = root.find(f"{EVTX_NS}System")
                event_data = root.find(f"{EVTX_NS}EventData")

                # System fields
                event_id = None
                time_created = None
                computer = None
                channel = None
                record_id = None

                if system is not None:
                    eid_elem = system.find(f"{EVTX_NS}EventID")
                    if eid_elem is not None and eid_elem.text is not None:
                        event_id = eid_elem.text.strip()

                    tc_elem = system.find(f"{EVTX_NS}TimeCreated")
                    if tc_elem is not None:
                        time_created = tc_elem.attrib.get("SystemTime")

                    comp_elem = system.find(f"{EVTX_NS}Computer")
                    if comp_elem is not None and comp_elem.text is not None:
                        computer = comp_elem.text.strip()

                    ch_elem = system.find(f"{EVTX_NS}Channel")
                    if ch_elem is not None and ch_elem.text is not None:
                        channel = ch_elem.text.strip()

                    rid_elem = system.find(f"{EVTX_NS}EventRecordID")
                    if rid_elem is not None and rid_elem.text is not None:
                        record_id = rid_elem.text.strip()

                # EventData fields (Sysmon fields: Image, CommandLine, etc.)
                data_fields = {}
                if event_data is not None:
                    for d in event_data.findall(f"{EVTX_NS}Data"):
                        name = d.attrib.get("Name")
                        value = d.text if d.text is not None else ""
                        if name:
                            data_fields[name] = value

                # Write a human-readable block per event
                out.write("==== Sysmon Event ====\n")
                if record_id is not None:
                    out.write(f"RecordID   : {record_id}\n")
                out.write(f"EventID    : {event_id}\n")
                out.write(f"TimeCreated: {time_created}\n")
                out.write(f"Computer   : {computer}\n")
                out.write(f"Channel    : {channel}\n")
                out.write("EventData:\n")
                for k, v in data_fields.items():
                    out.write(f"  {k}: {v}\n")
                out.write("\n")

            except Exception as e:
                # Don't break the whole export for one bad record
                print(f"[!] Error parsing record: {e}")


def main():
    ensure_dirs()
    print(f"[*] Using ZIP: {ZIP_PATH}")
    extract_zip(ZIP_PATH, EXTRACT_DIR)
    sysmon_evtx = find_sysmon_evtx(EXTRACT_DIR)
    print(f"[*] Found Sysmon EVTX: {sysmon_evtx}")
    parse_sysmon_evtx_to_text(sysmon_evtx, OUTPUT_FILE)
    print(f"[+] Sysmon events written to: {OUTPUT_FILE}")


if __name__ == "__main__":
    main()
