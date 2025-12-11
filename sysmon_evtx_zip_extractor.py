#!/usr/bin/env python3
from pathlib import Path
from zipfile import ZipFile

# -------------------------------------------------------------------
# CONFIG
# -------------------------------------------------------------------
ANALYSES_ROOT = Path("/opt/CAPEv2/storage/analyses")
DEST_ROOT     = Path("/media/dkski0302/reports/Network/evtx")

START_ID = 83
END_ID   = 133


def extract_evtx_zips_to_numbered_folders():
    """
    1. Look at /opt/CAPEv2/storage/analyses/<ID>/evtx for IDs 83–133.
    2. For each evtx/*.zip found:
         - Create /media/dkski0302/reports/Network/evtx/<N>
         - Extract the ZIP *entirely* into that folder,
           preserving all filenames and structure.
       <N> starts at 1 and increments per ZIP.
    """
    DEST_ROOT.mkdir(parents=True, exist_ok=True)

    # Gather analysis dirs in the specified range
    analysis_dirs = [
        d for d in ANALYSES_ROOT.iterdir()
        if d.is_dir()
        and d.name.isdigit()
        and START_ID <= int(d.name) <= END_ID
    ]
    analysis_dirs.sort(key=lambda p: int(p.name))

    counter = 1

    for analysis_dir in analysis_dirs:
        evtx_dir = analysis_dir / "evtx"
        if not evtx_dir.is_dir():
            print(f"[!] No evtx directory in {analysis_dir}")
            continue

        zip_files = sorted(evtx_dir.glob("*.zip"))
        if not zip_files:
            print(f"[!] No .zip files in {evtx_dir}")
            continue

        print(f"[*] Processing {analysis_dir}")

        for zip_path in zip_files:
            dest_dir = DEST_ROOT / str(counter)
            dest_dir.mkdir(parents=True, exist_ok=True)

            print(f"    [+] Extracting {zip_path} -> {dest_dir}")
            try:
                with ZipFile(zip_path, "r") as zf:
                    zf.extractall(dest_dir)
            except Exception as e:
                print(f"    [!] Failed to extract {zip_path}: {e}")
            else:
                counter += 1

    print(f"[+] Done. Extracted {counter - 1} zip(s) into {DEST_ROOT}")


def main():
    extract_evtx_zips_to_numbered_folders()


if __name__ == "__main__":
    main()
