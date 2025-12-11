#!/usr/bin/env python3
import os
import subprocess
import sys

# ========= CONFIG =========
# If this file lives in the same folder as your PADL scripts:
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))

SEQUENCE_SCRIPT = os.path.join(SCRIPT_DIR, "padl_sequence_extractor.py")
SUMMARY_SCRIPT  = os.path.join(SCRIPT_DIR, "padl_summary.py")
PADLCOPY_SCRIPT = os.path.join(SCRIPT_DIR, "padlcopy.py")  # change if named differently


def run_script(script_path: str, desc: str):
    if not os.path.isfile(script_path):
        print(f"[!] {desc} not found: {script_path}")
        sys.exit(1)

    print(f"[+] Running {desc}: {script_path}")
    subprocess.run([sys.executable, script_path], check=True)
    print(f"[+] Finished {desc}")


def main():
    try:
        run_script(SEQUENCE_SCRIPT, "PADL sequence extractor")
        run_script(SUMMARY_SCRIPT,  "PADL summary generator")
        run_script(PADLCOPY_SCRIPT, "PADL copy/archiver")
    except subprocess.CalledProcessError as e:
        print(f"[!] Error running {e.cmd} (exit {e.returncode})")
        sys.exit(e.returncode)

    print("[+] PADL pipeline completed successfully.")


if __name__ == "__main__":
    main()
