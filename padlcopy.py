#!/usr/bin/env python3
import os
import shutil
import re

# ----- CONFIG -----
SRC_DIR = "/opt/CAPEv2/storage/analyses/133"

SEQ_SRC_NAME = "padl_133_sequences.json"
SUM_SRC_NAME = "padl_133_summary.txt"

SEQ_DST_DIR = "/media/dkski0302/reports/Local/sequences"
SUM_DST_DIR = "/media/dkski0302/reports/Local/summary"

# ----- HELPERS -----
def ensure_dir(path: str):
    os.makedirs(path, exist_ok=True)

def next_index(dst_dir: str, prefix: str, ext: str) -> int:
    """
    Look at existing files in dst_dir like 'prefix_<n><ext>'
    and return the next integer n.
    """
    max_idx = 0
    pattern = re.compile(rf"^{re.escape(prefix)}_(\d+){re.escape(ext)}$")
    for fname in os.listdir(dst_dir):
        m = pattern.match(fname)
        if m:
            idx = int(m.group(1))
            if idx > max_idx:
                max_idx = idx
    return max_idx + 1

def move_with_increment(src_path: str, dst_dir: str, prefix: str, ext: str):
    if not os.path.isfile(src_path):
        print(f"[!] Source file not found, skipping: {src_path}")
        return

    ensure_dir(dst_dir)
    idx = next_index(dst_dir, prefix, ext)
    dst_name = f"{prefix}_{idx}{ext}"
    dst_path = os.path.join(dst_dir, dst_name)

    shutil.move(src_path, dst_path)
    print(f"[+] Moved {src_path} -> {dst_path}")

# ----- MAIN -----
def main():
    seq_src_path = os.path.join(SRC_DIR, SEQ_SRC_NAME)
    sum_src_path = os.path.join(SRC_DIR, SUM_SRC_NAME)

    move_with_increment(seq_src_path, SEQ_DST_DIR, "padl_sequences", ".json")
    move_with_increment(sum_src_path, SUM_DST_DIR, "padl_summary", ".txt")

if __name__ == "__main__":
    main()
