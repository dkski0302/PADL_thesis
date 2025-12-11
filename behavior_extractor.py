import json
from pathlib import Path

REPORT_PATH = Path("/opt/CAPEv2/storage/analyses/176/reports/report.json")

with REPORT_PATH.open("r") as f:
    rep = json.load(f)

behavior = rep.get("behavior", {})

processes = behavior.get("processes", [])
processtree = behavior.get("processtree", [])
summary = behavior.get("summary", {})
enhanced = behavior.get("enhanced", [])

# 1) Per-process API sequences
for proc in processes:
    pid = proc["process_id"]
    name = proc["process_name"]
    parent = proc["parent_id"]
    first_seen = proc["first_seen"]

    calls = proc.get("calls", [])
    # calls are already in order; you can just iterate
    for call in calls:
        api = call["api"]
        cat = call["category"]
        ts = call["timestamp"]
        args = call["arguments"]

        # Here is where you'd build PADL features / labels:
        # e.g., detect "CreateProcess -> WriteFile -> RegSetValue" in a window

# 2) Process tree paths (for chain analysis)
def walk_tree(node, path=None):
    if path is None:
        path = []
    current = path + [f"{node['name']}({node['pid']})"]
    yield current
    for child in node.get("children", []):
        yield from walk_tree(child, current)

all_chains = []
for root in processtree:
    for chain in walk_tree(root):
        all_chains.append(chain)

print("Process chains:")
for c in all_chains:
    print("  " + " -> ".join(c))

# 3) High-level events (Enhanced)
for ev in enhanced:
    ev_type = ev["event"]      # e.g., "execute", "write", "delete"
    ev_obj = ev["object"]      # e.g., "file", "registry"
    ts = ev["timestamp"]
    data = ev["data"]          # has "file", "regkey", etc.

    # Map these into ATT&CK + PADL labels
