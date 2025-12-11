# modules/processing/padl_sequences.py

from lib.cuckoo.common.abstracts import Processing

class PADLSequences(Processing):
    """PADL: extract behavior sequences / timelines suitable for ATT&CK mapping."""

    key = "padl_sequences"

    def run(self):
        results = {
            "process_sequences": [],
            "high_level_events": [],
        }

        behavior = self.results.get("behavior", {})
        processes = behavior.get("processes", [])

        if not processes:
            return results

        for proc in processes:
            pid = proc.get("process_id")
            name = proc.get("process_name")
            calls = proc.get("calls", [])

            # Build a simple ordered list of (timestamp, api, category)
            sequence = []
            for c in calls:
                sequence.append({
                    "timestamp": c.get("timestamp"),
                    "api": c.get("api"),
                    "category": c.get("category"),
                    # You can add Args you care about:
                    "key_args": [
                        a for a in c.get("arguments", [])
                        if a.get("name") in ("FileName", "CommandLine", "Url", "FullName")
                    ],
                })

            results["process_sequences"].append({
                "pid": pid,
                "name": name,
                "module_path": proc.get("module_path"),
                "parent_id": proc.get("parent_id"),
                "environ": proc.get("environ", {}),
                "threads": proc.get("threads", []),
                "sequence": sequence,
            })

        # Optional: derive even more abstract events here,
        # like “Initial Execution”, “File Drop”, “Persistence Write”, etc.
        # and store them in results["high_level_events"].

        return results
