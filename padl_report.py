# padl_report.py
#
# Simple reporting plugin that writes a human-readable PADL summary
# for each analysis, based on the "padl" section produced by the
# PADLProcessing module.

import os

from lib.cuckoo.common.abstracts import Report


class PADLReport(Report):
    order = 1000  # run after JSON report if you like

    def run(self, results):
        padl = results.get("padl")
        if not padl or not padl.get("enabled"):
            return

        score = padl.get("score", 0.0)
        labels = padl.get("labels", [])
        contributions = padl.get("contributions", {})

        # Build a simple text report
        lines = []
        lines.append("PADL Behavioral Sequence Analysis")
        lines.append("=" * 40)
        lines.append("")
        lines.append("Final PADL score (0.0 - 1.0): {:.3f}".format(score))
        lines.append("")

        if not labels:
            lines.append("No PADL labels fired in the early window.")
        else:
            lines.append("Fired PADL labels (within first 120 seconds):")
            for lbl in labels:
                lid = lbl["id"]
                lines.append("- {} ({})".format(lid, lbl["name"]))
                lines.append("  First seen: {}".format(lbl.get("first_seen")))
                lines.append("  Weight: {}".format(lbl.get("weight")))
                lines.append("  Description: {}".format(lbl["description"]))
                contrib = contributions.get(lid, {})
                lines.append(
                    "  Contribution: {:.4f} (time_factor={:.3f})".format(
                        contrib.get("contribution", 0.0),
                        contrib.get("time_factor", 0.0),
                    )
                )
                lines.append("")

        # Write to padl_summary.txt in the analysis directory
        output_path = os.path.join(self.analysis_path, "padl_summary.txt")
        try:
            with open(output_path, "w") as f:
                f.write("\n".join(lines))
        except Exception as e:
            self.log.error("PADLReport: failed to write summary: %s", e)
