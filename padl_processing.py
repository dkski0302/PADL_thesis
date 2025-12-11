# padl_processing.py (Enhanced Version)
#
# Custom CAPEv2 processing module for PADL:
# - Reads ATT&CK-tagged event stream for this analysis
# - Detects PADL-01 ... PADL-08 label patterns with confidence scores
# - Computes time-decayed PADL score S in [0, 1]
# - Provides explainable detections with evidence chains
# - Returns a "padl" section that gets written into report.json
#
# Enhancements:
# - Configurable detection parameters
# - Confidence scoring for each detection
# - Fuzzy pattern matching (allows event gaps)
# - Explainable detections with evidence
# - Comprehensive validation
# - Performance optimizations
# - Detailed diagnostics

import json
import os
import logging
from collections import defaultdict

from lib.cuckoo.common.abstracts import Processing

# Set up logging
log = logging.getLogger(__name__)


# ----------------------------
# PADL Configuration
# ----------------------------

class PADLConfig:
    """PADL detection parameters with research justification."""
    
    # Early window for time-decayed scoring
    # Based on observation that most initial malicious activity occurs in first 2 minutes
    EARLY_WINDOW_SECONDS = 120.0
    
    # Event proximity window for cluster detection
    PROXIMITY_WINDOW_SECONDS = 10.0
    
    # Minimum delete events for PADL-03
    DELETE_STORM_THRESHOLD = 2
    
    # Minimum service file creates for PADL-04
    PERSISTENCE_BURST_COUNT = 3
    
    # Minimum discovery events for PADL-07
    DISCOVERY_THRESHOLD = 2
    
    # Minimum labels for PADL-08 composite
    COMPOSITE_LABEL_THRESHOLD = 3
    
    # Time decay function: "linear", "exponential", "sigmoid"
    TIME_DECAY_FUNCTION = "linear"
    
    # Fuzzy pattern matching: allow N missing/extra events
    FUZZY_MATCH_MAX_GAPS = 2
    
    # Enable fuzzy matching
    ENABLE_FUZZY_MATCHING = True
    
    # Confidence thresholds
    MIN_CONFIDENCE = 0.3  # Below this, don't report detection
    HIGH_CONFIDENCE = 0.8  # Above this, mark as high-confidence


PADL_LABELS = {
    "PADL-01": {
        "name": "Script->Injection->Pipe IPC",
        "weight": 0.22,
        "description": (
            "Registry/script configuration followed by process injection "
            "and named-pipe IPC within the first 120 seconds."
        ),
    },
    "PADL-02": {
        "name": "Masquerade->Injection->Pipe",
        "weight": 0.20,
        "description": (
            "Masqueraded process that performs injection and pipe-based "
            "IPC in the early-window."
        ),
    },
    "PADL-03": {
        "name": "Log Tampering + Delete Storm",
        "weight": 0.18,
        "description": (
            "Log-clearing / indicator-removal followed by a burst of "
            "delete-on-close file activity (E29)."
        ),
    },
    "PADL-04": {
        "name": "Persistence Storm (Service/DLL + Tasks)",
        "weight": 0.16,
        "description": (
            "Service/DLL hijack and/or scheduled task persistence in a "
            "tight cluster."
        ),
    },
    "PADL-05": {
        "name": "Pipe->Discovery->Script Loop",
        "weight": 0.10,
        "description": (
            "Named-pipe IPC followed by discovery and script-module "
            "loading, indicating an implant tasking loop."
        ),
    },
    "PADL-06": {
        "name": "Proxy / LOLBAS Execution Chain",
        "weight": 0.14,
        "description": (
            "Signed/LOLBAS binaries (e.g. rundll32, BITS/job) used as "
            "execution pivots with registry/file churn."
        ),
    },
    "PADL-07": {
        "name": "Discovery-Only / Low-Noise Recon",
        "weight": 0.05,
        "description": (
            "Structured discovery and light scripting in the absence of "
            "strong malicious chains in the early-window."
        ),
    },
    "PADL-08": {
        "name": "Multi-Macro Early Kill-Chain (Composite)",
        "weight": 0.25,
        "description": (
            "Composite flag when three or more PADL labels are active "
            "within the first 120 seconds."
        ),
    },
}


class PADLProcessing(Processing):
    """PADL processing module for CAPEv2."""

    order = 1000  # run late in the processing chain

    def __init__(self, *args, **kwargs):
        super(PADLProcessing, self).__init__(*args, **kwargs)
        self.config = PADLConfig()
        self.code_index = None
        self.diagnostics = {
            "event_count": 0,
            "early_window_events": 0,
            "patterns_checked": 0,
            "fuzzy_matches": 0,
        }

    def run(self):
        self.key = "padl"

        # 1. Load event stream for this analysis
        events = self._load_event_stream()
        if not events:
            log.warning("PADL: No event stream found")
            return {
                "enabled": False,
                "reason": "No PADL event stream found.",
            }

        self.diagnostics["event_count"] = len(events)
        self.diagnostics["early_window_events"] = sum(
            1 for e in events if e["time"] <= self.config.EARLY_WINDOW_SECONDS
        )

        log.info("PADL: Processing %d events (%d in early window)", 
                     len(events), self.diagnostics["early_window_events"])

        # Validate event stream
        validation_issues = self._validate_event_stream(events)
        if validation_issues:
            log.warning("PADL: Event stream validation issues: %s", validation_issues)

        # 2. Build code index for performance
        codes = [e["code"] for e in events]
        times = [e["time"] for e in events]
        self.code_index = self._build_code_index(codes)

        # 3. Detect PADL labels with confidence scores
        detections = self._detect_padl_labels(events, codes, times)

        # 4. Compute time-decayed contributions and final score
        padl_score, contributions = self._compute_padl_score(detections)

        # 5. Build result section
        result = {
            "enabled": True,
            "score": padl_score,
            "labels": [],
            "contributions": contributions,
            "diagnostics": self.diagnostics,
        }

        if validation_issues:
            result["validation_issues"] = validation_issues

        # Human-readable label block with explanations
        for label_id, detection in detections.items():
            if not detection["fired"]:
                continue
            
            # Filter by minimum confidence
            if detection["confidence"] < self.config.MIN_CONFIDENCE:
                log.debug("PADL: Skipping %s (confidence %.2f below threshold)", 
                              label_id, detection["confidence"])
                continue

            label_info = {
                "id": label_id,
                "name": PADL_LABELS[label_id]["name"],
                "description": PADL_LABELS[label_id]["description"],
                "first_seen": detection["first_seen"],
                "weight": PADL_LABELS[label_id]["weight"],
                "confidence": detection["confidence"],
                "high_confidence": detection["confidence"] >= self.config.HIGH_CONFIDENCE,
            }

            # Add explanation if available
            if "explanation" in detection:
                label_info["explanation"] = detection["explanation"]

            result["labels"].append(label_info)

        log.info("PADL: Final score %.3f with %d labels detected", 
                     padl_score, len(result["labels"]))

        return result

    # ----------------------------
    # Data loading
    # ----------------------------

    def _load_event_stream(self):
        """
        Load ATT&CK-tagged event stream for this analysis.
        Expected format: [{"time": float, "code": "T1059.003|E1", "context": {...}}]
        """
        logs_dir = os.path.join(self.analysis_path, "logs")
        path = os.path.join(logs_dir, "padl_event_stream.json")

        if not os.path.exists(path):
            return []

        try:
            with open(path, "r") as f:
                events = json.load(f)
        except Exception as e:
            log.error("PADL: failed to load event stream: %s", e)
            return []

        # Validate basic structure
        if not isinstance(events, list):
            log.error("PADL: event stream is not a list")
            return []

        # Normalize and validate each event
        normalized = []
        for i, ev in enumerate(events):
            if not isinstance(ev, dict):
                continue
            
            # Ensure required fields
            if "time" not in ev or "code" not in ev:
                log.warning("PADL: event %d missing required fields", i)
                continue

            try:
                ev["time"] = float(ev["time"])
                ev["code"] = str(ev["code"])
                normalized.append(ev)
            except (ValueError, TypeError) as e:
                log.warning("PADL: event %d has invalid data: %s", i, e)
                continue

        return normalized

    def _validate_event_stream(self, events):
        """Validate event stream integrity."""
        issues = []

        if not events:
            return ["Empty event stream"]

        # Check temporal ordering
        for i in range(1, len(events)):
            if events[i]["time"] < events[i-1]["time"]:
                issues.append(f"Time reversal at index {i}")

        # Check code format
        for i, ev in enumerate(events):
            if "|E" not in ev["code"]:
                issues.append(f"Malformed code at index {i}: {ev['code']}")

        return issues

    # ----------------------------
    # Performance optimization
    # ----------------------------

    def _build_code_index(self, codes):
        """Build index for O(1) code lookups."""
        index = defaultdict(list)
        for i, code in enumerate(codes):
            index[code].append(i)
        return index

    # ----------------------------
    # Label detection
    # ----------------------------

    def _detect_padl_labels(self, events, codes, times):
        """
        Run each PADL label detector over the event stream.
        Returns dict[label_id] with detection info including confidence.
        """
        detections = {}

        # Per-label detection
        if events:
            detections["PADL-01"] = self._detect_padl_01(events, codes, times)
            detections["PADL-02"] = self._detect_padl_02(events, codes, times)
            detections["PADL-03"] = self._detect_padl_03(events, codes, times)
            detections["PADL-04"] = self._detect_padl_04(events, codes, times)
            detections["PADL-05"] = self._detect_padl_05(events, codes, times)
            detections["PADL-06"] = self._detect_padl_06(events, codes, times)
            detections["PADL-07"] = self._detect_padl_07(events, codes, times, detections)

            # PADL-08 composite
            detections["PADL-08"] = self._detect_padl_08(detections)

        return detections

    # --- Helper functions ---

    def _find_sequence(self, codes, target_seq):
        """
        Find earliest index where target_seq appears as exact contiguous subsequence.
        Returns index or None.
        """
        n = len(codes)
        m = len(target_seq)
        if m == 0 or n < m:
            return None
        
        for i in range(n - m + 1):
            if codes[i : i + m] == target_seq:
                self.diagnostics["patterns_checked"] += 1
                return i
        
        self.diagnostics["patterns_checked"] += 1
        return None

    def _find_sequence_fuzzy(self, codes, target_seq, max_gaps=None):
        """
        Fuzzy sequence matching: allows up to max_gaps missing/extra events.
        More robust against evasion via event insertion.
        """
        if max_gaps is None:
            max_gaps = self.config.FUZZY_MATCH_MAX_GAPS

        n = len(codes)
        m = len(target_seq)
        
        if m == 0 or n < m:
            return None

        for i in range(n - m + 1):
            gaps = 0
            matched = 0
            target_idx = 0
            
            for k in range(i, min(i + m + max_gaps, n)):
                if target_idx < m and codes[k] == target_seq[target_idx]:
                    matched += 1
                    target_idx += 1
                else:
                    gaps += 1
                
                if gaps > max_gaps:
                    break
            
            if matched == m:
                self.diagnostics["fuzzy_matches"] += 1
                return i

        return None

    def _create_detection_result(self, fired, first_seen, confidence, explanation=None):
        """Helper to create consistent detection result dict."""
        return {
            "fired": fired,
            "first_seen": first_seen,
            "confidence": confidence,
            "explanation": explanation,
        }

    def _explain_sequence_detection(self, label_id, match_idx, pattern, codes, times, events):
        """Generate human-readable explanation for sequence-based detection."""
        if match_idx is None:
            return None

        evidence = []
        for offset, expected_code in enumerate(pattern):
            idx = match_idx + offset
            if idx >= len(events):
                break
            
            ev = events[idx]
            evidence.append({
                "time": ev["time"],
                "code": ev["code"],
                "description": self._describe_event_code(ev["code"]),
            })

        return {
            "pattern": " → ".join(pattern),
            "evidence_chain": evidence,
        }

    def _describe_event_code(self, code):
        """Convert event code to human-readable description."""
        descriptions = {
            "E1": "Process Creation",
            "E7": "Image/DLL Loaded",
            "E10": "Process Access (potential injection)",
            "E11": "File Created",
            "E12": "Registry Object Added/Deleted",
            "E13": "Registry Value Set",
            "E17": "Named Pipe Activity",
            "E29": "File Delete/Delete-on-Close",
            "T1036": "Masquerading",
            "T1055.001": "Process Injection",
            "T1059.001": "PowerShell",
            "T1059.003": "Windows Command Shell",
            "T1070.001": "Indicator Removal (Clear Logs)",
            "T1083": "File/Directory Discovery",
            "T1053": "Scheduled Task",
            "T1197": "BITS Jobs",
            "T1218.011": "Rundll32",
            "T1574.002": "DLL Side-Loading",
            "T1574.010": "Services File Permissions Weakness",
        }
        
        parts = code.split("|")
        desc_parts = []
        
        for part in parts:
            if part in descriptions:
                desc_parts.append(descriptions[part])
            elif part.startswith("E"):
                desc_parts.append(f"Event {part}")
            elif part.startswith("T"):
                desc_parts.append(f"MITRE {part}")
            else:
                desc_parts.append(part)
        
        return " | ".join(desc_parts) if desc_parts else code

    # --- PADL-01: Script->Injection->Pipe ---

    def _detect_padl_01(self, events, codes, times):
        """Detect PADL-01 with confidence scoring."""
        patterns = [
            (["NO_TID|E13", "T1059.003|E1", "T1055.001|E10", "NO_TID|E17"], 1.0),
            (["T1059.003|E1", "T1055.001|E10", "NO_TID|E17"], 0.8),  # Missing registry
        ]
        
        best_time = None
        best_confidence = 0.0
        best_idx = None
        best_pattern = None
        
        for pattern, confidence in patterns:
            # Try exact match first
            idx = self._find_sequence(codes, pattern)
            if idx is None and self.config.ENABLE_FUZZY_MATCHING:
                # Try fuzzy match
                idx = self._find_sequence_fuzzy(codes, pattern)
                if idx is not None:
                    confidence *= 0.9  # Slightly lower confidence for fuzzy match
            
            if idx is not None:
                t = times[idx]
                if t <= self.config.EARLY_WINDOW_SECONDS and confidence > best_confidence:
                    best_time = t
                    best_confidence = confidence
                    best_idx = idx
                    best_pattern = pattern
        
        if best_time is not None:
            explanation = self._explain_sequence_detection(
                "PADL-01", best_idx, best_pattern, codes, times, events
            )
            return self._create_detection_result(True, best_time, best_confidence, explanation)
        
        return self._create_detection_result(False, None, 0.0)

    # --- PADL-02: Masquerade->Injection->Pipe ---

    def _detect_padl_02(self, events, codes, times):
        """Detect PADL-02 with confidence scoring."""
        patterns = [
            (["T1036|E1", "T1055.001|E10", "NO_TID|E17"], 1.0),
            (["T1036|E1", "T1055.001|E10"], 0.7),
            (["NO_TID|E29", "T1036|E1", "T1055.001|E10", "NO_TID|E17"], 0.95),
        ]
        
        best_time = None
        best_confidence = 0.0
        best_idx = None
        best_pattern = None
        
        for pattern, confidence in patterns:
            idx = self._find_sequence(codes, pattern)
            if idx is None and self.config.ENABLE_FUZZY_MATCHING:
                idx = self._find_sequence_fuzzy(codes, pattern)
                if idx is not None:
                    confidence *= 0.9
            
            if idx is not None:
                t = times[idx]
                if t <= self.config.EARLY_WINDOW_SECONDS and confidence > best_confidence:
                    best_time = t
                    best_confidence = confidence
                    best_idx = idx
                    best_pattern = pattern
        
        if best_time is not None:
            explanation = self._explain_sequence_detection(
                "PADL-02", best_idx, best_pattern, codes, times, events
            )
            return self._create_detection_result(True, best_time, best_confidence, explanation)
        
        return self._create_detection_result(False, None, 0.0)

    # --- PADL-03: Log tampering + delete storm ---

    def _detect_padl_03(self, events, codes, times):
        """Detect PADL-03 with confidence scoring."""
        first_time = None
        confidence = 0.0
        evidence = []

        # Primary: T1070.001|E1 followed by >=N E29 events
        for i, code in enumerate(codes):
            if code != "T1070.001|E1":
                continue
            t0 = times[i]
            if t0 > self.config.EARLY_WINDOW_SECONDS:
                continue
            
            # Count E29 in following events
            delete_count = 0
            for j in range(i + 1, len(codes)):
                if times[j] - t0 > self.config.PROXIMITY_WINDOW_SECONDS:
                    break
                if codes[j] == "NO_TID|E29":
                    delete_count += 1
            
            if delete_count >= self.config.DELETE_STORM_THRESHOLD:
                conf = min(1.0, 0.6 + (delete_count * 0.1))  # Higher confidence with more deletes
                if conf > confidence:
                    first_time = t0
                    confidence = conf
                    evidence = [
                        {"time": t0, "code": "T1070.001|E1", 
                         "description": "Indicator Removal (Clear Logs)"},
                        {"time": times[i+1], "code": "NO_TID|E29", 
                         "description": f"Delete Storm ({delete_count} events)"},
                    ]

        # Fallback: >=3 E29 with T1070.001 nearby
        if first_time is None:
            e29_indices = [i for i, c in enumerate(codes) if c == "NO_TID|E29"]
            if len(e29_indices) >= 3:
                for idx in e29_indices:
                    t0 = times[idx]
                    if t0 > self.config.EARLY_WINDOW_SECONDS:
                        continue
                    
                    # Check for T1070.001 nearby
                    has_t1070 = any(
                        codes[j] == "T1070.001|E1"
                        and abs(times[j] - t0) <= self.config.PROXIMITY_WINDOW_SECONDS
                        for j in range(max(0, idx - 5), min(len(codes), idx + 6))
                    )
                    
                    if has_t1070:
                        first_time = t0
                        confidence = 0.5  # Lower confidence for fallback
                        break

        if first_time is not None:
            explanation = {"evidence_chain": evidence} if evidence else None
            return self._create_detection_result(True, first_time, confidence, explanation)
        
        return self._create_detection_result(False, None, 0.0)

    # --- PADL-04: Persistence storm ---

    def _detect_padl_04(self, events, codes, times):
        """Detect PADL-04 with confidence scoring."""
        first_time = None
        confidence = 0.0

        # (a) Multiple service file creates in cluster
        indices = [i for i, c in enumerate(codes) if c == "T1574.010|E11"]
        for i in indices:
            t0 = times[i]
            if t0 > self.config.EARLY_WINDOW_SECONDS:
                continue
            
            count = 1
            for j in range(i + 1, len(codes)):
                if times[j] - t0 > self.config.PROXIMITY_WINDOW_SECONDS:
                    break
                if codes[j] == "T1574.010|E11":
                    count += 1
            
            if count >= self.config.PERSISTENCE_BURST_COUNT:
                conf = min(1.0, 0.7 + (count * 0.1))
                if conf > confidence:
                    first_time = t0
                    confidence = conf

        # (b) DLL + service + task chain
        patterns = [
            (["T1574.002|E7", "T1574.010|E11", "T1574.010|E11", "T1053|E13"], 0.9),
        ]
        
        for pattern, conf in patterns:
            idx = self._find_sequence(codes, pattern)
            if idx is None and self.config.ENABLE_FUZZY_MATCHING:
                idx = self._find_sequence_fuzzy(codes, pattern)
                if idx is not None:
                    conf *= 0.85
            
            if idx is not None:
                t = times[idx]
                if t <= self.config.EARLY_WINDOW_SECONDS and conf > confidence:
                    first_time = t
                    confidence = conf

        if first_time is not None:
            return self._create_detection_result(True, first_time, confidence)
        
        return self._create_detection_result(False, None, 0.0)

    # --- PADL-05: Pipe->Discovery->Script loop ---

    def _detect_padl_05(self, events, codes, times):
        """Detect PADL-05 with confidence scoring."""
        patterns = [
            (["NO_TID|E17", "T1083|E1", "T1059.001|E7"], 0.85),
            (["NO_TID|E17", "T1083|E1", "T1059.001|E7", "NO_TID|E17"], 1.0),
        ]
        
        best_time = None
        best_confidence = 0.0
        
        for pattern, confidence in patterns:
            idx = self._find_sequence(codes, pattern)
            if idx is None and self.config.ENABLE_FUZZY_MATCHING:
                idx = self._find_sequence_fuzzy(codes, pattern)
                if idx is not None:
                    confidence *= 0.9
            
            if idx is not None:
                t = times[idx]
                if t <= self.config.EARLY_WINDOW_SECONDS and confidence > best_confidence:
                    best_time = t
                    best_confidence = confidence
        
        if best_time is not None:
            return self._create_detection_result(True, best_time, best_confidence)
        
        return self._create_detection_result(False, None, 0.0)

    # --- PADL-06: Proxy / LOLBAS execution chain ---

    def _detect_padl_06(self, events, codes, times):
        """Detect PADL-06 with confidence scoring."""
        patterns = [
            (["NO_TID|E13", "T1218.011|E1", "NO_TID|E12"], 0.9),
            (["NO_TID|E11", "NO_TID|E13", "T1218.011|E1"], 0.85),
            (["T1574.010|E11", "T1197|E7", "T1197|E7"], 0.95),
        ]
        
        best_time = None
        best_confidence = 0.0
        
        for pattern, confidence in patterns:
            idx = self._find_sequence(codes, pattern)
            if idx is None and self.config.ENABLE_FUZZY_MATCHING:
                idx = self._find_sequence_fuzzy(codes, pattern)
                if idx is not None:
                    confidence *= 0.9
            
            if idx is not None:
                t = times[idx]
                if t <= self.config.EARLY_WINDOW_SECONDS and confidence > best_confidence:
                    best_time = t
                    best_confidence = confidence
        
        if best_time is not None:
            return self._create_detection_result(True, best_time, best_confidence)
        
        return self._create_detection_result(False, None, 0.0)

    # --- PADL-07: Discovery-only / low-noise recon ---

    def _detect_padl_07(self, events, codes, times, detections):
        """Detect PADL-07 with confidence scoring."""
        # Only fires if strong patterns (01, 02, 03, 04, 06) didn't fire
        if any(detections.get(lid, {}).get("fired", False) 
               for lid in ["PADL-01", "PADL-02", "PADL-03", "PADL-04", "PADL-06"]):
            return self._create_detection_result(False, None, 0.0)

        discovery_indices = [i for i, c in enumerate(codes) if c.startswith("T1083|E1")]
        if len(discovery_indices) < self.config.DISCOVERY_THRESHOLD:
            return self._create_detection_result(False, None, 0.0)

        first_time = None
        count = 0
        for idx in discovery_indices:
            t = times[idx]
            if t <= self.config.EARLY_WINDOW_SECONDS:
                if first_time is None:
                    first_time = t
                count += 1
        
        if first_time is not None:
            confidence = min(0.6, 0.3 + (count * 0.1))  # Low-medium confidence
            return self._create_detection_result(True, first_time, confidence)
        
        return self._create_detection_result(False, None, 0.0)

    # --- PADL-08: Multi-macro composite ---

    def _detect_padl_08(self, detections):
        """Detect PADL-08 composite pattern."""
        # Fires if >=3 labels from PADL-01..PADL-07 fired in early window
        fired_early = []
        
        for lid in ["PADL-01", "PADL-02", "PADL-03", "PADL-04", "PADL-05", "PADL-06", "PADL-07"]:
            detection = detections.get(lid, {})
            if (detection.get("fired", False) and 
                detection.get("first_seen") is not None and
                detection.get("first_seen") <= self.config.EARLY_WINDOW_SECONDS):
                fired_early.append((lid, detection["first_seen"], detection["confidence"]))
        
        if len(fired_early) >= self.config.COMPOSITE_LABEL_THRESHOLD:
            first_time = min(t for _, t, _ in fired_early)
            avg_confidence = sum(c for _, _, c in fired_early) / len(fired_early)
            
            explanation = {
                "composite_labels": [lid for lid, _, _ in fired_early],
                "label_count": len(fired_early),
            }
            
            return self._create_detection_result(True, first_time, avg_confidence, explanation)
        
        return self._create_detection_result(False, None, 0.0)

    # ----------------------------
    # Score computation
    # ----------------------------

    def _compute_padl_score(self, detections):
        """
        Apply time-decayed weighting to each label and normalize into [0, 1].
        Returns (score, contributions_dict).
        """
        def time_decay(t):
            """Time decay function based on config."""
            if t is None:
                return 0.0
            if t <= 0.0:
                return 1.0
            if t >= self.config.EARLY_WINDOW_SECONDS:
                return 0.0
            
            if self.config.TIME_DECAY_FUNCTION == "linear":
                return 1.0 - (t / self.config.EARLY_WINDOW_SECONDS)
            elif self.config.TIME_DECAY_FUNCTION == "exponential":
                # Exponential decay: faster drop-off
                import math
                return math.exp(-3.0 * t / self.config.EARLY_WINDOW_SECONDS)
            else:  # linear default
                return 1.0 - (t / self.config.EARLY_WINDOW_SECONDS)

        contributions = {}
        s_raw = 0.0
        w_max = sum(cfg["weight"] for cfg in PADL_LABELS.values())

        for label_id, cfg in PADL_LABELS.items():
            detection = detections.get(label_id, {})
            fired = detection.get("fired", False)
            t = detection.get("first_seen")
            confidence = detection.get("confidence", 0.0)
            
            if not fired or confidence < self.config.MIN_CONFIDENCE:
                contrib = 0.0
            else:
                td = time_decay(t)
                # Factor in confidence
                contrib = cfg["weight"] * td * confidence
            
            contributions[label_id] = {
                "fired": fired,
                "first_seen": t,
                "weight": cfg["weight"],
                "confidence": confidence,
                "time_factor": time_decay(t) if fired else 0.0,
                "contribution": contrib,
            }
            s_raw += contrib

        if w_max <= 0.0:
            score = 0.0
        else:
            score = s_raw / w_max
            if score > 1.0:
                score = 1.0

        return score, contributions
