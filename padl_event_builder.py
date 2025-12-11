# padl_event_builder.py (Enhanced Version)
#
# CAPEv2 processing module that builds a PADL event stream from Sysmon JSON logs.
# Output: {analysis_path}/logs/padl_event_stream.json
#
# Enhancements:
# - Robust error handling and validation
# - Process context extraction (PID, parent PID, process name, user)
# - Streaming processing for large log files
# - Comprehensive logging and diagnostics
# - Configurable parameters
# - Temporal integrity checks
# - Fallback parsing strategies

import json
import os
import glob
import logging
from datetime import datetime
from collections import defaultdict

from lib.cuckoo.common.abstracts import Processing

# Set up logging
log = logging.getLogger(__name__)


class PADLEventBuilderConfig:
    """Configuration for PADL event builder."""
    
    # File search patterns
    SYSMON_PATTERNS = [
        "sysmon.json",
        "sysmon_*.json",
        "sysmon-*.json",
    ]
    
    # Timestamp format patterns (tried in order)
    TIMESTAMP_FORMATS = [
        "%Y-%m-%d %H:%M:%S.%f",
        "%Y-%m-%dT%H:%M:%S.%fZ",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%dT%H:%M:%SZ",
    ]
    
    # Maximum expected time gap between events (seconds)
    # Used for detecting temporal anomalies
    MAX_EVENT_GAP_SECONDS = 300.0
    
    # Enable streaming mode for files larger than this (bytes)
    STREAMING_THRESHOLD_BYTES = 50 * 1024 * 1024  # 50 MB
    
    # Extract process context information
    EXTRACT_CONTEXT = True
    
    # Maximum events to process (0 = unlimited)
    MAX_EVENTS = 0


class PADLEventBuilder(Processing):
    """Build per-analysis PADL event stream from Sysmon JSON logs."""

    order = 900  # run before PADLProcessing (which is order 1000)

    def __init__(self, *args, **kwargs):
        super(PADLEventBuilder, self).__init__(*args, **kwargs)
        self.config = PADLEventBuilderConfig()
        self.stats = {
            "total_events": 0,
            "valid_events": 0,
            "invalid_events": 0,
            "parse_errors": 0,
            "temporal_anomalies": 0,
        }

    def run(self):
        self.key = "padl_event_builder"

        logs_dir = os.path.join(self.analysis_path, "logs")
        if not os.path.isdir(logs_dir):
            log.error("PADLEventBuilder: logs directory not found: %s", logs_dir)
            return {"enabled": False, "reason": "No logs directory found."}

        sysmon_path = self._find_sysmon_file(logs_dir)
        if not sysmon_path:
            log.warning("PADLEventBuilder: No Sysmon JSON file found in %s", logs_dir)
            return {"enabled": False, "reason": "No Sysmon JSON file found."}

        log.info("PADLEventBuilder: Found Sysmon file: %s", sysmon_path)

        # Check file size for streaming mode
        file_size = os.path.getsize(sysmon_path)
        use_streaming = file_size > self.config.STREAMING_THRESHOLD_BYTES
        
        if use_streaming:
            log.info("PADLEventBuilder: Using streaming mode for large file (%d MB)", 
                         file_size / (1024 * 1024))
            events = self._load_sysmon_events_streaming(sysmon_path)
        else:
            events = self._load_sysmon_events(sysmon_path)

        if not events:
            log.error("PADLEventBuilder: No usable events found in Sysmon logs")
            return {
                "enabled": False, 
                "reason": "Sysmon JSON had no usable events.",
                "stats": self.stats,
            }

        log.info("PADLEventBuilder: Loaded %d raw events", len(events))

        # Build PADL event stream: [{"time": <float>, "code": "<TID>|E<id>", "context": {...}}]
        padl_events = self._build_padl_events(events)
        
        if not padl_events:
            log.error("PADLEventBuilder: No PADL events derived from Sysmon logs")
            return {
                "enabled": False, 
                "reason": "No PADL events could be derived from Sysmon logs.",
                "stats": self.stats,
            }

        # Validate event stream integrity
        validation_issues = self._validate_event_stream(padl_events)
        if validation_issues:
            log.warning("PADLEventBuilder: Event stream validation issues: %s", 
                           validation_issues)

        # Write padl_event_stream.json
        out_path = os.path.join(logs_dir, "padl_event_stream.json")
        if not self._write_event_stream(padl_events, out_path):
            return {
                "enabled": False, 
                "reason": "Failed to write padl_event_stream.json.",
                "stats": self.stats,
            }

        log.info("PADLEventBuilder: Successfully wrote %d PADL events to %s", 
                     len(padl_events), out_path)

        return {
            "enabled": True,
            "sysmon_source": sysmon_path,
            "event_count": len(padl_events),
            "output": out_path,
            "stats": self.stats,
            "validation_issues": validation_issues,
            "time_span_seconds": padl_events[-1]["time"] if padl_events else 0.0,
        }

    # -------------------------
    # File Discovery
    # -------------------------

    def _find_sysmon_file(self, logs_dir):
        """
        Try to locate a Sysmon JSON file in the logs directory.
        Tries multiple common naming patterns.
        """
        # Try exact matches first
        for pattern in self.config.SYSMON_PATTERNS:
            exact_path = os.path.join(logs_dir, pattern)
            if os.path.exists(exact_path) and os.path.isfile(exact_path):
                return exact_path

        # Try glob patterns
        candidates = []
        for pattern in self.config.SYSMON_PATTERNS:
            glob_path = os.path.join(logs_dir, pattern)
            candidates.extend(glob.glob(glob_path))

        if candidates:
            # Return largest file (likely most complete)
            candidates.sort(key=lambda x: os.path.getsize(x), reverse=True)
            return candidates[0]

        return None

    # -------------------------
    # Data Loading
    # -------------------------

    def _load_sysmon_events(self, path):
        """
        Load Sysmon events from a JSON file (in-memory).
        Supports:
        - A JSON array of events
        - Newline-delimited JSON objects (JSONL)
        """
        events = []
        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as f:
                # Try full JSON load first
                try:
                    data = json.load(f)
                    if isinstance(data, list):
                        events = data
                    elif isinstance(data, dict):
                        # Single event or wrapped dict
                        events = [data]
                    self.stats["total_events"] = len(events)
                except json.JSONDecodeError:
                    # Fallback to JSONL
                    f.seek(0)
                    line_num = 0
                    for line in f:
                        line_num += 1
                        line = line.strip()
                        if not line:
                            continue
                        try:
                            ev = json.loads(line)
                            events.append(ev)
                        except json.JSONDecodeError as e:
                            log.debug("PADLEventBuilder: JSON parse error at line %d: %s", 
                                         line_num, e)
                            self.stats["parse_errors"] += 1
                            continue
                    self.stats["total_events"] = line_num

        except Exception as e:
            log.error("PADLEventBuilder: error loading Sysmon file %s: %s", path, e)
            return []

        # Filter and normalize
        normalized = []
        for ev in events:
            if not isinstance(ev, dict):
                self.stats["invalid_events"] += 1
                continue
            normalized.append(ev)
        
        self.stats["valid_events"] = len(normalized)
        return normalized

    def _load_sysmon_events_streaming(self, path):
        """
        Load Sysmon events using streaming (line-by-line) for large files.
        More memory-efficient for multi-GB log files.
        """
        events = []
        line_num = 0
        max_events = self.config.MAX_EVENTS

        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    line_num += 1
                    line = line.strip()
                    
                    if not line:
                        continue
                    
                    try:
                        ev = json.loads(line)
                        if isinstance(ev, dict):
                            events.append(ev)
                            
                            # Check limit
                            if max_events > 0 and len(events) >= max_events:
                                log.info("PADLEventBuilder: Reached max events limit (%d)", 
                                            max_events)
                                break
                    except json.JSONDecodeError:
                        self.stats["parse_errors"] += 1
                        continue

        except Exception as e:
            log.error("PADLEventBuilder: streaming load error: %s", e)
            return []

        self.stats["total_events"] = line_num
        self.stats["valid_events"] = len(events)
        return events

    # -------------------------
    # Event Parsing
    # -------------------------

    def _parse_event_time(self, ev):
        """
        Extract a datetime from Sysmon event.
        Tries multiple field paths and formats.
        """
        # Try common field paths
        time_fields = [
            ("EventData", "UtcTime"),
            ("System", "TimeCreated", "SystemTime"),
            ("TimeCreated", "SystemTime"),
            ("UtcTime",),
        ]
        
        utc_str = None
        for field_path in time_fields:
            try:
                obj = ev
                for key in field_path:
                    obj = obj.get(key)
                    if obj is None:
                        break
                if obj and isinstance(obj, str):
                    utc_str = obj
                    break
            except Exception:
                continue

        if not utc_str:
            return None

        # Try multiple timestamp formats
        for fmt in self.config.TIMESTAMP_FORMATS:
            try:
                return datetime.strptime(utc_str, fmt)
            except ValueError:
                continue

        # Last resort: try ISO format parsing
        try:
            return datetime.fromisoformat(utc_str.replace('Z', '+00:00'))
        except Exception:
            pass

        return None

    def _parse_event_id(self, ev):
        """
        Extract Sysmon EventID as an integer.
        """
        # Try direct field
        try:
            eid = ev.get("EventID")
            if eid is not None:
                return int(eid)
        except (ValueError, TypeError):
            pass

        # Try System.EventID
        try:
            eid = ev.get("System", {}).get("EventID")
            if eid is not None:
                return int(eid)
        except (ValueError, TypeError):
            pass

        # Try nested variants
        try:
            eid = ev.get("Event", {}).get("System", {}).get("EventID")
            if eid is not None:
                return int(eid)
        except (ValueError, TypeError):
            pass

        return None

    def _parse_technique_id(self, ev):
        """
        Extract MITRE technique_id from EventData.RuleName if present.
        Expected format: "technique_id=T1036,technique_name=Masquerading"
        """
        rule_name = None
        
        # Try EventData.RuleName
        try:
            rule_name = ev.get("EventData", {}).get("RuleName")
        except Exception:
            pass

        if not rule_name or not isinstance(rule_name, str):
            return None

        # Parse technique_id from rule_name
        # Format: "technique_id=T1036.003,technique_name=..."
        parts = rule_name.split(",")
        for part in parts:
            part = part.strip()
            if part.startswith("technique_id="):
                tid = part.split("=", 1)[1].strip()
                if tid:
                    return tid

        return None

    def _extract_process_context(self, ev):
        """
        Extract process context information for enhanced detection.
        Returns dict with PID, parent PID, process name, user, etc.
        """
        if not self.config.EXTRACT_CONTEXT:
            return {}

        context = {}
        
        try:
            event_data = ev.get("EventData", {})
            
            # Process ID
            pid = event_data.get("ProcessId")
            if pid:
                try:
                    context["pid"] = int(pid, 16) if isinstance(pid, str) and "0x" in pid else int(pid)
                except (ValueError, TypeError):
                    context["pid"] = pid

            # Parent Process ID
            ppid = event_data.get("ParentProcessId")
            if ppid:
                try:
                    context["parent_pid"] = int(ppid, 16) if isinstance(ppid, str) and "0x" in ppid else int(ppid)
                except (ValueError, TypeError):
                    context["parent_pid"] = ppid

            # Process name (extract from full path)
            image = event_data.get("Image", "")
            if image:
                context["process_name"] = image.split("\\")[-1].lower()
                context["process_path"] = image

            # User
            user = event_data.get("User")
            if user:
                context["user"] = user

            # Command line
            cmdline = event_data.get("CommandLine")
            if cmdline:
                context["command_line"] = cmdline

            # Target process (for injection events)
            target_image = event_data.get("TargetImage")
            if target_image:
                context["target_process"] = target_image.split("\\")[-1].lower()

        except Exception as e:
            log.debug("PADLEventBuilder: Error extracting context: %s", e)

        return context

    # -------------------------
    # Event Stream Building
    # -------------------------

    def _build_padl_events(self, events):
        """
        Build normalized PADL events as:
            [{"time": float_seconds, "code": "<TID>|E<id>", "context": {...}}, ...]
        If technique_id missing, use "NO_TID|E<id>" for that event.
        Time is normalized so the first event = 0.0 seconds.
        """
        tmp = []

        # Collect (dt, event_id, technique_id, context)
        for ev in events:
            dt = self._parse_event_time(ev)
            eid = self._parse_event_id(ev)

            if dt is None or eid is None:
                self.stats["invalid_events"] += 1
                continue

            tid = self._parse_technique_id(ev)
            context = self._extract_process_context(ev)
            
            if tid is None:
                code = "NO_TID|E{}".format(eid)
            else:
                code = "{}|E{}".format(tid, eid)

            tmp.append((dt, eid, code, context))

        if not tmp:
            return []

        # Sort by datetime
        tmp.sort(key=lambda x: x[0])
        
        # Normalize to seconds from first event
        t0 = tmp[0][0]
        padl_events = []
        
        prev_time = 0.0
        for dt, eid, code, context in tmp:
            delta = (dt - t0).total_seconds()
            if delta < 0:
                delta = 0.0
            
            # Check for large time gaps
            if padl_events and (delta - prev_time) > self.config.MAX_EVENT_GAP_SECONDS:
                self.stats["temporal_anomalies"] += 1
            
            event = {
                "time": float(delta),
                "code": code,
            }
            
            if context:
                event["context"] = context
            
            padl_events.append(event)
            prev_time = delta

        return padl_events

    # -------------------------
    # Validation
    # -------------------------

    def _validate_event_stream(self, events):
        """
        Validate event stream integrity.
        Returns list of validation issues (empty if all good).
        """
        issues = []

        if not events:
            issues.append("Empty event stream")
            return issues

        # Check temporal ordering
        for i in range(1, len(events)):
            if events[i]["time"] < events[i-1]["time"]:
                issues.append(f"Time reversal at index {i}: {events[i-1]['time']} -> {events[i]['time']}")

        # Check code format
        for i, ev in enumerate(events):
            code = ev.get("code", "")
            if "|E" not in code:
                issues.append(f"Malformed code at index {i}: '{code}'")

        # Check for suspicious characteristics
        if len(events) < 10:
            issues.append(f"Very low event count: {len(events)}")

        time_span = events[-1]["time"] - events[0]["time"]
        if time_span < 1.0:
            issues.append(f"Very short time span: {time_span}s")

        return issues

    # -------------------------
    # Output
    # -------------------------

    def _write_event_stream(self, padl_events, out_path):
        """
        Write PADL event stream to JSON file with error handling.
        """
        try:
            # Write with pretty formatting for debugging
            with open(out_path, "w") as f:
                json.dump(padl_events, f, indent=2)
            return True
        except Exception as e:
            log.error("PADLEventBuilder: failed to write %s: %s", out_path, e)
            return False
