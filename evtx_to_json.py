# evtx_to_json.py
#
# CAPEv2 processing module that extracts and converts Sysmon EVTX files to JSON
# This module runs BEFORE padl_event_builder to provide the required sysmon.json
#
# Requirements:
# - python-evtx: pip install python-evtx
# OR
# - evtx_dump.py from python-evtx package
#
# This handles:
# - Extracting .zip files containing EVTX logs
# - Converting EVTX (Windows Event Log) format to JSON
# - Filtering for Sysmon events only
# - Creating the sysmon.json file that PADL expects

import os
import json
import zipfile
import glob
import subprocess
import tempfile
import logging

from lib.cuckoo.common.abstracts import Processing

# Set up logging
log = logging.getLogger(__name__)


class EvtxToJson(Processing):
    """Convert Sysmon EVTX files to JSON format for PADL processing."""

    order = 850  # Run BEFORE padl_event_builder (order=900)

    def run(self):
        self.key = "evtx_to_json"

        # EVTX files are in a separate evtx directory, not logs
        evtx_dir = os.path.join(self.analysis_path, "evtx")
        logs_dir = os.path.join(self.analysis_path, "logs")
        
        log.info("EvtxToJson: Looking for EVTX files in: %s", evtx_dir)
        
        if not os.path.isdir(evtx_dir):
            log.warning("EvtxToJson: No evtx directory found at: %s", evtx_dir)
            return {"enabled": False, "reason": "No evtx directory"}

        # List all files in evtx directory for debugging
        try:
            all_files = os.listdir(evtx_dir)
            log.info("EvtxToJson: Files in evtx directory: %s", all_files)
        except Exception as e:
            log.error("EvtxToJson: Could not list evtx directory: %s", e)

        # Try to find EVTX files (zipped or unzipped) in evtx directory
        evtx_files = self._find_evtx_files(evtx_dir)
        
        if not evtx_files:
            log.warning("EvtxToJson: No EVTX files found after search, skipping conversion")
            return {"enabled": False, "reason": "No EVTX files found"}

        log.info("EvtxToJson: Found Sysmon file(s)")

        # Convert the Sysmon EVTX file to JSON
        # Note: evtx_files should only contain the Sysmon file at this point
        sysmon_events = []
        
        for evtx_path in evtx_files:
            filename = os.path.basename(evtx_path)
            log.info("EvtxToJson: Converting %s to JSON", filename)
            try:
                events = self._convert_evtx_to_json(evtx_path)
                if events:
                    sysmon_events.extend(events)
                    log.info("EvtxToJson: Extracted %d Sysmon events from %s", 
                                 len(events), filename)
                else:
                    log.warning("EvtxToJson: No events extracted from %s", filename)
            except Exception as e:
                log.error("EvtxToJson: Failed to convert %s: %s", filename, e)
                continue

        if not sysmon_events:
            log.error("EvtxToJson: No Sysmon events extracted")
            return {
                "enabled": False, 
                "reason": "No Sysmon events could be extracted from EVTX file.",
                "files_attempted": len(evtx_files)
            }

        # Write sysmon.json to LOGS directory (not evtx directory) for PADL to consume
        # Ensure logs directory exists
        if not os.path.isdir(logs_dir):
            try:
                os.makedirs(logs_dir)
                log.info("EvtxToJson: Created logs directory: %s", logs_dir)
            except Exception as e:
                log.error("EvtxToJson: Could not create logs directory: %s", e)
                return {"enabled": False, "reason": "Could not create logs directory"}
        
        output_path = os.path.join(logs_dir, "sysmon.json")
        log.info("EvtxToJson: Writing sysmon.json to: %s", output_path)
        try:
            with open(output_path, "w") as f:
                json.dump(sysmon_events, f, indent=2)
            log.info("EvtxToJson: Wrote %d Sysmon events to %s", 
                         len(sysmon_events), output_path)
        except Exception as e:
            log.error("EvtxToJson: Failed to write sysmon.json: %s", e)
            return {
                "enabled": False,
                "reason": f"Failed to write output: {e}",
                "total_events": len(all_events),
                "sysmon_events": len(sysmon_events)
            }

        return {
            "enabled": True,
            "sysmon_file": os.path.basename(evtx_files[0]) if evtx_files else "unknown",
            "sysmon_events": len(sysmon_events),
            "output_file": output_path,
        }

    # -------------------------
    # EVTX File Discovery
    # -------------------------

    def _find_evtx_files(self, evtx_dir):
        """
        Find EVTX files in the evtx directory.
        Extracts ALL EVTX files from zip, but only returns the Sysmon file.
        
        The zip contains many logs (Application, Security, System, etc.)
        but we only need to convert Microsoft-Windows-Sysmon%4Operational.evtx
        """
        # Look for .zip files and extract ALL EVTX files
        zip_pattern = os.path.join(evtx_dir, "*.zip")
        log.info("EvtxToJson: Looking for zip files with pattern: %s", zip_pattern)
        
        zip_files = glob.glob(zip_pattern)
        log.info("EvtxToJson: Found %d zip files: %s", len(zip_files), zip_files)
        
        for zip_path in zip_files:
            log.info("EvtxToJson: Processing zip file: %s", os.path.basename(zip_path))
            log.info("EvtxToJson: Full zip path: %s", zip_path)
            log.info("EvtxToJson: Zip exists: %s", os.path.exists(zip_path))
            log.info("EvtxToJson: Zip size: %d bytes", os.path.getsize(zip_path) if os.path.exists(zip_path) else 0)
            
            extracted = self._extract_evtx_from_zip(zip_path, evtx_dir)
            log.info("EvtxToJson: Extracted %d EVTX files from zip", len(extracted))
            
            # Log all extracted files
            if extracted:
                log.info("EvtxToJson: Extracted files:")
                for f in extracted:
                    log.info("  - %s (size: %d bytes)", os.path.basename(f), os.path.getsize(f))
            else:
                log.warning("EvtxToJson: No EVTX files were extracted from zip")

        # Now find the Sysmon file specifically
        # The Sysmon file is named: Microsoft-Windows-Sysmon%4Operational.evtx
        sysmon_patterns = [
            os.path.join(evtx_dir, "Microsoft-Windows-Sysmon%4Operational.evtx"),
            os.path.join(evtx_dir, "Microsoft-Windows-Sysmon*.evtx"),
            os.path.join(evtx_dir, "*Sysmon*.evtx"),
        ]
        
        log.info("EvtxToJson: Searching for Sysmon file with patterns:")
        for pattern in sysmon_patterns:
            log.info("  - %s", pattern)
        
        sysmon_file = None
        for pattern in sysmon_patterns:
            matches = glob.glob(pattern)
            log.info("EvtxToJson: Pattern '%s' matched %d files: %s", 
                         os.path.basename(pattern), len(matches), matches)
            if matches:
                sysmon_file = matches[0]  # Take first match
                log.info("EvtxToJson: Found Sysmon file: %s", os.path.basename(sysmon_file))
                break
        
        if sysmon_file:
            return [sysmon_file]  # Only return the Sysmon file
        else:
            log.warning("EvtxToJson: No Sysmon EVTX file found after trying all patterns")
            log.warning("EvtxToJson: Looking for: Microsoft-Windows-Sysmon%%4Operational.evtx")
            
            # List all .evtx files that DO exist
            all_evtx = glob.glob(os.path.join(evtx_dir, "*.evtx"))
            if all_evtx:
                log.warning("EvtxToJson: But found these .evtx files:")
                for f in all_evtx:
                    log.warning("  - %s", os.path.basename(f))
            else:
                log.warning("EvtxToJson: No .evtx files found in evtx directory at all")
            
            return []

    def _extract_evtx_from_zip(self, zip_path, extract_to):
        """Extract EVTX files from a zip archive."""
        extracted_files = []
        
        try:
            with zipfile.ZipFile(zip_path, 'r') as zip_ref:
                for filename in zip_ref.namelist():
                    if filename.lower().endswith('.evtx'):
                        extract_path = os.path.join(extract_to, os.path.basename(filename))
                        
                        # Extract the file
                        with zip_ref.open(filename) as source, \
                             open(extract_path, 'wb') as target:
                            target.write(source.read())
                        
                        extracted_files.append(extract_path)
                        log.info("EvtxToJson: Extracted %s from zip", 
                                     os.path.basename(filename))
        except Exception as e:
            log.error("EvtxToJson: Failed to extract zip %s: %s", 
                          os.path.basename(zip_path), e)
        
        return extracted_files

    # -------------------------
    # EVTX to JSON Conversion
    # -------------------------

    def _convert_evtx_to_json(self, evtx_path):
        """
        Convert EVTX file to JSON.
        Tries multiple methods in order of preference.
        """
        # Method 1: Try python-evtx library (fastest, most reliable)
        try:
            return self._convert_with_python_evtx(evtx_path)
        except ImportError:
            log.debug("EvtxToJson: python-evtx not available, trying alternatives")
        except Exception as e:
            log.warning("EvtxToJson: python-evtx conversion failed: %s", e)

        # Method 2: Try evtx_dump.py command-line tool
        try:
            return self._convert_with_evtx_dump(evtx_path)
        except Exception as e:
            log.warning("EvtxToJson: evtx_dump conversion failed: %s", e)

        # Method 3: Try xmltodict approach (last resort)
        try:
            return self._convert_with_xmltodict(evtx_path)
        except Exception as e:
            log.error("EvtxToJson: All conversion methods failed: %s", e)

        return []

    def _convert_with_python_evtx(self, evtx_path):
        """Convert using python-evtx library."""
        import Evtx.Evtx as evtx
        import Evtx.Views as e_views
        import xml.etree.ElementTree as ET

        events = []
        
        with evtx.Evtx(evtx_path) as log:
            for record in log.records():
                try:
                    xml_str = record.xml()
                    event_dict = self._xml_to_dict(xml_str)
                    if event_dict:
                        events.append(event_dict)
                except Exception as e:
                    log.debug("EvtxToJson: Failed to parse record: %s", e)
                    continue

        return events

    def _convert_with_evtx_dump(self, evtx_path):
        """Convert using evtx_dump.py command-line tool."""
        events = []
        
        # Create temporary file for XML output
        with tempfile.NamedTemporaryFile(mode='w+', suffix='.xml', delete=False) as tmp:
            tmp_path = tmp.name
        
        try:
            # Run evtx_dump.py
            cmd = ['evtx_dump.py', evtx_path]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
            
            if result.returncode != 0:
                raise Exception(f"evtx_dump.py failed: {result.stderr}")
            
            # Parse XML output
            xml_output = result.stdout
            events = self._parse_evtx_dump_output(xml_output)
            
        finally:
            # Clean up temp file
            if os.path.exists(tmp_path):
                os.unlink(tmp_path)
        
        return events

    def _convert_with_xmltodict(self, evtx_path):
        """Convert using xmltodict (requires python-evtx to read, xmltodict to parse)."""
        try:
            import Evtx.Evtx as evtx
            import xmltodict
        except ImportError:
            raise ImportError("xmltodict not available")

        events = []
        
        with evtx.Evtx(evtx_path) as log:
            for record in log.records():
                try:
                    xml_str = record.xml()
                    event_dict = xmltodict.parse(xml_str)
                    events.append(event_dict)
                except Exception:
                    continue

        return events

    # -------------------------
    # XML Parsing Helpers
    # -------------------------

    def _xml_to_dict(self, xml_string):
        """Convert EVTX XML to a simplified dict structure."""
        try:
            import xml.etree.ElementTree as ET
            
            root = ET.fromstring(xml_string)
            
            # Extract Event attributes
            event = {}
            
            # System section
            system = root.find('.//{http://schemas.microsoft.com/win/2004/08/events/event}System')
            if system is not None:
                event['System'] = {}
                for child in system:
                    tag = child.tag.split('}')[-1]  # Remove namespace
                    if child.text:
                        event['System'][tag] = child.text
                    elif len(child.attrib) > 0:
                        event['System'][tag] = dict(child.attrib)
            
            # EventData section
            eventdata = root.find('.//{http://schemas.microsoft.com/win/2004/08/events/event}EventData')
            if eventdata is not None:
                event['EventData'] = {}
                for data in eventdata:
                    name = data.get('Name')
                    if name:
                        event['EventData'][name] = data.text or ''
            
            # Extract EventID
            eventid = system.find('.//{http://schemas.microsoft.com/win/2004/08/events/event}EventID')
            if eventid is not None:
                event['EventID'] = int(eventid.text)
            
            return event
            
        except Exception as e:
            log.debug("EvtxToJson: XML parsing failed: %s", e)
            return None

    def _parse_evtx_dump_output(self, xml_output):
        """Parse the XML output from evtx_dump.py."""
        import xml.etree.ElementTree as ET
        
        events = []
        
        # Split by record markers
        records = xml_output.split('<?xml version="1.0" encoding="utf-8"?>')
        
        for record in records:
            if not record.strip():
                continue
            
            try:
                # Add XML declaration back
                xml_str = '<?xml version="1.0" encoding="utf-8"?>' + record
                event_dict = self._xml_to_dict(xml_str)
                if event_dict:
                    events.append(event_dict)
            except Exception:
                continue
        
        return events

    # Note: _filter_sysmon_events method removed - we now identify 
    # the Sysmon file by filename (Microsoft-Windows-Sysmon%4Operational.evtx)
    # and only convert that file, rather than converting all files and filtering.
