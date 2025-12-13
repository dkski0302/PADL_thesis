# sysmon_evtx_to_json.ps1
# Converts Sysmon EVTX files to JSON format with MITRE ATT&CK technique extraction
# Processes all subdirectories under the root path, streaming events for memory efficiency

$RootPath = "J:\evtx_sysmon"
$SysmonEvtxName = "Microsoft-Windows-Sysmon%4Operational.evtx"
$SysmonJsonName = "Microsoft-Windows-Sysmon%4Operational.json"

Get-ChildItem -Path $RootPath -Directory | ForEach-Object {
    $folder = $_.FullName
    $evtxPath = Join-Path $folder $SysmonEvtxName
    
    if (-not (Test-Path $evtxPath)) {
        Write-Host "[!] No Sysmon EVTX in $folder" -ForegroundColor Yellow
        return
    }
    
    Write-Host "[*] Processing $evtxPath" -ForegroundColor Cyan
    $jsonOutPath = Join-Path $folder $SysmonJsonName
    
    try {
        # Start JSON array
        "[" | Set-Content -Path $jsonOutPath -Encoding UTF8 -NoNewline
        
        $firstEvent = $true
        $eventCount = 0
        
        # Stream events instead of loading all at once
        Get-WinEvent -Path $evtxPath -ErrorAction Stop | ForEach-Object {
            try {
                $evt = $_
                $xml = [xml]$evt.ToXml()
                $sys = $xml.Event.System
                $eventDataNode = $xml.Event.EventData
                
                # Build EventData fields
                $dataFields = @{}
                if ($eventDataNode -and $eventDataNode.Data) {
                    foreach ($d in $eventDataNode.Data) {
                        $name = $d.Name
                        if ([string]::IsNullOrWhiteSpace($name)) {
                            $name = "Field"
                        }
                        $dataFields[$name] = $d.'#text'
                    }
                }
                
                # Parse RuleName for MITRE technique
                $techniqueId = $null
                $techniqueName = $null
                if ($dataFields.ContainsKey("RuleName") -and $dataFields["RuleName"]) {
                    $rule = $dataFields["RuleName"]
                    if ($rule -match "technique_id=([^,]+)") {
                        $techniqueId = $matches[1]
                    }
                    if ($rule -match "technique_name=([^,]+)") {
                        $techniqueName = $matches[1]
                    }
                }
                
                # Build event object
                $eventObj = [ordered]@{
                    RecordId      = $sys.EventRecordID
                    EventId       = $sys.EventID
                    Version       = $sys.Version
                    Level         = $sys.Level
                    Task          = $sys.Task
                    Opcode        = $sys.Opcode
                    Keywords      = $sys.Keywords
                    TimeCreated   = $sys.TimeCreated.SystemTime
                    Computer      = $sys.Computer
                    Channel       = $sys.Channel
                    Provider      = $sys.Provider.Name
                    TechniqueId   = $techniqueId
                    TechniqueName = $techniqueName
                    EventData     = $dataFields
                }
                
                # Add comma before event (except first)
                if (-not $firstEvent) {
                    "," | Add-Content -Path $jsonOutPath -NoNewline
                }
                $firstEvent = $false
                
                # Convert to JSON and append
                $json = $eventObj | ConvertTo-Json -Depth 8 -Compress
                $json | Add-Content -Path $jsonOutPath -NoNewline
                
                $eventCount++
                if ($eventCount % 1000 -eq 0) {
                    Write-Host "  [*] Processed $eventCount events..." -ForegroundColor Gray
                }
            }
            catch {
                Write-Host "[!] Error parsing event: $($_.Exception.Message)" -ForegroundColor Red
            }
        }
        
        # Close JSON array
        "]" | Add-Content -Path $jsonOutPath -NoNewline
        
        Write-Host "[+] Wrote $eventCount events to JSON -> $jsonOutPath" -ForegroundColor Green
    }
    catch {
        Write-Host "[!] Error processing $evtxPath : $($_.Exception.Message)" -ForegroundColor Red
    }
}
