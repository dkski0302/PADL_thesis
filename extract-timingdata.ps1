# PADL Timing Data Extraction - FILTERED TO 120 SECOND WINDOW
# Only includes events within the first 120 seconds

$baseDir = "C:\Users\snk10\OneDrive\Documents\Master's program\Thesis\Thesis 1 - AI-Polymorphic Malware\Thesis Report\PADL_Reports"
$streamDir = Join-Path $baseDir "stream"
$outputDir = Join-Path $baseDir "analysis_output"

# Create output directory
if (-not (Test-Path $outputDir)) {
    New-Item -ItemType Directory -Path $outputDir | Out-Null
}

# Initialize data structures
$firstDetectionTimes = @()
$allDetections = @()
$techniqueTimes = @{}

# Statistics tracking
$totalEventsProcessed = 0
$eventsWithin120s = 0
$eventsAfter120s = 0

Write-Host "="*80 -ForegroundColor Cyan
Write-Host "PADL TIMING DATA EXTRACTION - 120 SECOND WINDOW FILTER" -ForegroundColor Cyan
Write-Host "="*80 -ForegroundColor Cyan
Write-Host ""

# Get all event stream files
$streamFiles = Get-ChildItem -Path $streamDir -Filter "padl_event_stream_*.json"
Write-Host "Found $($streamFiles.Count) files to process" -ForegroundColor Green
Write-Host ""

foreach ($file in $streamFiles) {
    # Extract sample name
    $sampleName = $file.BaseName -replace 'padl_event_stream_', ''
    
    # Determine variant type
    $variantType = switch -Wildcard ($sampleName) {
        'local*'   { 'Localized' }
        'network*' { 'Network' }
        'benign*'  { 'Benign' }
        default    { 'Unknown' }
    }
    
    try {
        # Read and parse JSON
        $jsonContent = Get-Content -Path $file.FullName -Raw -Encoding UTF8
        $events = $jsonContent | ConvertFrom-Json
        
        # Check if events exist
        if (-not $events -or $events.Count -eq 0) {
            $firstDetectionTimes += [PSCustomObject]@{
                Sample              = $sampleName
                Variant_Type        = $variantType
                First_Detection_Time = 0.0
                Total_Events        = 0
                Techniques_Detected = 0
                Events_Filtered     = 0
            }
            Write-Host "  $($sampleName.PadRight(15)) - No events" -ForegroundColor Gray
            continue
        }
        
        # Reset arrays for this sample
        $times = @()
        $techniques = @()
        $filteredCount = 0
        
        foreach ($event in $events) {
            $totalEventsProcessed++
            
            if ($event.time -ne $null) {
                $time = [double]$event.time
                
                # **CRITICAL FILTER: Only include events within 120 seconds**
                if ($time -le 120.0) {
                    $eventsWithin120s++
                    
                    # Extract MITRE technique from code
                    if ($event.code) {
                        $codeParts = $event.code -split '\|'
                        $technique = $codeParts[0]
                        
                        # Only track if it starts with T (MITRE technique)
                        if ($technique -match '^T\d') {
                            $times += $time
                            $techniques += $technique
                            
                            # Store technique timing globally
                            if (-not $techniqueTimes.ContainsKey($technique)) {
                                $techniqueTimes[$technique] = @()
                            }
                            $techniqueTimes[$technique] += $time
                            
                            # Store all detection details
                            $allDetections += [PSCustomObject]@{
                                Sample       = $sampleName
                                Variant_Type = $variantType
                                Time         = $time
                                Technique    = $technique
                                Code         = $event.code
                            }
                        }
                    }
                } else {
                    # Event after 120 seconds - filter it out
                    $eventsAfter120s++
                    $filteredCount++
                }
            }
        }
        
        # Calculate first detection time for THIS sample
        if ($times.Count -gt 0) {
            $firstTime = ($times | Measure-Object -Minimum).Minimum
            $uniqueTechniques = ($techniques | Select-Object -Unique).Count
            
            $firstDetectionTimes += [PSCustomObject]@{
                Sample              = $sampleName
                Variant_Type        = $variantType
                First_Detection_Time = $firstTime
                Total_Events        = $times.Count
                Techniques_Detected = $uniqueTechniques
                Events_Filtered     = $filteredCount
            }
            
            $filterMsg = if ($filteredCount -gt 0) { " (filtered: $filteredCount)" } else { "" }
            Write-Host "  $($sampleName.PadRight(15)) - First: $($firstTime.ToString('0.00').PadLeft(6))s, Events: $($times.Count.ToString().PadLeft(3))$filterMsg" -ForegroundColor Green
        } else {
            # No MITRE techniques within 120s
            $firstDetectionTimes += [PSCustomObject]@{
                Sample              = $sampleName
                Variant_Type        = $variantType
                First_Detection_Time = 0.0
                Total_Events        = 0
                Techniques_Detected = 0
                Events_Filtered     = $filteredCount
            }
            $filterMsg = if ($filteredCount -gt 0) { " (all $filteredCount events were >120s)" } else { "" }
            Write-Host "  $($sampleName.PadRight(15)) - No techniques within 120s$filterMsg" -ForegroundColor Yellow
        }
        
    } catch {
        Write-Host "  $($sampleName.PadRight(15)) - ERROR: $($_.Exception.Message)" -ForegroundColor Red
        $firstDetectionTimes += [PSCustomObject]@{
            Sample              = $sampleName
            Variant_Type        = $variantType
            First_Detection_Time = $null
            Total_Events        = $null
            Techniques_Detected = $null
            Events_Filtered     = $null
        }
    }
}

Write-Host ""
Write-Host "="*80 -ForegroundColor Cyan
Write-Host "EXTRACTION COMPLETE - 120 SECOND WINDOW" -ForegroundColor Cyan
Write-Host "="*80 -ForegroundColor Cyan
Write-Host ""
Write-Host "Event Filtering Summary:" -ForegroundColor Yellow
Write-Host "  Total events processed: $totalEventsProcessed"
Write-Host "  Events within 120s: $eventsWithin120s" -ForegroundColor Green
Write-Host "  Events after 120s (filtered): $eventsAfter120s" -ForegroundColor Red
Write-Host "  Percentage retained: $([Math]::Round($eventsWithin120s/$totalEventsProcessed*100, 1))%" -ForegroundColor Green
Write-Host ""

# Calculate statistics
$validTimes = $firstDetectionTimes | Where-Object { $_.First_Detection_Time -gt 0 } | Select-Object -ExpandProperty First_Detection_Time
$zeroCount = ($firstDetectionTimes | Where-Object { $_.First_Detection_Time -eq 0 }).Count

# Function to calculate median
function Get-Median {
    param([double[]]$values)
    if ($values.Count -eq 0) { return 0 }
    $sorted = $values | Sort-Object
    $count = $sorted.Count
    if ($count % 2 -eq 0) {
        return ($sorted[$count/2 - 1] + $sorted[$count/2]) / 2
    } else {
        return $sorted[[Math]::Floor($count/2)]
    }
}

Write-Host "="*80 -ForegroundColor Cyan
Write-Host "OVERALL TIMING STATISTICS (120s WINDOW)" -ForegroundColor Cyan
Write-Host "="*80 -ForegroundColor Cyan
Write-Host "Total samples processed:      $($firstDetectionTimes.Count)"
Write-Host "Samples with detections:      $($validTimes.Count)" -ForegroundColor Green
Write-Host "Samples with zero detections: $zeroCount"
Write-Host ""

if ($validTimes.Count -gt 0) {
    Write-Host "First Detection Timing:" -ForegroundColor Yellow
    $median = Get-Median -values $validTimes
    $mean = ($validTimes | Measure-Object -Average).Average
    $std = if ($validTimes.Count -gt 1) {
        [Math]::Sqrt((($validTimes | ForEach-Object { [Math]::Pow($_ - $mean, 2) } | Measure-Object -Sum).Sum) / $validTimes.Count)
    } else { 0 }
    $min = ($validTimes | Measure-Object -Minimum).Minimum
    $max = ($validTimes | Measure-Object -Maximum).Maximum

    Write-Host "  Median: $($median.ToString('0.1')) seconds" -ForegroundColor Green
    Write-Host "  Mean:   $($mean.ToString('0.1')) seconds" -ForegroundColor Green
    Write-Host "  Std:    $($std.ToString('0.1')) seconds"
    Write-Host "  Min:    $($min.ToString('0.1')) seconds"
    Write-Host "  Max:    $($max.ToString('0.1')) seconds"
}

# Statistics by variant type
Write-Host ""
Write-Host "="*80 -ForegroundColor Cyan
Write-Host "TIMING BY VARIANT TYPE (120s WINDOW)" -ForegroundColor Cyan
Write-Host "="*80 -ForegroundColor Cyan

foreach ($variant in @('Localized', 'Network', 'Benign')) {
    $variantData = $firstDetectionTimes | Where-Object { $_.Variant_Type -eq $variant }
    $variantValid = $variantData | Where-Object { $_.First_Detection_Time -gt 0 } | Select-Object -ExpandProperty First_Detection_Time
    $variantZero = ($variantData | Where-Object { $_.First_Detection_Time -eq 0 }).Count
    
    if ($variantValid.Count -gt 0) {
        $vMedian = Get-Median -values $variantValid
        $vMean = ($variantValid | Measure-Object -Average).Average
        $vStd = if ($variantValid.Count -gt 1) {
            [Math]::Sqrt((($variantValid | ForEach-Object { [Math]::Pow($_ - $vMean, 2) } | Measure-Object -Sum).Sum) / $variantValid.Count)
        } else { 0 }
        
        Write-Host ""
        Write-Host "$variant (n=$($variantData.Count)):" -ForegroundColor Yellow
        Write-Host "  Detected: $($variantValid.Count)/$($variantData.Count)" -ForegroundColor Green
        Write-Host "  Zero detections: $variantZero"
        Write-Host "  Median: $($vMedian.ToString('0.1'))s"
        Write-Host "  Mean:   $($vMean.ToString('0.1'))s"
        Write-Host "  Std:    $($vStd.ToString('0.1'))s"
    } else {
        Write-Host ""
        Write-Host "$variant (n=$($variantData.Count)):" -ForegroundColor Yellow
        Write-Host "  No valid detections within 120s" -ForegroundColor Gray
    }
}

# Technique-specific timing
if ($techniqueTimes.Count -gt 0) {
    Write-Host ""
    Write-Host "="*80 -ForegroundColor Cyan
    Write-Host "TECHNIQUE-SPECIFIC MEDIAN DETECTION TIMES (120s WINDOW)" -ForegroundColor Cyan
    Write-Host "="*80 -ForegroundColor Cyan

    $techniqueStats = @()
    foreach ($technique in ($techniqueTimes.Keys | Sort-Object)) {
        $times = $techniqueTimes[$technique]
        $tMedian = Get-Median -values $times
        $tMean = ($times | Measure-Object -Average).Average
        $tStd = if ($times.Count -gt 1) {
            [Math]::Sqrt((($times | ForEach-Object { [Math]::Pow($_ - $tMean, 2) } | Measure-Object -Sum).Sum) / $times.Count)
        } else { 0 }
        
        $techniqueStats += [PSCustomObject]@{
            Technique   = $technique
            Detections  = $times.Count
            Median_Time = $tMedian
            Mean_Time   = $tMean
            Std_Time    = $tStd
        }
        
        Write-Host "$($technique.PadRight(15)) - Median: $($tMedian.ToString('0.1').PadLeft(6))s, Mean: $($tMean.ToString('0.1').PadLeft(6))s, Count: $($times.Count.ToString().PadLeft(3))"
    }
}

# Early window analysis
if ($allDetections.Count -gt 0) {
    Write-Host ""
    Write-Host "="*80 -ForegroundColor Cyan
    Write-Host "EARLY WINDOW ANALYSIS (ALL WITHIN 120s)" -ForegroundColor Cyan
    Write-Host "="*80 -ForegroundColor Cyan

    $within10s  = ($allDetections | Where-Object { $_.Time -le 10 }).Count
    $within30s  = ($allDetections | Where-Object { $_.Time -le 30 }).Count
    $within60s  = ($allDetections | Where-Object { $_.Time -le 60 }).Count
    $within120s = $allDetections.Count  # All are within 120s by definition
    $total = $allDetections.Count
    
    Write-Host "Total ATT&CK detections (within 120s): $total"
    Write-Host "Within 10s:  $($within10s.ToString().PadLeft(3)) ($([Math]::Round($within10s/$total*100, 1))%)"
    Write-Host "Within 30s:  $($within30s.ToString().PadLeft(3)) ($([Math]::Round($within30s/$total*100, 1))%)"
    Write-Host "Within 60s:  $($within60s.ToString().PadLeft(3)) ($([Math]::Round($within60s/$total*100, 1))%)"
    Write-Host "Within 120s: $($within120s.ToString().PadLeft(3)) (100.0%)"
}

# Save all files
Write-Host ""
Write-Host "="*80 -ForegroundColor Cyan
Write-Host "SAVING DATA FILES" -ForegroundColor Cyan
Write-Host "="*80 -ForegroundColor Cyan

# 1. First detection times
$firstCsv = Join-Path $outputDir "first_detection_times.csv"
$firstDetectionTimes | Export-Csv -Path $firstCsv -NoTypeInformation
Write-Host "✓ Saved: first_detection_times.csv" -ForegroundColor Green

# 2. All detections
if ($allDetections.Count -gt 0) {
    $allCsv = Join-Path $outputDir "all_detections.csv"
    $allDetections | Export-Csv -Path $allCsv -NoTypeInformation
    Write-Host "✓ Saved: all_detections.csv" -ForegroundColor Green
}

# 3. Technique statistics
if ($techniqueStats.Count -gt 0) {
    $techCsv = Join-Path $outputDir "technique_timing_stats.csv"
    $techniqueStats | Export-Csv -Path $techCsv -NoTypeInformation
    Write-Host "✓ Saved: technique_timing_stats.csv" -ForegroundColor Green
}

# 4. Summary report
$summaryFile = Join-Path $outputDir "timing_analysis_summary.txt"
$summaryContent = @"
================================================================================
PADL TIMING ANALYSIS SUMMARY (120 SECOND WINDOW)
================================================================================

FILTERING SUMMARY:
  Total events processed: $totalEventsProcessed
  Events within 120s: $eventsWithin120s ($([Math]::Round($eventsWithin120s/$totalEventsProcessed*100, 1))%)
  Events after 120s (filtered): $eventsAfter120s ($([Math]::Round($eventsAfter120s/$totalEventsProcessed*100, 1))%)

OVERALL STATISTICS:
  Total samples: $($firstDetectionTimes.Count)
  Samples with detections: $($validTimes.Count)
  Zero-detection samples: $zeroCount
"@

if ($validTimes.Count -gt 0) {
    $summaryContent += @"

  Median time-to-first-detection: $($median.ToString('0.1'))s
  Mean time-to-first-detection: $($mean.ToString('0.1'))s
  Standard deviation: $($std.ToString('0.1'))s
  Min: $($min.ToString('0.1'))s
  Max: $($max.ToString('0.1'))s
"@
}

$summaryContent += "`n`nBY VARIANT TYPE:"

foreach ($variant in @('Localized', 'Network', 'Benign')) {
    $variantData = $firstDetectionTimes | Where-Object { $_.Variant_Type -eq $variant }
    $variantValid = $variantData | Where-Object { $_.First_Detection_Time -gt 0 } | Select-Object -ExpandProperty First_Detection_Time
    
    if ($variantValid.Count -gt 0) {
        $vMedian = Get-Median -values $variantValid
        $vMean = ($variantValid | Measure-Object -Average).Average
        $summaryContent += @"

  $variant (n=$($variantData.Count)):
    Detected: $($variantValid.Count)/$($variantData.Count)
    Median: $($vMedian.ToString('0.1'))s
    Mean: $($vMean.ToString('0.1'))s
"@
    }
}

if ($techniqueStats.Count -gt 0) {
    $summaryContent += "`n`nTECHNIQUE-SPECIFIC TIMING:"
    foreach ($ts in $techniqueStats) {
        $summaryContent += "`n  $($ts.Technique): Median=$($ts.Median_Time.ToString('0.1'))s, Count=$($ts.Detections)"
    }
}

if ($allDetections.Count -gt 0) {
    $summaryContent += @"


EARLY WINDOW COVERAGE:
  Total detections: $total
  Within 10s: $within10s ($([Math]::Round($within10s/$total*100, 1))%)
  Within 30s: $within30s ($([Math]::Round($within30s/$total*100, 1))%)
  Within 60s: $within60s ($([Math]::Round($within60s/$total*100, 1))%)
  Within 120s: $within120s (100.0%)
"@
}

$summaryContent | Out-File -FilePath $summaryFile -Encoding UTF8
Write-Host "✓ Saved: timing_analysis_summary.txt" -ForegroundColor Green

Write-Host ""
Write-Host "="*80 -ForegroundColor Cyan
Write-Host "ALL FILES SAVED TO:" -ForegroundColor Green
Write-Host "  $outputDir" -ForegroundColor Yellow
Write-Host "="*80 -ForegroundColor Cyan
Write-Host ""
Write-Host "Press Enter to exit..."
Read-Host