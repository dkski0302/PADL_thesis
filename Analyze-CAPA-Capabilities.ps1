# CAPA Capability Analysis Script for PADL Thesis Research
# Analyzes CAPA capabilities across malicious and benign samples with correlation to PADL scores

param(
    [string]$ReportPath = "C:\Users\snk10\OneDrive\Documents\Master's program\Thesis\Thesis 1 - AI-Polymorphic Malware\Thesis Report\PADL_Reports",
    [string]$OutputCSV = "CAPA_Analysis_Results.csv"
)

# Function to calculate Pearson correlation coefficient
function Get-PearsonCorrelation {
    param(
        [double[]]$X,  # Capability presence (0 or 1)
        [double[]]$Y   # PADL scores
    )
    
    if ($X.Count -ne $Y.Count -or $X.Count -eq 0) {
        return 0
    }
    
    $n = $X.Count
    $sumX = ($X | Measure-Object -Sum).Sum
    $sumY = ($Y | Measure-Object -Sum).Sum
    $sumXY = 0
    $sumX2 = 0
    $sumY2 = 0
    
    for ($i = 0; $i -lt $n; $i++) {
        $sumXY += $X[$i] * $Y[$i]
        $sumX2 += $X[$i] * $X[$i]
        $sumY2 += $Y[$i] * $Y[$i]
    }
    
    $numerator = ($n * $sumXY) - ($sumX * $sumY)
    $denominator = [Math]::Sqrt((($n * $sumX2) - ($sumX * $sumX)) * (($n * $sumY2) - ($sumY * $sumY)))
    
    if ($denominator -eq 0) {
        return 0
    }
    
    return [Math]::Round($numerator / $denominator, 4)
}

# Function to extract CAPA capabilities from report
function Get-CAPACapabilities {
    param($Report)
    
    $capabilities = @()
    
    # Extract from signatures - parse the data array for specific capabilities
    if ($Report.signatures) {
        foreach ($signature in $Report.signatures) {
            # Only process CAPA-related signatures
            if ($signature.name -match "flare_capa" -or $signature.description -match "CAPA detected") {
                
                # Parse the data array to extract specific capabilities
                if ($signature.data) {
                    foreach ($dataItem in $signature.data) {
                        # Data items have properties like "dropped", "target", "payload"
                        foreach ($prop in $dataItem.PSObject.Properties) {
                            $dataString = $prop.Value
                            
                            # Format: "SHA256 hash - category/subcategory capability description (X matches), other capability (Y matches)"
                            # Extract everything after " - "
                            if ($dataString -match ' - (.+)$') {
                                $capabilitiesString = $matches[1]
                                
                                # Split by comma to get individual capabilities
                                $individualCaps = $capabilitiesString -split ',\s*'
                                
                                foreach ($cap in $individualCaps) {
                                    # Remove match counts like "(3 matches)"
                                    $cleanCap = $cap -replace '\s*\(\d+\s+matches?\)\s*$', ''
                                    $cleanCap = $cleanCap.Trim()
                                    
                                    # Extract the capability description
                                    # Format can be:
                                    #   "category/subcategory action description"
                                    #   "action description"
                                    
                                    # If there's a slash, take everything after the last slash
                                    if ($cleanCap -match '/([^/]+)$') {
                                        $capability = $matches[1].Trim()
                                    }
                                    else {
                                        $capability = $cleanCap
                                    }
                                    
                                    # Only add non-empty capabilities with reasonable length
                                    if ($capability -ne "" -and $capability.Length -gt 3 -and $capability.Length -lt 100) {
                                        $capabilities += $capability
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    
    # Also extract MITRE ATT&CK techniques
    if ($Report.mitre_attck) {
        foreach ($technique in $Report.mitre_attck.PSObject.Properties) {
            $capabilities += $technique.Name
        }
    }
    
    return $capabilities | Select-Object -Unique
}

# Function to extract PADL score from report
function Get-PADLScore {
    param($Report)
    
    # Check for PADL score in the padl section
    if ($Report.padl -and $Report.padl.score) {
        return [double]$Report.padl.score
    }
    elseif ($Report.padl_score) {
        return [double]$Report.padl_score
    }
    elseif ($Report.detection_score) {
        return [double]$Report.detection_score
    }
    elseif ($Report.behavioral_score) {
        return [double]$Report.behavioral_score
    }
    
    return 0
}

# Function to determine if sample is malicious based on filename
function Test-IsMalicious {
    param($FileName)
    
    # Local and network variants are malicious
    if ($FileName -match "report_local\d+\.json" -or $FileName -match "report_network\d+\.json") {
        return $true
    }
    
    # Benign samples
    if ($FileName -match "report_benign\d+\.json") {
        return $false
    }
    
    # Default to checking filename for other patterns
    if ($FileName -match "malware|malicious|blackmamba|blackoctober") {
        return $true
    }
    
    return $false
}

# Function to get sample type for reporting
function Get-SampleType {
    param($FileName)
    
    if ($FileName -match "report_local\d+\.json") {
        return "Local"
    }
    elseif ($FileName -match "report_network\d+\.json") {
        return "Network"
    }
    elseif ($FileName -match "report_benign\d+\.json") {
        return "Benign"
    }
    
    return "Unknown"
}

Write-Host "Starting CAPA Capability Analysis..." -ForegroundColor Cyan
Write-Host "Report Path: $ReportPath" -ForegroundColor Yellow

# Get all report JSON files (benign, local, network)
$reportFiles = Get-ChildItem -Path $ReportPath -Filter "report_*.json" -File
if (-not $reportFiles) {
    Write-Host "No report files found in path" -ForegroundColor Red
    Write-Host "Looking for files matching: report_benign*.json, report_local*.json, report_network*.json" -ForegroundColor Red
    exit
}

Write-Host "Found $($reportFiles.Count) report files" -ForegroundColor Green

# Initialize data structures
$allSamples = @()
$allCapabilities = @{}

# Process each report file
foreach ($file in $reportFiles) {
    Write-Host "Processing: $($file.Name)..." -ForegroundColor Gray
    
    try {
        $content = Get-Content -Path $file.FullName -Raw -Encoding UTF8
        $report = $content | ConvertFrom-Json
        
        $isMalicious = Test-IsMalicious -FileName $file.Name
        $sampleType = Get-SampleType -FileName $file.Name
        $padlScore = Get-PADLScore -Report $report
        $capabilities = Get-CAPACapabilities -Report $report
        
        Write-Host "  Type: $sampleType | PADL Score: $padlScore | Capabilities: $($capabilities.Count)" -ForegroundColor DarkGray
        
        $sample = [PSCustomObject]@{
            FileName = $file.Name
            SampleType = $sampleType
            IsMalicious = $isMalicious
            PADLScore = $padlScore
            Capabilities = $capabilities
        }
        
        $allSamples += $sample
        
        # Track all unique capabilities
        foreach ($capability in $capabilities) {
            if (-not $allCapabilities.ContainsKey($capability)) {
                $allCapabilities[$capability] = @{
                    MaliciousCount = 0
                    BenignCount = 0
                    MaliciousPresence = @()
                    BenignPresence = @()
                    PADLScores = @()
                }
            }
        }
    }
    catch {
        Write-Host "  Error processing $($file.Name): $_" -ForegroundColor Red
    }
}

Write-Host "`nTotal samples processed: $($allSamples.Count)" -ForegroundColor Green

# Count malicious and benign samples
$maliciousSamples = $allSamples | Where-Object { $_.IsMalicious }
$benignSamples = $allSamples | Where-Object { -not $_.IsMalicious }
$localSamples = $allSamples | Where-Object { $_.SampleType -eq "Local" }
$networkSamples = $allSamples | Where-Object { $_.SampleType -eq "Network" }

Write-Host "Malicious samples (total): $($maliciousSamples.Count)" -ForegroundColor Yellow
Write-Host "  - Local variants: $($localSamples.Count)" -ForegroundColor Gray
Write-Host "  - Network variants: $($networkSamples.Count)" -ForegroundColor Gray
Write-Host "Benign samples: $($benignSamples.Count)" -ForegroundColor Yellow

# Show total unique capabilities found
Write-Host "`nTotal unique capabilities found: $($allCapabilities.Keys.Count)" -ForegroundColor Green
if ($allCapabilities.Keys.Count -eq 0) {
    Write-Host "`nWARNING: No capabilities were extracted from the reports!" -ForegroundColor Red
    Write-Host "This likely means the JSON structure doesn't match the extraction logic." -ForegroundColor Red
    Write-Host "Please check the diagnostic output or provide a sample JSON structure." -ForegroundColor Red
    exit
}

# Show sample of capabilities found
Write-Host "`nSample of capabilities found (first 10):" -ForegroundColor Cyan
$allCapabilities.Keys | Select-Object -First 10 | ForEach-Object {
    Write-Host "  - $_" -ForegroundColor Gray
}

# Calculate statistics for each capability
Write-Host "`nCalculating capability statistics..." -ForegroundColor Cyan

$results = @()

foreach ($capabilityName in $allCapabilities.Keys | Sort-Object) {
    # Initialize presence arrays for correlation
    $presenceVector = @()
    $padlScoreVector = @()
    
    # Count occurrences in malicious samples
    $maliciousCount = 0
    foreach ($sample in $maliciousSamples) {
        $hasCapability = $sample.Capabilities -contains $capabilityName
        if ($hasCapability) {
            $maliciousCount++
        }
        $presenceVector += if ($hasCapability) { 1 } else { 0 }
        $padlScoreVector += $sample.PADLScore
    }
    
    # Count occurrences in benign samples
    $benignCount = 0
    foreach ($sample in $benignSamples) {
        $hasCapability = $sample.Capabilities -contains $capabilityName
        if ($hasCapability) {
            $benignCount++
        }
        $presenceVector += if ($hasCapability) { 1 } else { 0 }
        $padlScoreVector += $sample.PADLScore
    }
    
    # Calculate percentages
    $maliciousPercent = if ($maliciousSamples.Count -gt 0) { 
        [Math]::Round(($maliciousCount / $maliciousSamples.Count) * 100, 2) 
    } else { 0 }
    
    $benignPercent = if ($benignSamples.Count -gt 0) { 
        [Math]::Round(($benignCount / $benignSamples.Count) * 100, 2) 
    } else { 0 }
    
    # Calculate Precision: TP / (TP + FP)
    # TP = detected in malicious, FP = detected in benign
    $precision = if (($maliciousCount + $benignCount) -gt 0) {
        [Math]::Round(($maliciousCount / ($maliciousCount + $benignCount)) * 100, 2)
    } else { 0 }
    
    # Calculate Pearson correlation coefficient
    $correlation = Get-PearsonCorrelation -X $presenceVector -Y $padlScoreVector
    
    $result = [PSCustomObject]@{
        'CAPA Capability' = $capabilityName
        "Malicious (n=$($maliciousSamples.Count))" = $maliciousCount
        'Malicious %' = $maliciousPercent
        "Benign (n=$($benignSamples.Count))" = $benignCount
        'Benign %' = $benignPercent
        'Precision %' = $precision
        'Correlation (r)' = $correlation
    }
    
    $results += $result
}

# Sort by correlation coefficient (descending)
$results = $results | Sort-Object { [double]$_.'Correlation (r)' } -Descending

# Display results
Write-Host "`n========================================" -ForegroundColor Cyan
Write-Host "CAPA Capability Analysis Results" -ForegroundColor Cyan
Write-Host "========================================`n" -ForegroundColor Cyan

$results | Format-Table -AutoSize

# Export to CSV
$outputPath = Join-Path (Get-Location) $OutputCSV
$results | Export-Csv -Path $outputPath -NoTypeInformation -Encoding UTF8

Write-Host "`nResults exported to: $outputPath" -ForegroundColor Green

# Display summary statistics
Write-Host "`n========================================" -ForegroundColor Cyan
Write-Host "Summary Statistics" -ForegroundColor Cyan
Write-Host "========================================" -ForegroundColor Cyan
Write-Host "Total capabilities analyzed: $($results.Count)" -ForegroundColor Yellow
Write-Host "Capabilities with strong positive correlation (r > 0.5): $(($results | Where-Object { [double]$_.'Correlation (r)' -gt 0.5 }).Count)" -ForegroundColor Yellow
Write-Host "Capabilities with moderate correlation (0.3 < r <= 0.5): $(($results | Where-Object { [double]$_.'Correlation (r)' -gt 0.3 -and [double]$_.'Correlation (r)' -le 0.5 }).Count)" -ForegroundColor Yellow
Write-Host "Capabilities with weak correlation (r <= 0.3): $(($results | Where-Object { [double]$_.'Correlation (r)' -le 0.3 }).Count)" -ForegroundColor Yellow

# Display top 10 most correlated capabilities
Write-Host "`n========================================" -ForegroundColor Cyan
Write-Host "Top 10 Capabilities by Correlation" -ForegroundColor Cyan
Write-Host "========================================`n" -ForegroundColor Cyan
$results | Select-Object -First 10 | Format-Table -AutoSize

Write-Host "`nAnalysis complete!" -ForegroundColor Green
