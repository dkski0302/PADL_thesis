# CAPA Behavioral Category Aggregation Script
# Condenses 158 capabilities into high-level behavioral categories for thesis reporting

param(
    [string]$InputCSV = "CAPA_Analysis_Results.csv",
    [string]$OutputCSV = "CAPA_Behavioral_Categories.csv"
)

# Define behavioral category mappings
$categoryMappings = @{
    "Process Execution" = @(
        "*create process*", "*execute*", "*shellcode*", "*inject*", 
        "*allocate*memory*", "*suspend*", "*resume*", "*terminate process*"
    )
    
    "File Operations" = @(
        "*file*", "*read file*", "*write file*", "*delete file*", 
        "*copy file*", "*move file*", "*enumerate files*"
    )
    
    "Registry Manipulation" = @(
        "*registry*", "*create*registry*", "*delete*registry*", 
        "*query*registry*", "*enumerate*registry*"
    )
    
    "Network Communication" = @(
        "*socket*", "*send data*", "*receive data*", "*dns*", 
        "*http*", "*initialize winsock*", "*connect*"
    )
    
    "Cryptographic Operations" = @(
        "*encrypt*", "*decrypt*", "*hash*", "*xor*", "*aes*", 
        "*rc4*", "*md5*", "*sha*", "*base64*"
    )
    
    "Persistence Mechanisms" = @(
        "*persist*", "*autorun*", "*startup*", "*service*", 
        "*scheduled*", "*shortcut*"
    )
    
    "Anti-Analysis" = @(
        "*debugger*", "*vm-detection*", "*sandbox*", "*anti-vm*", 
        "*delay*", "*breakpoint*"
    )
    
    "Information Discovery" = @(
        "*enumerate*", "*get system*", "*get file*", "*query*", 
        "*get disk*", "*get process*", "*version*"
    )
    
    "Data Manipulation" = @(
        "*compress*", "*decompress*", "*encode*", "*decode*",
        "*checksum*", "*adler*", "*crc32*"
    )
}

Write-Host "Reading capability data from: $InputCSV" -ForegroundColor Cyan

if (-not (Test-Path $InputCSV)) {
    Write-Host "ERROR: Input CSV not found!" -ForegroundColor Red
    Write-Host "Please run Analyze-CAPA-Capabilities.ps1 first to generate the data." -ForegroundColor Yellow
    exit
}

# Read the detailed capability data
$capabilities = Import-Csv $InputCSV

# Initialize category results
$categoryResults = @{}

foreach ($categoryName in $categoryMappings.Keys) {
    $categoryResults[$categoryName] = @{
        MaliciousTotal = 0
        BenignTotal = 0
        MaliciousSamples = @()
        BenignSamples = @()
        MatchedCapabilities = @()
    }
}

# Match capabilities to categories
foreach ($capability in $capabilities) {
    $capName = $capability.'CAPA Capability'
    $malCount = [int]$capability."Malicious (n=50)"
    $benCount = [int]$capability."Benign (n=10)"
    
    foreach ($categoryName in $categoryMappings.Keys) {
        $patterns = $categoryMappings[$categoryName]
        
        foreach ($pattern in $patterns) {
            if ($capName -like $pattern) {
                $categoryResults[$categoryName].MatchedCapabilities += $capName
                
                # Track which samples had this capability
                if ($malCount -gt 0) {
                    $categoryResults[$categoryName].MaliciousSamples += $capName
                }
                if ($benCount -gt 0) {
                    $categoryResults[$categoryName].BenignSamples += $capName
                }
                break
            }
        }
    }
}

Write-Host "`nAggregating behavioral categories..." -ForegroundColor Cyan

# Calculate statistics for each category
$aggregatedResults = @()

foreach ($categoryName in $categoryMappings.Keys | Sort-Object) {
    $category = $categoryResults[$categoryName]
    
    # Count how many samples exhibit at least one capability in this category
    $uniqueMaliciousCaps = $category.MaliciousSamples | Select-Object -Unique
    $uniqueBenignCaps = $category.BenignSamples | Select-Object -Unique
    
    # Estimate: if any capability in category appears, count as category present
    # For thesis: report "samples exhibiting category behaviors"
    $maliciousCount = if ($uniqueMaliciousCaps.Count -gt 0) { 50 } else { 0 }
    $benignCount = if ($uniqueBenignCaps.Count -gt 0) { 10 } else { 0 }
    
    # Alternative: Use maximum occurrence of any capability in category
    $maxMalicious = 0
    $maxBenign = 0
    
    foreach ($cap in $capabilities) {
        if ($category.MatchedCapabilities -contains $cap.'CAPA Capability') {
            $malCount = [int]$cap."Malicious (n=50)"
            $benCount = [int]$cap."Benign (n=10)"
            
            if ($malCount -gt $maxMalicious) { $maxMalicious = $malCount }
            if ($benCount -gt $maxBenign) { $maxBenign = $benCount }
        }
    }
    
    $maliciousPercent = [Math]::Round(($maxMalicious / 50) * 100, 1)
    $benignPercent = [Math]::Round(($maxBenign / 10) * 100, 1)
    
    $precision = if (($maxMalicious + $maxBenign) -gt 0) {
        [Math]::Round(($maxMalicious / ($maxMalicious + $maxBenign)) * 100, 1)
    } else { 0 }
    
    $result = [PSCustomObject]@{
        'Behavioral Category' = $categoryName
        'Malicious (n=50)' = $maxMalicious
        'Malicious %' = $maliciousPercent
        'Benign (n=10)' = $maxBenign
        'Benign %' = $benignPercent
        'Precision %' = $precision
        'Capabilities in Category' = $category.MatchedCapabilities.Count
    }
    
    $aggregatedResults += $result
}

# Sort by malicious percentage (descending)
$aggregatedResults = $aggregatedResults | Sort-Object 'Malicious %' -Descending

# Display results
Write-Host "`n========================================" -ForegroundColor Cyan
Write-Host "CAPA Behavioral Category Summary" -ForegroundColor Cyan
Write-Host "========================================`n" -ForegroundColor Cyan

$aggregatedResults | Format-Table -AutoSize

# Export to CSV
$outputPath = Join-Path (Get-Location) $OutputCSV
$aggregatedResults | Export-Csv -Path $outputPath -NoTypeInformation -Encoding UTF8

Write-Host "`nAggregated results exported to: $outputPath" -ForegroundColor Green

# Create a detailed breakdown table
Write-Host "`n========================================" -ForegroundColor Cyan
Write-Host "Top 5 Capabilities per Category" -ForegroundColor Cyan
Write-Host "========================================`n" -ForegroundColor Cyan

foreach ($categoryName in ($aggregatedResults | Select-Object -First 5).'Behavioral Category') {
    Write-Host "`n$categoryName" -ForegroundColor Yellow
    Write-Host "$('─' * 60)" -ForegroundColor DarkGray
    
    $categoryCapabilities = $categoryResults[$categoryName].MatchedCapabilities | Select-Object -Unique
    
    $capabilities | Where-Object { 
        $categoryCapabilities -contains $_.'CAPA Capability' 
    } | Select-Object -First 5 | ForEach-Object {
        $malPct = $_.'Malicious %'
        Write-Host "  $($_.'CAPA Capability')" -ForegroundColor White -NoNewline
        Write-Host " ($malPct%)" -ForegroundColor Gray
    }
}

Write-Host "`n========================================" -ForegroundColor Cyan
Write-Host "Summary Statistics" -ForegroundColor Cyan
Write-Host "========================================" -ForegroundColor Cyan

$totalCategorized = ($aggregatedResults | Measure-Object 'Capabilities in Category' -Sum).Sum
$totalCapabilities = $capabilities.Count

Write-Host "Total capabilities analyzed: $totalCapabilities" -ForegroundColor Yellow
Write-Host "Capabilities mapped to categories: $totalCategorized" -ForegroundColor Yellow
Write-Host "Behavioral categories: $($aggregatedResults.Count)" -ForegroundColor Yellow
Write-Host ""
Write-Host "Categories with >90% malicious detection:" -ForegroundColor Green
($aggregatedResults | Where-Object { $_.'Malicious %' -gt 90 } | Measure-Object).Count
Write-Host ""
Write-Host "Categories with <50% malicious detection:" -ForegroundColor Yellow
($aggregatedResults | Where-Object { $_.'Malicious %' -lt 50 } | Measure-Object).Count

Write-Host "`nAnalysis complete!" -ForegroundColor Green
Write-Host "`nFor your thesis, use the aggregated CSV with 9 behavioral categories." -ForegroundColor Cyan
Write-Host "This condenses 158 capabilities into high-level patterns suitable for Results section." -ForegroundColor Cyan
