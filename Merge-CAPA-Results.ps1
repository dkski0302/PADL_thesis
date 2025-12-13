# Merge CAPA Categories with Top Capabilities
# Creates a comprehensive Results table combining category summaries with specific examples

param(
    [string]$DetailedCSV = "CAPA_Analysis_Results.csv",
    [string]$OutputCSV = "CAPA_Comprehensive_Results.csv",
    [string]$OutputMarkdown = "CAPA_Results_Table.md"
)

Write-Host "Creating comprehensive CAPA results table..." -ForegroundColor Cyan

if (-not (Test-Path $DetailedCSV)) {
    Write-Host "ERROR: $DetailedCSV not found!" -ForegroundColor Red
    Write-Host "Please run Analyze-CAPA-Capabilities.ps1 first." -ForegroundColor Yellow
    exit
}

# Read detailed capability data
$capabilities = Import-Csv $DetailedCSV

# Define behavioral category mappings
$categoryMappings = @{
    "Process Execution" = @{
        Patterns = @(
            "*create process*", "*execute*", "*shellcode*", "*inject*", 
            "*allocate*memory*", "*suspend*", "*resume*", "*terminate process*"
        )
        Description = "Process creation, injection, and manipulation"
    }
    
    "File Operations" = @{
        Patterns = @(
            "*file*", "*read file*", "*write file*", "*delete file*", 
            "*copy file*", "*move file*", "*enumerate files*", "*exists*"
        )
        Description = "File creation, modification, and enumeration"
    }
    
    "Registry Manipulation" = @{
        Patterns = @(
            "*registry*", "*create*registry*", "*delete*registry*", 
            "*query*registry*", "*enumerate*registry*"
        )
        Description = "Windows Registry access and modification"
    }
    
    "Network Communication" = @{
        Patterns = @(
            "*socket*", "*send data*", "*receive data*", "*dns*", 
            "*http*", "*initialize winsock*", "*connect*"
        )
        Description = "Network connectivity and data transmission"
    }
    
    "Cryptographic Operations" = @{
        Patterns = @(
            "*encrypt*", "*decrypt*", "*hash*", "*xor*", "*aes*", 
            "*rc4*", "*md5*", "*sha*", "*base64*", "*blowfish*", "*des*"
        )
        Description = "Encryption, hashing, and encoding"
    }
    
    "Persistence Mechanisms" = @{
        Patterns = @(
            "*persist*", "*autorun*", "*startup*", "*service*", 
            "*scheduled*", "*shortcut*", "*shimming*"
        )
        Description = "Persistence and auto-start techniques"
    }
    
    "Anti-Analysis" = @{
        Patterns = @(
            "*debugger*", "*vm-detection*", "*sandbox*", "*anti-vm*", 
            "*delay*", "*breakpoint*"
        )
        Description = "Debugger and virtualization detection"
    }
    
    "Information Discovery" = @{
        Patterns = @(
            "*enumerate*", "*get system*", "*get file*", "*query*", 
            "*get disk*", "*get process*", "*version*", "*get installed*"
        )
        Description = "System and environment reconnaissance"
    }
    
    "Data Manipulation" = @{
        Patterns = @(
            "*compress*", "*decompress*", "*encode*", "*decode*",
            "*checksum*", "*adler*", "*crc32*", "*zlib*"
        )
        Description = "Data compression and encoding"
    }
}

# Function to match capability to category
function Get-CapabilityCategory {
    param($CapabilityName)
    
    foreach ($categoryName in $categoryMappings.Keys) {
        $patterns = $categoryMappings[$categoryName].Patterns
        
        foreach ($pattern in $patterns) {
            if ($CapabilityName -like $pattern) {
                return $categoryName
            }
        }
    }
    
    return "Other"
}

# Categorize all capabilities
$categorizedCapabilities = @{}

foreach ($cap in $capabilities) {
    $category = Get-CapabilityCategory -CapabilityName $cap.'CAPA Capability'
    
    if (-not $categorizedCapabilities.ContainsKey($category)) {
        $categorizedCapabilities[$category] = @()
    }
    
    $categorizedCapabilities[$category] += $cap
}

# Build comprehensive results
$comprehensiveResults = @()

foreach ($categoryName in $categoryMappings.Keys | Sort-Object) {
    $categoryInfo = $categoryMappings[$categoryName]
    $categoryCaps = $categorizedCapabilities[$categoryName]
    
    if (-not $categoryCaps -or $categoryCaps.Count -eq 0) {
        continue
    }
    
    # Calculate category-level statistics (using max occurrence)
    $maxMalicious = 0
    $maxBenign = 0
    $totalCapabilities = $categoryCaps.Count
    
    foreach ($cap in $categoryCaps) {
        $malCount = [int]$cap.'Malicious (n=50)'
        $benCount = [int]$cap.'Benign (n=10)'
        
        if ($malCount -gt $maxMalicious) { $maxMalicious = $malCount }
        if ($benCount -gt $maxBenign) { $maxBenign = $benCount }
    }
    
    $maliciousPercent = [Math]::Round(($maxMalicious / 50) * 100, 1)
    $benignPercent = [Math]::Round(($maxBenign / 10) * 100, 1)
    
    $precision = if (($maxMalicious + $maxBenign) -gt 0) {
        [Math]::Round(($maxMalicious / ($maxMalicious + $maxBenign)) * 100, 1)
    } else { 0 }
    
    # Get top 3 most discriminative capabilities in this category
    $topCaps = $categoryCaps | 
        ForEach-Object {
            $malPct = [double]$_.'Malicious %'
            $benPct = [double]$_.'Benign %'
            $prec = [double]$_.'Precision %'
            
            [PSCustomObject]@{
                Capability = $_.'CAPA Capability'
                MaliciousCount = $_.'Malicious (n=50)'
                Score = ($malPct - $benPct) * ($prec / 100)
                FullData = $_
            }
        } | 
        Sort-Object Score -Descending | 
        Select-Object -First 3
    
    # Format example capabilities
    $exampleCapabilities = ($topCaps | ForEach-Object { $_.Capability }) -join "; "
    
    # Calculate average correlation for category
    $avgCorrelation = if ($categoryCaps.Count -gt 0) {
        $correlations = $categoryCaps | ForEach-Object { [double]$_.'Correlation (r)' }
        $avgCorr = ($correlations | Measure-Object -Average).Average
        [Math]::Round($avgCorr, 4)
    } else { 0 }
    
    $result = [PSCustomObject]@{
        'Behavioral Category' = $categoryName
        'Description' = $categoryInfo.Description
        'Malicious (n=50)' = $maxMalicious
        'Malicious %' = $maliciousPercent
        'Benign (n=10)' = $maxBenign
        'Benign %' = $benignPercent
        'Precision %' = $precision
        'Avg Correlation (r)' = $avgCorrelation
        'Total Capabilities' = $totalCapabilities
        'Example Capabilities' = $exampleCapabilities
    }
    
    $comprehensiveResults += $result
}

# Sort by malicious percentage (descending)
$comprehensiveResults = $comprehensiveResults | Sort-Object 'Malicious %' -Descending

# Display results
Write-Host "`n========================================" -ForegroundColor Cyan
Write-Host "Comprehensive CAPA Behavioral Analysis" -ForegroundColor Cyan
Write-Host "========================================`n" -ForegroundColor Cyan

# Display summary table
$comprehensiveResults | Select-Object 'Behavioral Category', 'Malicious (n=50)', 'Malicious %', 'Benign (n=10)', 'Benign %', 'Precision %', 'Avg Correlation (r)', 'Total Capabilities' | Format-Table -AutoSize

# Export to CSV
$outputPath = Join-Path (Get-Location) $OutputCSV
$comprehensiveResults | Export-Csv -Path $outputPath -NoTypeInformation -Encoding UTF8

Write-Host "Comprehensive results exported to: $outputPath" -ForegroundColor Green

# Create detailed Markdown table for thesis
$markdownPath = Join-Path (Get-Location) $OutputMarkdown
$markdown = @()

$markdown += "# CAPA Behavioral Indicator Detection Analysis"
$markdown += ""
$markdown += "## Summary Table"
$markdown += ""
$markdown += "| Behavioral Category | Description | Malicious (n=50) | Malicious % | Benign (n=10) | Benign % | Precision % | Avg Correlation | Capabilities |"
$markdown += "|---------------------|-------------|------------------|-------------|---------------|----------|-------------|-----------------|--------------|"

foreach ($result in $comprehensiveResults) {
    $markdown += "| $($result.'Behavioral Category') | $($result.Description) | $($result.'Malicious (n=50)') | $($result.'Malicious %') | $($result.'Benign (n=10)') | $($result.'Benign %') | $($result.'Precision %') | $($result.'Avg Correlation (r)') | $($result.'Total Capabilities') |"
}

$markdown += ""
$markdown += "## Detailed Breakdown by Category"
$markdown += ""

foreach ($categoryName in ($comprehensiveResults.'Behavioral Category')) {
    $categoryData = $comprehensiveResults | Where-Object { $_.'Behavioral Category' -eq $categoryName }
    $categoryCaps = $categorizedCapabilities[$categoryName]
    
    $markdown += "### $categoryName"
    $markdown += ""
    $markdown += "**Description:** $($categoryData.Description)"
    $markdown += ""
    $markdown += "**Detection Statistics:**"
    $markdown += "- Malicious: $($categoryData.'Malicious (n=50)') of 50 ($($categoryData.'Malicious %')%)"
    $markdown += "- Benign: $($categoryData.'Benign (n=10)') of 10 ($($categoryData.'Benign %')%)"
    $markdown += "- Precision: $($categoryData.'Precision %')%"
    $markdown += "- Average Correlation with PADL: $($categoryData.'Avg Correlation (r)')"
    $markdown += ""
    $markdown += "**Top Capabilities Detected:**"
    
    # Show top 5 capabilities
    $topCapsDetail = $categoryCaps | 
        Sort-Object { [double]$_.'Malicious %' } -Descending |
        Select-Object -First 5
    
    foreach ($cap in $topCapsDetail) {
        $markdown += "- **$($cap.'CAPA Capability')**: $($cap.'Malicious (n=50)') malicious ($($cap.'Malicious %')%), $($cap.'Benign (n=10)') benign ($($cap.'Benign %')%), Precision: $($cap.'Precision %')%, r = $($cap.'Correlation (r)')"
    }
    
    $markdown += ""
}

$markdown | Out-File -FilePath $markdownPath -Encoding UTF8

Write-Host "Markdown report exported to: $markdownPath" -ForegroundColor Green

# Create a "For Thesis" simplified table
Write-Host "`n========================================" -ForegroundColor Cyan
Write-Host "Simplified Table for Thesis" -ForegroundColor Cyan
Write-Host "========================================`n" -ForegroundColor Cyan

$thesisTable = $comprehensiveResults | Select-Object @{
    Name = 'Behavioral Category'
    Expression = { $_.'Behavioral Category' }
}, @{
    Name = 'Malicious n (%)'
    Expression = { "$($_.'Malicious (n=50)') ($($_.'Malicious %')%)" }
}, @{
    Name = 'Benign n (%)'
    Expression = { "$($_.'Benign (n=10)') ($($_.'Benign %')%)" }
}, @{
    Name = 'Precision %'
    Expression = { $_.'Precision %' }
}, @{
    Name = 'Example Capabilities'
    Expression = { 
        $examples = $_.'Example Capabilities' -split '; '
        if ($examples.Count -gt 2) {
            ($examples[0..1] -join ', ') + ", ..."
        } else {
            $examples -join ', '
        }
    }
}

$thesisTable | Format-Table -Wrap -AutoSize

Write-Host "`n========================================" -ForegroundColor Cyan
Write-Host "Summary Statistics" -ForegroundColor Cyan
Write-Host "========================================" -ForegroundColor Cyan

$totalCapabilities = ($comprehensiveResults | Measure-Object 'Total Capabilities' -Sum).Sum
$avgPrecision = ($comprehensiveResults | Measure-Object 'Precision %' -Average).Average
$avgCorrelation = ($comprehensiveResults | Measure-Object 'Avg Correlation (r)' -Average).Average

Write-Host "Total unique capabilities detected: $totalCapabilities" -ForegroundColor Yellow
Write-Host "Behavioral categories analyzed: $($comprehensiveResults.Count)" -ForegroundColor Yellow
Write-Host "Average precision across categories: $([Math]::Round($avgPrecision, 1))%" -ForegroundColor Yellow
Write-Host "Average correlation with PADL scores: $([Math]::Round($avgCorrelation, 4))" -ForegroundColor Yellow
Write-Host ""
Write-Host "Categories with 100% malicious detection:" -ForegroundColor Green
$universalCategories = $comprehensiveResults | Where-Object { $_.'Malicious %' -eq 100 }
$universalCategories.'Behavioral Category' | ForEach-Object { Write-Host "  - $_" -ForegroundColor White }
Write-Host ""
Write-Host "Categories with <100% malicious detection:" -ForegroundColor Yellow
$partialCategories = $comprehensiveResults | Where-Object { $_.'Malicious %' -lt 100 }
$partialCategories | ForEach-Object { 
    Write-Host "  - $($_.'Behavioral Category'): $($_.'Malicious %')% (n=$($_.'Malicious (n=50)'))" -ForegroundColor White 
}

Write-Host "`n========================================" -ForegroundColor Cyan
Write-Host "Analysis Complete!" -ForegroundColor Cyan
Write-Host "========================================" -ForegroundColor Cyan

Write-Host "`nFiles created:" -ForegroundColor Green
Write-Host "  1. $OutputCSV - Full data for spreadsheet" -ForegroundColor White
Write-Host "  2. $OutputMarkdown - Formatted report with all details" -ForegroundColor White
Write-Host ""
Write-Host "Use the simplified table above for your thesis Results section." -ForegroundColor Cyan
Write-Host "The markdown file contains detailed breakdowns for reference." -ForegroundColor Cyan
