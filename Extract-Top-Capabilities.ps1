# Top Discriminative CAPA Capabilities Script
# Extracts the most meaningful capabilities for thesis Results section

param(
    [string]$InputCSV = "CAPA_Analysis_Results.csv",
    [string]$OutputCSV = "CAPA_Top_Capabilities.csv",
    [int]$TopN = 15
)

Write-Host "Extracting top $TopN most discriminative capabilities..." -ForegroundColor Cyan

if (-not (Test-Path $InputCSV)) {
    Write-Host "ERROR: Input CSV not found!" -ForegroundColor Red
    exit
}

$capabilities = Import-Csv $InputCSV

# Calculate discriminative score for each capability
# Score = (Malicious % - Benign %) * (Precision / 100) * abs(Correlation)
$rankedCapabilities = $capabilities | ForEach-Object {
    $malPct = [double]$_.'Malicious %'
    $benPct = [double]$_.'Benign %'
    $precision = [double]$_.'Precision %'
    $correlation = [double]$_.'Correlation (r)'
    
    # Discriminative score: how well it separates malicious from benign
    $discriminativeScore = ($malPct - $benPct) * ($precision / 100)
    
    [PSCustomObject]@{
        'CAPA Capability' = $_.'CAPA Capability'
        'Malicious (n=50)' = $_.'Malicious (n=50)'
        'Malicious %' = $_.'Malicious %'
        'Benign (n=10)' = $_.'Benign (n=10)'
        'Benign %' = $_.'Benign %'
        'Precision %' = $_.'Precision %'
        'Correlation (r)' = $_.'Correlation (r)'
        'Discriminative Score' = [Math]::Round($discriminativeScore, 2)
    }
}

# Sort by discriminative score (descending)
$topCapabilities = $rankedCapabilities | 
    Sort-Object 'Discriminative Score' -Descending |
    Select-Object -First $TopN

Write-Host "`n========================================" -ForegroundColor Cyan
Write-Host "Top $TopN Most Discriminative Capabilities" -ForegroundColor Cyan
Write-Host "========================================`n" -ForegroundColor Cyan

$topCapabilities | Select-Object 'CAPA Capability', 'Malicious (n=50)', 'Malicious %', 'Benign (n=10)', 'Benign %', 'Precision %', 'Correlation (r)' | Format-Table -AutoSize

# Export
$outputPath = Join-Path (Get-Location) $OutputCSV
$topCapabilities | Select-Object -ExcludeProperty 'Discriminative Score' | Export-Csv -Path $outputPath -NoTypeInformation -Encoding UTF8

Write-Host "`nTop capabilities exported to: $outputPath" -ForegroundColor Green

# Create frequency tier analysis
Write-Host "`n========================================" -ForegroundColor Cyan
Write-Host "Capability Frequency Distribution" -ForegroundColor Cyan
Write-Host "========================================`n" -ForegroundColor Cyan

$universal = ($capabilities | Where-Object { [int]$_.'Malicious (n=50)' -eq 50 }).Count
$common = ($capabilities | Where-Object { [int]$_.'Malicious (n=50)' -ge 25 -and [int]$_.'Malicious (n=50)' -lt 50 }).Count
$uncommon = ($capabilities | Where-Object { [int]$_.'Malicious (n=50)' -ge 10 -and [int]$_.'Malicious (n=50)' -lt 25 }).Count
$rare = ($capabilities | Where-Object { [int]$_.'Malicious (n=50)' -lt 10 }).Count

Write-Host "Universal (100%, n=50):  $universal capabilities" -ForegroundColor Green
Write-Host "Common (50-99%, n=25-49): $common capabilities" -ForegroundColor Yellow
Write-Host "Uncommon (20-49%, n=10-24): $uncommon capabilities" -ForegroundColor Cyan
Write-Host "Rare (<20%, n=1-9):      $rare capabilities" -ForegroundColor Gray

Write-Host "`nAnalysis complete!" -ForegroundColor Green
