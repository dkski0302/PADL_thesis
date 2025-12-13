# Merge Timing CSV Data into PADL_Thesis_Results.xlsx
# FIXED: Use string conversion and let Excel handle types

$baseDir = "C:\Users\snk10\OneDrive\Documents\Master's program\Thesis\Thesis 1 - AI-Polymorphic Malware\Thesis Report\PADL_Reports"
$csvDir = Join-Path $baseDir "analysis_output"

Write-Host "="*80 -ForegroundColor Cyan
Write-Host "MERGING TIMING DATA INTO EXCEL WORKBOOK" -ForegroundColor Cyan
Write-Host "="*80 -ForegroundColor Cyan
Write-Host ""

# Find Excel file
$possiblePaths = @(
    "C:\Users\snk10\OneDrive\Documents\Master's program\Thesis\Thesis 1 - AI-Polymorphic Malware\Thesis Report\PADL_Thesis_Results.xlsx",
    (Join-Path $baseDir "PADL_Thesis_Results.xlsx"),
    (Join-Path (Split-Path $baseDir -Parent) "PADL_Thesis_Results.xlsx")
)

$excelFile = $null
foreach ($path in $possiblePaths) {
    if (Test-Path $path) {
        $excelFile = $path
        Write-Host "✓ Found Excel file: $excelFile" -ForegroundColor Green
        break
    }
}

if (-not $excelFile) {
    Write-Host "ERROR: Could not find PADL_Thesis_Results.xlsx" -ForegroundColor Red
    Write-Host ""
    Write-Host "Please enter the full path:" -ForegroundColor Yellow
    $excelFile = Read-Host "Path"
    
    if (-not (Test-Path $excelFile)) {
        Write-Host "ERROR: File not found" -ForegroundColor Red
        pause
        exit
    }
}

Write-Host ""

# Check CSV files
$csv1 = Join-Path $csvDir "first_detection_times.csv"
$csv2 = Join-Path $csvDir "all_detections.csv"
$csv3 = Join-Path $csvDir "technique_timing_stats.csv"

$missingFiles = @()
if (-not (Test-Path $csv1)) { $missingFiles += "first_detection_times.csv" }
if (-not (Test-Path $csv2)) { $missingFiles += "all_detections.csv" }
if (-not (Test-Path $csv3)) { $missingFiles += "technique_timing_stats.csv" }

if ($missingFiles.Count -gt 0) {
    Write-Host "ERROR: Missing CSV files" -ForegroundColor Red
    $missingFiles | ForEach-Object { Write-Host "  - $_" -ForegroundColor Red }
    pause
    exit
}

Write-Host "Starting Excel..." -ForegroundColor Green
Write-Host ""

# Create Excel COM object
try {
    $excel = New-Object -ComObject Excel.Application
    $excel.Visible = $false
    $excel.DisplayAlerts = $false
} catch {
    Write-Host "ERROR: Could not start Excel" -ForegroundColor Red
    pause
    exit
}

try {
    Write-Host "Opening workbook..." -ForegroundColor Yellow
    $workbook = $excel.Workbooks.Open($excelFile)
    
    # Function to add worksheet - SIMPLIFIED APPROACH
    function Add-OrReplaceWorksheet {
        param(
            $workbook,
            [string]$sheetName,
            [string]$csvPath
        )
        
        Write-Host "  Processing: $sheetName" -ForegroundColor Cyan
        
        # Delete existing sheet
        foreach ($sheet in $workbook.Worksheets) {
            if ($sheet.Name -eq $sheetName) {
                Write-Host "    - Deleting existing sheet..." -ForegroundColor Yellow
                $sheet.Delete()
                break
            }
        }
        
        # Add new worksheet
        $newSheet = $workbook.Worksheets.Add()
        $newSheet.Name = $sheetName
        
        # Read CSV as raw text to avoid type conversion issues
        Write-Host "    - Reading CSV..." -ForegroundColor Green
        $csvContent = Get-Content -Path $csvPath
        
        if ($csvContent.Count -eq 0) {
            Write-Host "    - WARNING: CSV is empty!" -ForegroundColor Yellow
            return $newSheet
        }
        
        # Process line by line
        $row = 1
        foreach ($line in $csvContent) {
            $col = 1
            $values = $line -split ','
            
            foreach ($value in $values) {
                # Remove quotes if present
                $cleanValue = $value.Trim('"')
                
                # Write as string, let Excel convert
                $newSheet.Cells.Item($row, $col) = $cleanValue
                
                $col++
            }
            
            # Format header row
            if ($row -eq 1) {
                for ($c = 1; $c -le $values.Count; $c++) {
                    $newSheet.Cells.Item(1, $c).Font.Bold = $true
                    $newSheet.Cells.Item(1, $c).Interior.Color = 15123099
                }
            }
            
            $row++
        }
        
        # Format columns
        $newSheet.Columns.AutoFit() | Out-Null
        
        # Freeze top row
        $newSheet.Range("A2").Select() | Out-Null
        $excel.ActiveWindow.FreezePanes = $true
        
        Write-Host "    - Imported $($csvContent.Count - 1) rows" -ForegroundColor Green
        return $newSheet
    }
    
    # Import CSV files
    Write-Host "Adding CSV data as worksheets..." -ForegroundColor Yellow
    Write-Host ""
    
    $sheet1 = Add-OrReplaceWorksheet -workbook $workbook -sheetName "First_Detection_Times" -csvPath $csv1
    $sheet2 = Add-OrReplaceWorksheet -workbook $workbook -sheetName "All_Detections" -csvPath $csv2
    $sheet3 = Add-OrReplaceWorksheet -workbook $workbook -sheetName "Technique_Timing" -csvPath $csv3
    
    Write-Host ""
    Write-Host "Adding timing columns to Raw_Data sheet..." -ForegroundColor Yellow
    
    # Find Raw_Data sheet
    $rawDataSheet = $null
    foreach ($sheet in $workbook.Worksheets) {
        if ($sheet.Name -eq "Raw_Data") {
            $rawDataSheet = $sheet
            break
        }
    }
    
    if ($rawDataSheet -ne $null) {
        Write-Host "  Found Raw_Data sheet" -ForegroundColor Green
        
        # Find last column
        $lastCol = $rawDataSheet.UsedRange.Columns.Count
        $newCol1 = $lastCol + 1
        $newCol2 = $lastCol + 2
        $newCol3 = $lastCol + 3
        
        # Get column letters
        function Get-ColumnLetter {
            param([int]$col)
            $letter = ""
            while ($col -gt 0) {
                $mod = ($col - 1) % 26
                $letter = [char](65 + $mod) + $letter
                $col = [math]::Floor(($col - $mod) / 26)
            }
            return $letter
        }
        
        $col1Letter = Get-ColumnLetter $newCol1
        $col2Letter = Get-ColumnLetter $newCol2
        $col3Letter = Get-ColumnLetter $newCol3
        
        Write-Host "  Adding columns: $col1Letter, $col2Letter, $col3Letter" -ForegroundColor Cyan
        
        # Add headers using .Item() method
        $rawDataSheet.Cells.Item(1, $newCol1) = "First_Detection_Time"
        $rawDataSheet.Cells.Item(1, $newCol1).Font.Bold = $true
        $rawDataSheet.Cells.Item(1, $newCol1).Interior.Color = 49407
        
        $rawDataSheet.Cells.Item(1, $newCol2) = "Total_Events"
        $rawDataSheet.Cells.Item(1, $newCol2).Font.Bold = $true
        $rawDataSheet.Cells.Item(1, $newCol2).Interior.Color = 49407
        
        $rawDataSheet.Cells.Item(1, $newCol3) = "Techniques_Detected"
        $rawDataSheet.Cells.Item(1, $newCol3).Font.Bold = $true
        $rawDataSheet.Cells.Item(1, $newCol3).Interior.Color = 49407
        
        # Add VLOOKUP formulas
        Write-Host "  Adding VLOOKUP formulas..." -ForegroundColor Green
        
        $lastRow = $rawDataSheet.UsedRange.Rows.Count
        
        for ($row = 2; $row -le $lastRow; $row++) {
            $sampleCell = "B$row"
            
            # Use .Item() method for formula assignment
            $rawDataSheet.Cells.Item($row, $newCol1).Formula = "=IFERROR(VLOOKUP($sampleCell,First_Detection_Times!A:C,3,FALSE),0)"
            $rawDataSheet.Cells.Item($row, $newCol2).Formula = "=IFERROR(VLOOKUP($sampleCell,First_Detection_Times!A:D,4,FALSE),0)"
            $rawDataSheet.Cells.Item($row, $newCol3).Formula = "=IFERROR(VLOOKUP($sampleCell,First_Detection_Times!A:E,5,FALSE),0)"
        }
        
        # Format columns
        $rawDataSheet.Columns.Item($newCol1).NumberFormat = "0.0"
        $rawDataSheet.Columns.Item($newCol2).NumberFormat = "0"
        $rawDataSheet.Columns.Item($newCol3).NumberFormat = "0"
        
        Write-Host "  ✓ Added 3 timing columns" -ForegroundColor Green
    } else {
        Write-Host "  WARNING: Raw_Data sheet not found" -ForegroundColor Yellow
    }
    
    # Save and close
    Write-Host ""
    Write-Host "Saving workbook..." -ForegroundColor Yellow
    $workbook.Save()
    $workbook.Close()
    
    Write-Host ""
    Write-Host "="*80 -ForegroundColor Green
    Write-Host "SUCCESS!" -ForegroundColor Green
    Write-Host "="*80 -ForegroundColor Green
    Write-Host ""
    Write-Host "Added 3 worksheets:" -ForegroundColor Yellow
    Write-Host "  1. First_Detection_Times"
    Write-Host "  2. All_Detections"
    Write-Host "  3. Technique_Timing"
    Write-Host ""
    Write-Host "Updated Raw_Data with 3 columns:" -ForegroundColor Yellow
    Write-Host "  - First_Detection_Time"
    Write-Host "  - Total_Events"
    Write-Host "  - Techniques_Detected"
    Write-Host ""
    
} catch {
    Write-Host ""
    Write-Host "ERROR:" -ForegroundColor Red
    Write-Host $_.Exception.Message -ForegroundColor Red
    Write-Host ""
} finally {
    if ($excel) {
        $excel.Quit()
        [System.Runtime.Interopservices.Marshal]::ReleaseComObject($excel) | Out-Null
    }
    [System.GC]::Collect()
    [System.GC]::WaitForPendingFinalizers()
}

Write-Host "Press Enter to exit..."
Read-Host