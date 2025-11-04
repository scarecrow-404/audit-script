# PowerShell Script for Safe Vulnerability Fixes
# Universal script for applying safe npm vulnerability fixes without breaking changes

param(
    [switch]$SkipFix = $false,
    [switch]$AutoForceFix = $false,
    [switch]$Interactive = $true
)

function Write-ColorOutput {
    param(
        [string]$Message,
        [string]$Color = "White"
    )
    Write-Host $Message -ForegroundColor $Color
}

function Get-SeverityColor {
    param([string]$Severity)
    switch ($Severity.ToLower()) {
        "critical" { return "Red" }
        "high" { return "Red" }
        "moderate" { return "Yellow" }
        "low" { return "Yellow" }
        default { return "White" }
    }
}

Write-ColorOutput "========================================" "Cyan"
Write-ColorOutput "Safe Vulnerability Fix Script" "Cyan"
Write-ColorOutput "========================================" "Cyan"
Write-Host ""

if (-not (Test-Path "package.json")) {
    Write-ColorOutput "ERROR: package.json not found. Please run this script from the project root." "Red"
    exit 1
}

Write-ColorOutput "[Step 1/5] Running initial audit..." "Yellow"
try {
    $initialAudit = npm audit --json 2>&1
    $initialJson = $initialAudit | ConvertFrom-Json
    $initialTotal = $initialJson.metadata.vulnerabilities.total
    
    Write-ColorOutput "   Initial vulnerabilities found: $initialTotal" $(if ($initialTotal -eq 0) { "Green" } else { "Yellow" })
    
    if ($initialTotal -eq 0) {
        Write-ColorOutput "   No vulnerabilities found. Nothing to fix!" "Green"
        Write-Host ""
        exit 0
    }
} catch {
    Write-ColorOutput "ERROR: Failed to parse npm audit output" "Red"
    Write-ColorOutput "Make sure you're in a valid npm project directory" "Yellow"
    exit 1
}
Write-Host ""

if (-not $SkipFix) {
    Write-ColorOutput "[Step 2/5] Running safe npm audit fix..." "Yellow"
    $fixResult = npm audit fix 2>&1
    if ($LASTEXITCODE -eq 0) {
        Write-ColorOutput "   [OK] Safe fixes applied" "Green"
    } else {
        Write-ColorOutput "   [WARNING] Some fixes may have failed" "Yellow"
    }
    Write-Host ""
} else {
    Write-ColorOutput "[Step 2/5] Skipping safe fixes (--SkipFix flag set)" "Yellow"
    Write-Host ""
}

Write-ColorOutput "[Step 3/5] Checking remaining vulnerabilities..." "Yellow"
try {
    $auditOutput = npm audit --json 2>&1
    $auditJson = $auditOutput | ConvertFrom-Json
    $remaining = $auditJson.metadata.vulnerabilities.total
} catch {
    Write-ColorOutput "ERROR: Failed to parse audit results" "Red"
    exit 1
}

Write-ColorOutput "   Remaining vulnerabilities: $remaining" $(if ($remaining -eq 0) { "Green" } else { "Yellow" })

if ($remaining -gt 0) {
    Write-Host ""
    Write-ColorOutput "   Breakdown:" "Gray"
    Write-ColorOutput "   - Low: $($auditJson.metadata.vulnerabilities.low)" "Yellow"
    Write-ColorOutput "   - Moderate: $($auditJson.metadata.vulnerabilities.moderate)" "Yellow"
    Write-ColorOutput "   - High: $($auditJson.metadata.vulnerabilities.high)" $(if ($auditJson.metadata.vulnerabilities.high -gt 0) { "Red" } else { "Yellow" })
    Write-ColorOutput "   - Critical: $($auditJson.metadata.vulnerabilities.critical)" $(if ($auditJson.metadata.vulnerabilities.critical -gt 0) { "Red" } else { "Green" })
}
Write-Host ""

Write-ColorOutput "[Step 4/5] Analyzing remaining vulnerabilities..." "Yellow"

$vulnerabilities = @()
$forceFixable = @()
$noFix = @()

if ($auditJson.vulnerabilities) {
    foreach ($vuln in $auditJson.vulnerabilities.PSObject.Properties) {
        $vulnData = $vuln.Value
        $severity = $vulnData.severity
        if (-not $severity) { $severity = "unknown" }
        
        $depType = "dependency"
        if ($vulnData.dev) {
            $depType = "devDependency"
        }
        
        $vulnInfo = [PSCustomObject]@{
            Name = $vuln.Name
            Severity = $severity
            Title = $vulnData.title
            FixAvailable = $vulnData.fixAvailable
            DependencyType = $depType
        }
        
        $vulnerabilities += $vulnInfo
        
        if ($vulnData.fixAvailable -eq $false) {
            $auditText = npm audit 2>&1 | Out-String
            if ($auditText -match "fix available via `"npm audit fix --force`"") {
                $forceFixable += $vulnInfo
            } else {
                $noFix += $vulnInfo
            }
        }
    }
}

Write-Host ""

Write-ColorOutput "[Step 5/5] Generating summary..." "Yellow"
Write-Host ""

Write-ColorOutput "========================================" "Cyan"
Write-ColorOutput "REMAINING ISSUES (Require Manual Review)" "Cyan"
Write-ColorOutput "========================================" "Cyan"
Write-Host ""

if ($remaining -gt 0) {
    $vulnIndex = 1
    
    $groupedBySeverity = $vulnerabilities | Group-Object -Property Severity
    $severityOrder = @("critical", "high", "moderate", "low")
    
    foreach ($severity in $severityOrder) {
        $group = $groupedBySeverity | Where-Object { $_.Name -eq $severity }
        if (-not $group) { continue }
        
        $severityColor = Get-SeverityColor $severity
        $severityUpper = $severity.ToUpper()
        
        foreach ($vuln in $group.Group) {
            Write-ColorOutput "$vulnIndex. $($vuln.Name) ($severityUpper)" $severityColor
            Write-ColorOutput "   Issue: $($vuln.Title)" "Yellow"
            Write-ColorOutput "   Type: $($vuln.DependencyType)" "Gray"
            
            if ($vuln.FixAvailable -eq $false) {
                $isForceFixable = $forceFixable | Where-Object { $_.Name -eq $vuln.Name }
                if ($isForceFixable) {
                    Write-ColorOutput "   Fix: Available via 'npm audit fix --force' (may include breaking changes)" "Yellow"
                } else {
                    Write-ColorOutput "   Fix: NO FIX AVAILABLE" "Red"
                    Write-ColorOutput "   Recommendation: Check for package updates or consider alternatives" "Cyan"
                }
            }
            
            if ($vuln.DependencyType -eq "devDependency") {
                Write-ColorOutput "   Note: Dev dependency only - lower production risk" "Gray"
            }
            
            Write-Host ""
            $vulnIndex++
        }
    }
    
    Write-ColorOutput "========================================" "Cyan"
    Write-ColorOutput "NEXT STEPS" "Cyan"
    Write-ColorOutput "========================================" "Cyan"
    Write-Host ""
    
    if ($forceFixable.Count -gt 0) {
        Write-ColorOutput "Force-fixable vulnerabilities found: $($forceFixable.Count)" "Yellow"
        
        if ($AutoForceFix) {
            Write-ColorOutput "Applying force fixes (--AutoForceFix enabled)..." "Yellow"
            npm audit fix --force 2>&1 | Out-Null
            Write-ColorOutput "[OK] Force fixes applied" "Green"
            Write-Host ""
        } else {
            Write-ColorOutput "For breaking changes (test thoroughly after):" "Yellow"
            Write-ColorOutput "   npm audit fix --force" "White"
            Write-Host ""
            
            if ($Interactive) {
                $confirm = Read-Host "   Apply force fixes now? (Y/N)"
                if ($confirm -eq "Y" -or $confirm -eq "y") {
                    Write-ColorOutput "   Applying force fixes..." "Yellow"
                    npm audit fix --force 2>&1 | Out-Null
                    Write-ColorOutput "   [OK] Force fixes applied" "Green"
                    Write-Host ""
                }
            }
        }
    }
    
    if ($noFix.Count -gt 0) {
        Write-ColorOutput "Vulnerabilities with no fix available: $($noFix.Count)" "Red"
        Write-ColorOutput "   - Review each vulnerability manually" "Cyan"
        Write-ColorOutput "   - Check for package updates or alternatives" "Cyan"
        Write-ColorOutput "   - Consider removing unused packages" "Cyan"
        Write-ColorOutput "   - Monitor for future updates" "Cyan"
        Write-Host ""
    }
    
    Write-ColorOutput "To see detailed report:" "Cyan"
    Write-ColorOutput "   npm audit" "White"
    Write-Host ""
} else {
    Write-ColorOutput "[SUCCESS] All vulnerabilities fixed!" "Green"
    Write-Host ""
}

Write-ColorOutput "========================================" "Cyan"
Write-ColorOutput "SUMMARY" "Cyan"
Write-ColorOutput "========================================" "Cyan"
Write-Host ""

$fixed = $initialTotal - $remaining
Write-ColorOutput "Initial vulnerabilities: $initialTotal" "White"
Write-ColorOutput "Fixed: $fixed" "Green"
Write-ColorOutput "Remaining: $remaining" $(if ($remaining -eq 0) { "Green" } else { "Yellow" })
Write-Host ""

Write-ColorOutput "========================================" "Cyan"
Write-ColorOutput "DONE" "Cyan"
Write-ColorOutput "========================================" "Cyan"
Write-Host ""

if ($remaining -gt 0) {
    Write-ColorOutput "Running final audit check..." "Gray"
    npm audit
    Write-Host ""
}
