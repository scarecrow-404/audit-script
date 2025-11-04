# PowerShell Script for NPM Audit
# Universal script for auditing and fixing npm vulnerabilities in any npm project

param(
    [switch]$SkipFix = $false,
    [switch]$AutoForceFix = $false,
    [string]$ReportPath = ""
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
Write-ColorOutput "NPM Vulnerability Audit Tool" "Cyan"
Write-ColorOutput "========================================" "Cyan"
Write-Host ""

if (-not (Test-Path "package.json")) {
    Write-ColorOutput "ERROR: package.json not found in current directory" "Red"
    Write-ColorOutput "Please run this script from your project root directory" "Yellow"
    exit 1
}

Write-ColorOutput "[1/7] Running npm audit..." "Yellow"
try {
    $auditResult = npm audit --json 2>&1
    $auditJson = $auditResult | ConvertFrom-Json
} catch {
    Write-ColorOutput "ERROR: Failed to parse npm audit output" "Red"
    Write-ColorOutput "Make sure you're in a valid npm project directory" "Yellow"
    exit 1
}

if (-not $auditJson.metadata) {
    Write-ColorOutput "ERROR: Invalid audit output format" "Red"
    exit 1
}

$totalVulns = $auditJson.metadata.vulnerabilities.total
$lowVulns = $auditJson.metadata.vulnerabilities.low
$moderateVulns = $auditJson.metadata.vulnerabilities.moderate
$highVulns = $auditJson.metadata.vulnerabilities.high
$criticalVulns = $auditJson.metadata.vulnerabilities.critical

Write-ColorOutput "   Total vulnerabilities found: $totalVulns" $(if ($totalVulns -eq 0) { "Green" } else { "Red" })
Write-ColorOutput "   - Low: $lowVulns" "Yellow"
Write-ColorOutput "   - Moderate: $moderateVulns" "Yellow"
Write-ColorOutput "   - High: $highVulns" $(if ($highVulns -gt 0) { "Red" } else { "Yellow" })
Write-ColorOutput "   - Critical: $criticalVulns" $(if ($criticalVulns -gt 0) { "Red" } else { "Green" })
Write-Host ""

Write-ColorOutput "[2/7] Analyzing vulnerability details..." "Yellow"

$vulnerabilities = @()
$fixableCount = 0
$forceFixableCount = 0
$noFixCount = 0
$vulnerabilitiesBySeverity = @{
    "critical" = @()
    "high" = @()
    "moderate" = @()
    "low" = @()
}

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
            Via = $vulnData.via
            DependencyType = $depType
            Range = $vulnData.range
            Nodes = $vulnData.nodes
        }
        $vulnerabilities += $vulnInfo
        
        if ($vulnerabilitiesBySeverity.ContainsKey($severity)) {
            $vulnerabilitiesBySeverity[$severity] += $vulnInfo
        }
        
        if ($vulnData.fixAvailable -eq $true) {
            $fixableCount++
        } elseif ($vulnData.fixAvailable -eq $false) {
            $noFixCount++
        }
    }
}

Write-ColorOutput "[3/7] Checking for force-fixable vulnerabilities..." "Yellow"

$auditOutput = npm audit 2>&1 | Out-String
$hasForceFixable = $auditOutput -match "fix available via `"npm audit fix --force`""

if ($hasForceFixable) {
    $forceFixableCount = ($vulnerabilities | Where-Object { $_.FixAvailable -eq $false }).Count
}

Write-ColorOutput "   Fixable (safe): $fixableCount" "Green"
Write-ColorOutput "   Fixable (with --force): $forceFixableCount" "Yellow"
Write-ColorOutput "   No fix available: $noFixCount" "Red"
Write-Host ""

if (-not $SkipFix) {
    Write-ColorOutput "[4/7] Attempting safe fixes (npm audit fix)..." "Yellow"
    $fixResult = npm audit fix 2>&1
    Write-ColorOutput "   Safe fixes applied!" "Green"
    Write-Host ""
} else {
    Write-ColorOutput "[4/7] Skipping safe fixes (--SkipFix flag set)" "Yellow"
    Write-Host ""
}

Write-ColorOutput "[5/7] Analyzing remaining vulnerabilities..." "Yellow"

$auditAfterFix = npm audit --json 2>&1
$auditAfterJson = $auditAfterFix | ConvertFrom-Json
$remainingTotal = $auditAfterJson.metadata.vulnerabilities.total

Write-ColorOutput "   Remaining vulnerabilities: $remainingTotal" $(if ($remainingTotal -eq 0) { "Green" } else { "Yellow" })
Write-Host ""

Write-ColorOutput "[6/7] Generating detailed vulnerability report..." "Yellow"
Write-Host ""

Write-ColorOutput "========================================" "Cyan"
Write-ColorOutput "VULNERABILITY SUMMARY" "Cyan"
Write-ColorOutput "========================================" "Cyan"
Write-Host ""

$vulnIndex = 1
$severityOrder = @("critical", "high", "moderate", "low")

foreach ($severity in $severityOrder) {
    $vulnsInSeverity = $vulnerabilitiesBySeverity[$severity]
    if ($vulnsInSeverity.Count -eq 0) { continue }
    
    $grouped = $vulnsInSeverity | Group-Object -Property Name
    
    foreach ($group in $grouped) {
        $vuln = $group.Group[0]
        $severityColor = Get-SeverityColor $severity
        $severityUpper = $severity.ToUpper()
        
        Write-ColorOutput "$vulnIndex. $($vuln.Name) ($severityUpper Severity)" $severityColor
        Write-ColorOutput "   Issue: $($vuln.Title)" "Yellow"
        Write-ColorOutput "   Type: $($vuln.DependencyType)" "Gray"
        
        if ($vuln.Range) {
            Write-ColorOutput "   Affected versions: $($vuln.Range)" "Gray"
        }
        
        if ($vuln.FixAvailable -eq $true) {
            Write-ColorOutput "   Fix: Available via 'npm audit fix'" "Green"
        } elseif ($vuln.FixAvailable -eq $false) {
            if ($hasForceFixable) {
                Write-ColorOutput "   Fix: Available via 'npm audit fix --force' (may include breaking changes)" "Yellow"
            } else {
                Write-ColorOutput "   Fix: NO FIX AVAILABLE" "Red"
            }
        }
        
        if ($vuln.Via -and $vuln.Via.Count -gt 0) {
            $viaNames = $vuln.Via | ForEach-Object { if ($_.GetType().Name -eq "String") { $_ } else { $_.name } }
            $uniqueVia = $viaNames | Select-Object -Unique
            if ($uniqueVia.Count -gt 0) {
                Write-ColorOutput "   Dependency path: $($uniqueVia -join ' -> ')" "Gray"
            }
        }
        
        Write-ColorOutput "   Recommendation: Review vulnerability details and apply fix if available" "Cyan"
        Write-Host ""
        
        $vulnIndex++
    }
}

Write-ColorOutput "========================================" "Cyan"
Write-ColorOutput "RECOMMENDED ACTIONS" "Cyan"
Write-ColorOutput "========================================" "Cyan"
Write-Host ""

if (-not $SkipFix) {
    Write-ColorOutput "IMMEDIATE (Safe fixes):" "Green"
    Write-ColorOutput "   [OK] npm audit fix (already applied)" "Green"
    Write-Host ""
}

if ($remainingTotal -gt 0) {
    Write-ColorOutput "REMAINING VULNERABILITIES:" "Yellow"
    
    if ($forceFixableCount -gt 0) {
        Write-ColorOutput "   OPTIONAL (Breaking changes - review first):" "Yellow"
        Write-ColorOutput "      1. npm audit fix --force" "Yellow"
        Write-ColorOutput "         [WARNING] May include breaking changes" "Yellow"
        Write-ColorOutput "         [WARNING] Test thoroughly after applying" "Yellow"
        Write-Host ""
        
        if ($AutoForceFix) {
            Write-ColorOutput "   Applying force fixes..." "Yellow"
            npm audit fix --force 2>&1 | Out-Null
            Write-ColorOutput "   Force fixes applied!" "Green"
            Write-Host ""
        }
    }
    
    if ($noFixCount -gt 0) {
        Write-ColorOutput "   MANUAL FIXES (No automated fix available):" "Cyan"
        Write-ColorOutput "      - Review each vulnerability manually" "Cyan"
        Write-ColorOutput "      - Check for package updates or alternatives" "Cyan"
        Write-ColorOutput "      - Consider removing unused packages" "Cyan"
        Write-ColorOutput "      - Monitor for future updates" "Cyan"
        Write-Host ""
    }
}

if ($remainingTotal -eq 0) {
    Write-ColorOutput "   All vulnerabilities have been resolved!" "Green"
    Write-Host ""
}

$devOnlyVulns = $vulnerabilities | Where-Object { $_.DependencyType -eq "devDependency" }
if ($devOnlyVulns.Count -gt 0) {
    Write-ColorOutput "DEV DEPENDENCIES NOTE:" "Gray"
    Write-ColorOutput "   $($devOnlyVulns.Count) vulnerabilities found in devDependencies only" "Gray"
    Write-ColorOutput "   These do not affect production builds" "Gray"
    Write-Host ""
}

Write-ColorOutput "========================================" "Cyan"
Write-ColorOutput "Next Steps:" "Cyan"
Write-ColorOutput "========================================" "Cyan"
Write-ColorOutput "1. Review the vulnerability summary above" "White"
Write-ColorOutput "2. Run 'npm audit' to see current status" "White"

if ($forceFixableCount -gt 0) {
    Write-ColorOutput "3. If safe, run 'npm audit fix --force' for breaking fixes" "White"
}

Write-ColorOutput "4. Test your application after applying fixes" "White"
Write-ColorOutput "5. Consider removing unused packages with vulnerabilities" "White"
Write-Host ""

if ([string]::IsNullOrEmpty($ReportPath)) {
    $ReportPath = "npm-audit-report-$(Get-Date -Format 'yyyyMMdd-HHmmss').txt"
}

Write-ColorOutput "[7/7] Saving detailed audit report..." "Yellow"
try {
    npm audit > $ReportPath 2>&1
    Write-ColorOutput "Detailed audit report saved to: $ReportPath" "Green"
} catch {
    Write-ColorOutput "Warning: Could not save report file" "Yellow"
}

Write-Host ""

if ($remainingTotal -eq 0) {
    Write-ColorOutput "[OK] Audit complete - No vulnerabilities found!" "Green"
} else {
    Write-ColorOutput "[WARNING] Audit complete - $remainingTotal vulnerability(s) remaining" "Yellow"
}
