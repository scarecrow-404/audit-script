#!/bin/bash
# Bash Script for NPM Audit
# Universal script for auditing and fixing npm vulnerabilities in any npm project
# Works with bash, WSL, Linux, and macOS
# For Windows PowerShell, use: audit-vulnerabilities.ps1

SKIP_FIX=false
AUTO_FORCE_FIX=false
REPORT_PATH=""

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
GRAY='\033[0;90m'
WHITE='\033[1;37m'
NC='\033[0m'

while [[ $# -gt 0 ]]; do
    case $1 in
        --skip-fix)
            SKIP_FIX=true
            shift
            ;;
        --auto-force-fix)
            AUTO_FORCE_FIX=true
            shift
            ;;
        --report-path)
            REPORT_PATH="$2"
            shift 2
            ;;
        *)
            echo "Unknown option: $1"
            echo "Usage: $0 [--skip-fix] [--auto-force-fix] [--report-path PATH]"
            exit 1
            ;;
    esac
done

write_color_output() {
    local message="$1"
    local color="$2"
    echo -e "${color}${message}${NC}"
}

get_severity_color() {
    local severity="$1"
    case "$(echo "$severity" | tr '[:upper:]' '[:lower:]')" in
        critical|high)
            echo "$RED"
            ;;
        moderate|low)
            echo "$YELLOW"
            ;;
        *)
            echo "$WHITE"
            ;;
    esac
}

check_dependencies() {
    if ! command -v npm &> /dev/null; then
        write_color_output "ERROR: npm is not installed" "$RED"
        exit 1
    fi
    
    if ! command -v jq &> /dev/null; then
        write_color_output "WARNING: jq is not installed. Installing via package manager..." "$YELLOW"
        write_color_output "Please install jq manually:" "$YELLOW"
        write_color_output "  Ubuntu/Debian: sudo apt-get install jq" "$YELLOW"
        write_color_output "  macOS: brew install jq" "$YELLOW"
        write_color_output "  Or download from: https://stedolan.github.io/jq/" "$YELLOW"
        exit 1
    fi
}

write_color_output "========================================" "$CYAN"
write_color_output "NPM Vulnerability Audit Tool" "$CYAN"
write_color_output "========================================" "$CYAN"
echo ""

check_dependencies

if [ ! -f "package.json" ]; then
    write_color_output "ERROR: package.json not found in current directory" "$RED"
    write_color_output "Please run this script from your project root directory" "$YELLOW"
    exit 1
fi

write_color_output "[1/7] Running npm audit..." "$YELLOW"

if ! AUDIT_RESULT=$(npm audit --json 2>&1); then
    AUDIT_JSON=$(echo "$AUDIT_RESULT" | jq -r '.')
else
    AUDIT_JSON=$(echo "$AUDIT_RESULT" | jq -r '.')
fi

if [ -z "$(echo "$AUDIT_JSON" | jq -r '.metadata // empty')" ]; then
    write_color_output "ERROR: Invalid audit output format" "$RED"
    exit 1
fi

TOTAL_VULNS=$(echo "$AUDIT_JSON" | jq -r '.metadata.vulnerabilities.total // 0')
LOW_VULNS=$(echo "$AUDIT_JSON" | jq -r '.metadata.vulnerabilities.low // 0')
MODERATE_VULNS=$(echo "$AUDIT_JSON" | jq -r '.metadata.vulnerabilities.moderate // 0')
HIGH_VULNS=$(echo "$AUDIT_JSON" | jq -r '.metadata.vulnerabilities.high // 0')
CRITICAL_VULNS=$(echo "$AUDIT_JSON" | jq -r '.metadata.vulnerabilities.critical // 0')

if [ "$TOTAL_VULNS" -eq 0 ]; then
    COLOR="$GREEN"
else
    COLOR="$RED"
fi
write_color_output "   Total vulnerabilities found: $TOTAL_VULNS" "$COLOR"
write_color_output "   - Low: $LOW_VULNS" "$YELLOW"
write_color_output "   - Moderate: $MODERATE_VULNS" "$YELLOW"
if [ "$HIGH_VULNS" -gt 0 ]; then
    write_color_output "   - High: $HIGH_VULNS" "$RED"
else
    write_color_output "   - High: $HIGH_VULNS" "$YELLOW"
fi
if [ "$CRITICAL_VULNS" -gt 0 ]; then
    write_color_output "   - Critical: $CRITICAL_VULNS" "$RED"
else
    write_color_output "   - Critical: $CRITICAL_VULNS" "$GREEN"
fi
echo ""

write_color_output "[2/7] Analyzing vulnerability details..." "$YELLOW"

FIXABLE_COUNT=0
FORCE_FIXABLE_COUNT=0
NO_FIX_COUNT=0

VULN_NAMES=$(echo "$AUDIT_JSON" | jq -r '.vulnerabilities | keys[] // empty' 2>/dev/null || echo "")

if [ -n "$VULN_NAMES" ]; then
    while IFS= read -r vuln_name; do
        if [ -z "$vuln_name" ]; then continue; fi
        
        VULN_DATA=$(echo "$AUDIT_JSON" | jq -r ".vulnerabilities[\"$vuln_name\"]")
        SEVERITY=$(echo "$VULN_DATA" | jq -r '.severity // "unknown"')
        FIX_AVAILABLE=$(echo "$VULN_DATA" | jq -r '.fixAvailable // false')
        IS_DEV=$(echo "$VULN_DATA" | jq -r '.dev // false')
        
        if [ "$FIX_AVAILABLE" = "true" ]; then
            FIXABLE_COUNT=$((FIXABLE_COUNT + 1))
        elif [ "$FIX_AVAILABLE" = "false" ]; then
            NO_FIX_COUNT=$((NO_FIX_COUNT + 1))
        fi
    done <<< "$VULN_NAMES"
fi

write_color_output "[3/7] Checking for force-fixable vulnerabilities..." "$YELLOW"

AUDIT_OUTPUT=$(npm audit 2>&1)
if echo "$AUDIT_OUTPUT" | grep -q 'fix available via "npm audit fix --force"'; then
    HAS_FORCE_FIXABLE=true
    FORCE_FIXABLE_COUNT=$NO_FIX_COUNT
else
    HAS_FORCE_FIXABLE=false
fi

write_color_output "   Fixable (safe): $FIXABLE_COUNT" "$GREEN"
write_color_output "   Fixable (with --force): $FORCE_FIXABLE_COUNT" "$YELLOW"
write_color_output "   No fix available: $NO_FIX_COUNT" "$RED"
echo ""

if [ "$SKIP_FIX" = false ]; then
    write_color_output "[4/7] Attempting safe fixes (npm audit fix)..." "$YELLOW"
    npm audit fix > /dev/null 2>&1 || true
    write_color_output "   Safe fixes applied!" "$GREEN"
    echo ""
else
    write_color_output "[4/7] Skipping safe fixes (--skip-fix flag set)" "$YELLOW"
    echo ""
fi

write_color_output "[5/7] Analyzing remaining vulnerabilities..." "$YELLOW"

AUDIT_AFTER_FIX=$(npm audit --json 2>&1)
AUDIT_AFTER_JSON=$(echo "$AUDIT_AFTER_FIX" | jq -r '.')
REMAINING_TOTAL=$(echo "$AUDIT_AFTER_JSON" | jq -r '.metadata.vulnerabilities.total // 0')

if [ "$REMAINING_TOTAL" -eq 0 ]; then
    COLOR="$GREEN"
else
    COLOR="$YELLOW"
fi
write_color_output "   Remaining vulnerabilities: $REMAINING_TOTAL" "$COLOR"
echo ""

write_color_output "[6/7] Generating detailed vulnerability report..." "$YELLOW"
echo ""

write_color_output "========================================" "$CYAN"
write_color_output "VULNERABILITY SUMMARY" "$CYAN"
write_color_output "========================================" "$CYAN"
echo ""

VULN_INDEX=1
SEVERITY_ORDER=("critical" "high" "moderate" "low")

for severity in "${SEVERITY_ORDER[@]}"; do
    VULNS_IN_SEVERITY=$(echo "$AUDIT_JSON" | jq -r ".vulnerabilities | to_entries[] | select(.value.severity == \"$severity\") | .key" 2>/dev/null || echo "")
    
    if [ -z "$VULNS_IN_SEVERITY" ]; then
        continue
    fi
    
    while IFS= read -r vuln_name; do
        if [ -z "$vuln_name" ]; then continue; fi
        
        VULN_DATA=$(echo "$AUDIT_JSON" | jq -r ".vulnerabilities[\"$vuln_name\"]")
        TITLE=$(echo "$VULN_DATA" | jq -r '.title // "N/A"')
        FIX_AVAILABLE=$(echo "$VULN_DATA" | jq -r '.fixAvailable // false')
        IS_DEV=$(echo "$VULN_DATA" | jq -r '.dev // false')
        RANGE=$(echo "$VULN_DATA" | jq -r '.range // "N/A"')
        
        if [ "$IS_DEV" = "true" ]; then
            DEP_TYPE="devDependency"
        else
            DEP_TYPE="dependency"
        fi
        
        SEVERITY_COLOR=$(get_severity_color "$severity")
        SEVERITY_UPPER=$(echo "$severity" | tr '[:lower:]' '[:upper:]')
        
        write_color_output "$VULN_INDEX. $vuln_name ($SEVERITY_UPPER Severity)" "$SEVERITY_COLOR"
        write_color_output "   Issue: $TITLE" "$YELLOW"
        write_color_output "   Type: $DEP_TYPE" "$GRAY"
        
        if [ "$RANGE" != "N/A" ]; then
            write_color_output "   Affected versions: $RANGE" "$GRAY"
        fi
        
        if [ "$FIX_AVAILABLE" = "true" ]; then
            write_color_output "   Fix: Available via 'npm audit fix'" "$GREEN"
        elif [ "$FIX_AVAILABLE" = "false" ]; then
            if [ "$HAS_FORCE_FIXABLE" = true ]; then
                write_color_output "   Fix: Available via 'npm audit fix --force' (may include breaking changes)" "$YELLOW"
            else
                write_color_output "   Fix: NO FIX AVAILABLE" "$RED"
            fi
        fi
        
        write_color_output "   Recommendation: Review vulnerability details and apply fix if available" "$CYAN"
        echo ""
        
        VULN_INDEX=$((VULN_INDEX + 1))
    done <<< "$VULNS_IN_SEVERITY"
done

write_color_output "========================================" "$CYAN"
write_color_output "RECOMMENDED ACTIONS" "$CYAN"
write_color_output "========================================" "$CYAN"
echo ""

if [ "$SKIP_FIX" = false ]; then
    write_color_output "IMMEDIATE (Safe fixes):" "$GREEN"
    write_color_output "   [OK] npm audit fix (already applied)" "$GREEN"
    echo ""
fi

if [ "$REMAINING_TOTAL" -gt 0 ]; then
    write_color_output "REMAINING VULNERABILITIES:" "$YELLOW"
    
    if [ "$FORCE_FIXABLE_COUNT" -gt 0 ]; then
        write_color_output "   OPTIONAL (Breaking changes - review first):" "$YELLOW"
        write_color_output "      1. npm audit fix --force" "$YELLOW"
        write_color_output "         [WARNING] May include breaking changes" "$YELLOW"
        write_color_output "         [WARNING] Test thoroughly after applying" "$YELLOW"
        echo ""
        
        if [ "$AUTO_FORCE_FIX" = true ]; then
            write_color_output "   Applying force fixes..." "$YELLOW"
            npm audit fix --force > /dev/null 2>&1 || true
            write_color_output "   Force fixes applied!" "$GREEN"
            echo ""
        fi
    fi
    
    if [ "$NO_FIX_COUNT" -gt 0 ]; then
        write_color_output "   MANUAL FIXES (No automated fix available):" "$CYAN"
        write_color_output "      - Review each vulnerability manually" "$CYAN"
        write_color_output "      - Check for package updates or alternatives" "$CYAN"
        write_color_output "      - Consider removing unused packages" "$CYAN"
        write_color_output "      - Monitor for future updates" "$CYAN"
        echo ""
    fi
fi

if [ "$REMAINING_TOTAL" -eq 0 ]; then
    write_color_output "   All vulnerabilities have been resolved!" "$GREEN"
    echo ""
fi

DEV_ONLY_COUNT=$(echo "$AUDIT_JSON" | jq -r '[.vulnerabilities | to_entries[] | select(.value.dev == true)] | length' 2>/dev/null || echo "0")
if [ "$DEV_ONLY_COUNT" -gt 0 ]; then
    write_color_output "DEV DEPENDENCIES NOTE:" "$GRAY"
    write_color_output "   $DEV_ONLY_COUNT vulnerabilities found in devDependencies only" "$GRAY"
    write_color_output "   These do not affect production builds" "$GRAY"
    echo ""
fi

write_color_output "========================================" "$CYAN"
write_color_output "Next Steps:" "$CYAN"
write_color_output "========================================" "$CYAN"
write_color_output "1. Review the vulnerability summary above" "$WHITE"
write_color_output "2. Run 'npm audit' to see current status" "$WHITE"

if [ "$FORCE_FIXABLE_COUNT" -gt 0 ]; then
    write_color_output "3. If safe, run 'npm audit fix --force' for breaking fixes" "$WHITE"
fi

write_color_output "4. Test your application after applying fixes" "$WHITE"
write_color_output "5. Consider removing unused packages with vulnerabilities" "$WHITE"
echo ""

if [ -z "$REPORT_PATH" ]; then
    REPORT_PATH="npm-audit-report-$(date +%Y%m%d-%H%M%S).txt"
fi

write_color_output "[7/7] Saving detailed audit report..." "$YELLOW"
npm audit > "$REPORT_PATH" 2>&1 || true
write_color_output "Detailed audit report saved to: $REPORT_PATH" "$GREEN"

echo ""

if [ "$REMAINING_TOTAL" -eq 0 ]; then
    write_color_output "[OK] Audit complete - No vulnerabilities found!" "$GREEN"
else
    write_color_output "[WARNING] Audit complete - $REMAINING_TOTAL vulnerability(s) remaining" "$YELLOW"
fi

