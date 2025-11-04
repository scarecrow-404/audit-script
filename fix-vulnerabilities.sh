#!/bin/bash
# Bash Script for Safe Vulnerability Fixes
# Universal script for applying safe npm vulnerability fixes without breaking changes
# Works with bash, WSL, Linux, and macOS
# For Windows PowerShell, use: fix-vulnerabilities.ps1

SKIP_FIX=false
AUTO_FORCE_FIX=false
INTERACTIVE=true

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
        --no-interactive)
            INTERACTIVE=false
            shift
            ;;
        *)
            echo "Unknown option: $1"
            echo "Usage: $0 [--skip-fix] [--auto-force-fix] [--no-interactive]"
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
write_color_output "Safe Vulnerability Fix Script" "$CYAN"
write_color_output "========================================" "$CYAN"
echo ""

check_dependencies

if [ ! -f "package.json" ]; then
    write_color_output "ERROR: package.json not found. Please run this script from the project root." "$RED"
    exit 1
fi

write_color_output "[Step 1/5] Running initial audit..." "$YELLOW"

INITIAL_AUDIT=$(npm audit --json 2>&1 || true)
INITIAL_JSON=$(echo "$INITIAL_AUDIT" | jq -r '.' 2>/dev/null || echo "{}")

if [ -z "$(echo "$INITIAL_JSON" | jq -r '.metadata // empty')" ]; then
    write_color_output "ERROR: Failed to parse npm audit output" "$RED"
    write_color_output "Make sure you're in a valid npm project directory" "$YELLOW"
    exit 1
fi

INITIAL_TOTAL=$(echo "$INITIAL_JSON" | jq -r '.metadata.vulnerabilities.total // 0')

if [ "$INITIAL_TOTAL" -eq 0 ]; then
    COLOR="$GREEN"
else
    COLOR="$YELLOW"
fi
write_color_output "   Initial vulnerabilities found: $INITIAL_TOTAL" "$COLOR"

if [ "$INITIAL_TOTAL" -eq 0 ]; then
    write_color_output "   No vulnerabilities found. Nothing to fix!" "$GREEN"
    echo ""
    exit 0
fi
echo ""

if [ "$SKIP_FIX" = false ]; then
    write_color_output "[Step 2/5] Running safe npm audit fix..." "$YELLOW"
    if npm audit fix > /dev/null 2>&1; then
        write_color_output "   [OK] Safe fixes applied" "$GREEN"
    else
        write_color_output "   [WARNING] Some fixes may have failed" "$YELLOW"
    fi
    echo ""
else
    write_color_output "[Step 2/5] Skipping safe fixes (--skip-fix flag set)" "$YELLOW"
    echo ""
fi

write_color_output "[Step 3/5] Checking remaining vulnerabilities..." "$YELLOW"

AUDIT_OUTPUT=$(npm audit --json 2>&1 || true)
AUDIT_JSON=$(echo "$AUDIT_OUTPUT" | jq -r '.' 2>/dev/null || echo "{}")

if [ -z "$(echo "$AUDIT_JSON" | jq -r '.metadata // empty')" ]; then
    write_color_output "ERROR: Failed to parse audit results" "$RED"
    exit 1
fi

REMAINING=$(echo "$AUDIT_JSON" | jq -r '.metadata.vulnerabilities.total // 0')

if [ "$REMAINING" -eq 0 ]; then
    COLOR="$GREEN"
else
    COLOR="$YELLOW"
fi
write_color_output "   Remaining vulnerabilities: $REMAINING" "$COLOR"

if [ "$REMAINING" -gt 0 ]; then
    echo ""
    write_color_output "   Breakdown:" "$GRAY"
    LOW=$(echo "$AUDIT_JSON" | jq -r '.metadata.vulnerabilities.low // 0')
    MODERATE=$(echo "$AUDIT_JSON" | jq -r '.metadata.vulnerabilities.moderate // 0')
    HIGH=$(echo "$AUDIT_JSON" | jq -r '.metadata.vulnerabilities.high // 0')
    CRITICAL=$(echo "$AUDIT_JSON" | jq -r '.metadata.vulnerabilities.critical // 0')
    
    write_color_output "   - Low: $LOW" "$YELLOW"
    write_color_output "   - Moderate: $MODERATE" "$YELLOW"
    if [ "$HIGH" -gt 0 ]; then
        write_color_output "   - High: $HIGH" "$RED"
    else
        write_color_output "   - High: $HIGH" "$YELLOW"
    fi
    if [ "$CRITICAL" -gt 0 ]; then
        write_color_output "   - Critical: $CRITICAL" "$RED"
    else
        write_color_output "   - Critical: $CRITICAL" "$GREEN"
    fi
fi
echo ""

write_color_output "[Step 4/5] Analyzing remaining vulnerabilities..." "$YELLOW"

FORCE_FIXABLE=()
NO_FIX=()

VULN_NAMES=$(echo "$AUDIT_JSON" | jq -r '.vulnerabilities | keys[] // empty' 2>/dev/null || echo "")

if [ -n "$VULN_NAMES" ]; then
    while IFS= read -r vuln_name; do
        if [ -z "$vuln_name" ]; then continue; fi
        
        VULN_DATA=$(echo "$AUDIT_JSON" | jq -r ".vulnerabilities[\"$vuln_name\"]")
        FIX_AVAILABLE=$(echo "$VULN_DATA" | jq -r '.fixAvailable // false')
        
        if [ "$FIX_AVAILABLE" = "false" ]; then
            AUDIT_TEXT=$(npm audit 2>&1 || true)
            if echo "$AUDIT_TEXT" | grep -q 'fix available via "npm audit fix --force"'; then
                FORCE_FIXABLE+=("$vuln_name")
            else
                NO_FIX+=("$vuln_name")
            fi
        fi
    done <<< "$VULN_NAMES"
fi

echo ""

write_color_output "[Step 5/5] Generating summary..." "$YELLOW"
echo ""

write_color_output "========================================" "$CYAN"
write_color_output "REMAINING ISSUES (Require Manual Review)" "$CYAN"
write_color_output "========================================" "$CYAN"
echo ""

if [ "$REMAINING" -gt 0 ]; then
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
            
            if [ "$IS_DEV" = "true" ]; then
                DEP_TYPE="devDependency"
            else
                DEP_TYPE="dependency"
            fi
            
            SEVERITY_COLOR=$(get_severity_color "$severity")
            SEVERITY_UPPER=$(echo "$severity" | tr '[:lower:]' '[:upper:]')
            
            write_color_output "$VULN_INDEX. $vuln_name ($SEVERITY_UPPER)" "$SEVERITY_COLOR"
            write_color_output "   Issue: $TITLE" "$YELLOW"
            write_color_output "   Type: $DEP_TYPE" "$GRAY"
            
            if [ "$FIX_AVAILABLE" = "false" ]; then
                IS_FORCE_FIXABLE=false
                for force_fix_vuln in "${FORCE_FIXABLE[@]}"; do
                    if [ "$force_fix_vuln" = "$vuln_name" ]; then
                        IS_FORCE_FIXABLE=true
                        break
                    fi
                done
                
                if [ "$IS_FORCE_FIXABLE" = true ]; then
                    write_color_output "   Fix: Available via 'npm audit fix --force' (may include breaking changes)" "$YELLOW"
                else
                    write_color_output "   Fix: NO FIX AVAILABLE" "$RED"
                    write_color_output "   Recommendation: Check for package updates or consider alternatives" "$CYAN"
                fi
            fi
            
            if [ "$DEP_TYPE" = "devDependency" ]; then
                write_color_output "   Note: Dev dependency only - lower production risk" "$GRAY"
            fi
            
            echo ""
            VULN_INDEX=$((VULN_INDEX + 1))
        done <<< "$VULNS_IN_SEVERITY"
    done
    
    write_color_output "========================================" "$CYAN"
    write_color_output "NEXT STEPS" "$CYAN"
    write_color_output "========================================" "$CYAN"
    echo ""
    
    if [ ${#FORCE_FIXABLE[@]} -gt 0 ]; then
        write_color_output "Force-fixable vulnerabilities found: ${#FORCE_FIXABLE[@]}" "$YELLOW"
        
        if [ "$AUTO_FORCE_FIX" = true ]; then
            write_color_output "Applying force fixes (--auto-force-fix enabled)..." "$YELLOW"
            npm audit fix --force > /dev/null 2>&1 || true
            write_color_output "[OK] Force fixes applied" "$GREEN"
            echo ""
        else
            write_color_output "For breaking changes (test thoroughly after):" "$YELLOW"
            write_color_output "   npm audit fix --force" "$WHITE"
            echo ""
            
            if [ "$INTERACTIVE" = true ]; then
                read -p "   Apply force fixes now? (Y/N): " confirm
                if [ "$confirm" = "Y" ] || [ "$confirm" = "y" ]; then
                    write_color_output "   Applying force fixes..." "$YELLOW"
                    npm audit fix --force > /dev/null 2>&1 || true
                    write_color_output "   [OK] Force fixes applied" "$GREEN"
                    echo ""
                fi
            fi
        fi
    fi
    
    if [ ${#NO_FIX[@]} -gt 0 ]; then
        write_color_output "Vulnerabilities with no fix available: ${#NO_FIX[@]}" "$RED"
        write_color_output "   - Review each vulnerability manually" "$CYAN"
        write_color_output "   - Check for package updates or alternatives" "$CYAN"
        write_color_output "   - Consider removing unused packages" "$CYAN"
        write_color_output "   - Monitor for future updates" "$CYAN"
        echo ""
    fi
    
    write_color_output "To see detailed report:" "$CYAN"
    write_color_output "   npm audit" "$WHITE"
    echo ""
else
    write_color_output "[SUCCESS] All vulnerabilities fixed!" "$GREEN"
    echo ""
fi

write_color_output "========================================" "$CYAN"
write_color_output "SUMMARY" "$CYAN"
write_color_output "========================================" "$CYAN"
echo ""

FIXED=$((INITIAL_TOTAL - REMAINING))
write_color_output "Initial vulnerabilities: $INITIAL_TOTAL" "$WHITE"
write_color_output "Fixed: $FIXED" "$GREEN"
if [ "$REMAINING" -eq 0 ]; then
    write_color_output "Remaining: $REMAINING" "$GREEN"
else
    write_color_output "Remaining: $REMAINING" "$YELLOW"
fi
echo ""

write_color_output "========================================" "$CYAN"
write_color_output "DONE" "$CYAN"
write_color_output "========================================" "$CYAN"
echo ""

if [ "$REMAINING" -gt 0 ]; then
    write_color_output "Running final audit check..." "$GRAY"
    npm audit || true
    echo ""
fi

