# Security Health Check Script using GAM (PowerShell Version)
# ==============================================================
# Comprehensive security audit combining all checks
#
# Usage: .\security-health-check.ps1 [-OutputDir "C:\GAM-Reports"]

param(
    [string]$OutputDir = "C:\GAM-Reports"
)

# Configuration
$timestamp = Get-Date -Format "yyyyMMdd_HHmmss"
$reportDir = Join-Path $OutputDir "security_audit_$timestamp"

# Colors
function Write-ColorOutput {
    param(
        [string]$Message,
        [string]$Color = "White",
        [switch]$NoNewline
    )
    Write-Host $Message -ForegroundColor $Color -NoNewline:$NoNewline
}

function Write-Header {
    param([string]$Text)
    Write-Host ""
    Write-ColorOutput "================================================================" -Color Cyan
    Write-ColorOutput $Text -Color White
    Write-ColorOutput "================================================================" -Color Cyan
    Write-Host ""
}

function Write-Section {
    param([string]$Text)
    Write-Host ""
    Write-ColorOutput "----------------------------------------------------------------" -Color Cyan
    Write-ColorOutput $Text -Color Yellow
    Write-ColorOutput "----------------------------------------------------------------" -Color Cyan
    Write-Host ""
}

# Banner
Clear-Host
Write-Host ""
Write-ColorOutput "╔══════════════════════════════════════════════════════════════╗" -Color White
Write-ColorOutput "║     GOOGLE WORKSPACE SECURITY HEALTH CHECK                   ║" -Color White
Write-ColorOutput "╚══════════════════════════════════════════════════════════════╝" -Color White
Write-Host ""
Write-Host "Timestamp: $timestamp"
Write-Host "Report directory: $reportDir"
Write-Host ""

# Create report directory
New-Item -ItemType Directory -Force -Path $reportDir | Out-Null

# Check if GAM is available
Write-Host "Checking GAM installation..."
$gamPath = Get-Command gam -ErrorAction SilentlyContinue
if (-not $gamPath) {
    Write-ColorOutput "Error: GAM is not installed or not in PATH" -Color Red
    Write-Host "Install GAM from: https://github.com/taers232c/GAMADV-XTD3"
    exit 1
}
Write-ColorOutput "GAM found at: $($gamPath.Source)" -Color Green

# Test GAM connectivity
Write-Host "Testing GAM connectivity..."
try {
    $null = gam info domain 2>&1
    Write-ColorOutput "Connected successfully!" -Color Green
} catch {
    Write-ColorOutput "Error: GAM cannot connect to Google Workspace" -Color Red
    Write-Host "Please run: gam oauth create"
    exit 1
}
Write-Host ""

# Initialize counters for summary
$script:CRITICAL_ISSUES = 0
$script:HIGH_ISSUES = 0
$script:MEDIUM_ISSUES = 0

# ============================================
# SECTION 1: DOMAIN INFORMATION
# ============================================
Write-Header "SECTION 1: Domain Information"

gam info domain | Out-File "$reportDir\domain_info.txt"
Write-Host "Domain info saved to: domain_info.txt"

# ============================================
# SECTION 2: USER SECURITY ANALYSIS
# ============================================
Write-Header "SECTION 2: User Security Analysis"

# All users
Write-Host "Fetching all users..."
gam print users fields primaryEmail,name,orgUnitPath,creationTime,lastLoginTime,suspended,isAdmin,isDelegatedAdmin,isEnrolledIn2Sv,isEnforcedIn2Sv | Out-File "$reportDir\all_users.csv"

$allUsersContent = Get-Content "$reportDir\all_users.csv"
$TOTAL_USERS = ($allUsersContent | Select-Object -Skip 1).Count
Write-Host "Total users: $TOTAL_USERS"

# Users without MFA
Write-Host "Checking MFA enrollment..."
gam print users fields primaryEmail,name,orgUnitPath,isEnrolledIn2Sv query "isEnrolledIn2Sv=false" | Out-File "$reportDir\users_without_mfa.csv"

$noMfaContent = Get-Content "$reportDir\users_without_mfa.csv"
$NO_MFA_COUNT = ($noMfaContent | Select-Object -Skip 1).Count
if ($NO_MFA_COUNT -gt 0) {
    Write-ColorOutput "CRITICAL: " -Color Red -NoNewline
    Write-Host "$NO_MFA_COUNT users without MFA"
    $script:CRITICAL_ISSUES++
} else {
    Write-ColorOutput "OK: " -Color Green -NoNewline
    Write-Host "All users have MFA enabled"
}

# Admin users
Write-Host "Checking admin accounts..."
gam print users fields primaryEmail,name,isAdmin,isDelegatedAdmin,isEnrolledIn2Sv,lastLoginTime query "isAdmin=true OR isDelegatedAdmin=true" | Out-File "$reportDir\admin_users.csv"

$adminContent = Get-Content "$reportDir\admin_users.csv"
$ADMIN_COUNT = ($adminContent | Select-Object -Skip 1).Count
Write-Host "Admin accounts: $ADMIN_COUNT"

# Check admins without MFA
$adminNoMfa = ($adminContent | Select-String -Pattern "False").Count
if ($adminNoMfa -gt 0) {
    Write-ColorOutput "CRITICAL: " -Color Red -NoNewline
    Write-Host "Admin accounts found without MFA!"
    $script:CRITICAL_ISSUES++
}

# Suspended users
Write-Host "Checking suspended users..."
gam print users fields primaryEmail,name,suspensionReason query "isSuspended=true" | Out-File "$reportDir\suspended_users.csv"

$suspendedContent = Get-Content "$reportDir\suspended_users.csv"
$SUSPENDED_COUNT = ($suspendedContent | Select-Object -Skip 1).Count
Write-Host "Suspended users: $SUSPENDED_COUNT"

# ============================================
# SECTION 3: OAUTH APPLICATION AUDIT
# ============================================
Write-Header "SECTION 3: OAuth Application Audit"

Write-Host "Fetching OAuth tokens (this may take a while)..."
try {
    gam all users print tokens 2>$null | Out-File "$reportDir\oauth_tokens.csv"
} catch {
    Write-Host "Token audit may need additional permissions"
    "User,clientId,displayText,scopes" | Out-File "$reportDir\oauth_tokens.csv"
}

$tokenContent = Get-Content "$reportDir\oauth_tokens.csv"
$TOKEN_COUNT = ($tokenContent | Select-Object -Skip 1).Count
$uniqueApps = ($tokenContent | Select-Object -Skip 1 | ForEach-Object { $_.Split(',')[2] } | Sort-Object -Unique).Count

Write-Host "Total OAuth tokens: $TOKEN_COUNT"
Write-Host "Unique applications: $uniqueApps"

# Check for high-risk scopes
$mailAccess = ($tokenContent | Select-String -Pattern "mail.google.com").Count
if ($mailAccess -gt 0) {
    Write-ColorOutput "WARNING: " -Color Yellow -NoNewline
    Write-Host "$mailAccess tokens have full Gmail access"
    $script:HIGH_ISSUES++
}

# ============================================
# SECTION 4: DRIVE SHARING AUDIT
# ============================================
Write-Header "SECTION 4: Drive Sharing Audit"

Write-Host "Scanning for Drive visibility events..."
Write-Host "Note: Full scan can be slow - checking audit logs..."

try {
    gam report drive event change_document_visibility 2>$null | Out-File "$reportDir\drive_visibility_events.csv"
} catch {
    Write-Host "Drive audit may need Reports API access"
    "time,actor,event,doc_title,visibility" | Out-File "$reportDir\drive_visibility_events.csv"
}

$visibilityContent = Get-Content "$reportDir\drive_visibility_events.csv"
$VISIBILITY_EVENTS = ($visibilityContent | Select-Object -Skip 1).Count
Write-Host "Visibility change events (last 30 days): $VISIBILITY_EVENTS"

# ============================================
# SECTION 5: AUDIT LOG ANALYSIS
# ============================================
Write-Header "SECTION 5: Audit Log Analysis"

# Admin actions
Write-Host "Fetching admin audit logs..."
try {
    gam report admin 2>$null | Out-File "$reportDir\admin_audit.csv"
} catch {
    "time,actor,event" | Out-File "$reportDir\admin_audit.csv"
}

$adminAuditContent = Get-Content "$reportDir\admin_audit.csv"
$ADMIN_EVENTS = ($adminAuditContent | Select-Object -Skip 1).Count
Write-Host "Admin events (last 30 days): $ADMIN_EVENTS"

# Login events
Write-Host "Fetching login audit logs..."
try {
    gam report login 2>$null | Out-File "$reportDir\login_audit.csv"
} catch {
    "time,actor,event,ip" | Out-File "$reportDir\login_audit.csv"
}

# Check for suspicious login failures
$loginContent = Get-Content "$reportDir\login_audit.csv"
$FAILED_LOGINS = ($loginContent | Select-String -Pattern "login_failure").Count
if ($FAILED_LOGINS -gt 100) {
    Write-ColorOutput "WARNING: " -Color Yellow -NoNewline
    Write-Host "$FAILED_LOGINS failed login attempts detected"
    $script:MEDIUM_ISSUES++
} else {
    Write-Host "Failed login attempts: $FAILED_LOGINS"
}

# ============================================
# SECTION 6: GROUP ANALYSIS
# ============================================
Write-Header "SECTION 6: Group Analysis"

Write-Host "Fetching groups..."
gam print groups fields email,name,directMembersCount,whoCanJoin,whoCanPostMessage | Out-File "$reportDir\all_groups.csv"

$groupContent = Get-Content "$reportDir\all_groups.csv"
$GROUP_COUNT = ($groupContent | Select-Object -Skip 1).Count
Write-Host "Total groups: $GROUP_COUNT"

# Check for groups anyone can join
$OPEN_GROUPS = ($groupContent | Select-String -Pattern "ANYONE_CAN_JOIN").Count
if ($OPEN_GROUPS -gt 0) {
    Write-ColorOutput "WARNING: " -Color Yellow -NoNewline
    Write-Host "$OPEN_GROUPS groups allow anyone to join"
    $script:MEDIUM_ISSUES++
}

# ============================================
# GENERATE SUMMARY REPORT
# ============================================
Write-Header "SECURITY HEALTH CHECK SUMMARY"

# Create summary file
$summaryContent = @"
Google Workspace Security Health Check
======================================
Generated: $(Get-Date)

STATISTICS
----------
Total Users: $TOTAL_USERS
Admin Accounts: $ADMIN_COUNT
Suspended Users: $SUSPENDED_COUNT
Users without MFA: $NO_MFA_COUNT
OAuth Tokens: $TOKEN_COUNT
Unique OAuth Apps: $uniqueApps
Groups: $GROUP_COUNT

ISSUES FOUND
------------
Critical Issues: $($script:CRITICAL_ISSUES)
High Issues: $($script:HIGH_ISSUES)
Medium Issues: $($script:MEDIUM_ISSUES)

RECOMMENDATIONS
---------------

"@

if ($NO_MFA_COUNT -gt 0) {
    $summaryContent += "`n- CRITICAL: Enable MFA for all $NO_MFA_COUNT users without it"
}

if ($script:HIGH_ISSUES -gt 0) {
    $summaryContent += "`n- HIGH: Review OAuth applications with sensitive scopes"
}

if ($OPEN_GROUPS -gt 0) {
    $summaryContent += "`n- MEDIUM: Review $OPEN_GROUPS groups with open membership"
}

$summaryContent | Out-File "$reportDir\SUMMARY.txt"

# Print summary to screen
Write-ColorOutput "Statistics:" -Color Yellow
Write-Host "  Total Users: $TOTAL_USERS"
Write-Host "  Admin Accounts: $ADMIN_COUNT"
Write-Host "  Users without MFA: $NO_MFA_COUNT"
Write-Host "  OAuth Applications: $uniqueApps"
Write-Host "  Groups: $GROUP_COUNT"
Write-Host ""

Write-ColorOutput "Issues Found:" -Color Yellow
if ($script:CRITICAL_ISSUES -gt 0) {
    Write-ColorOutput "  Critical: $($script:CRITICAL_ISSUES)" -Color Red
} else {
    Write-ColorOutput "  Critical: 0" -Color Green
}

if ($script:HIGH_ISSUES -gt 0) {
    Write-ColorOutput "  High: $($script:HIGH_ISSUES)" -Color Yellow
} else {
    Write-ColorOutput "  High: 0" -Color Green
}

if ($script:MEDIUM_ISSUES -gt 0) {
    Write-ColorOutput "  Medium: $($script:MEDIUM_ISSUES)" -Color Yellow
} else {
    Write-ColorOutput "  Medium: 0" -Color Green
}

Write-Host ""
Write-ColorOutput "Report Location: " -Color Yellow -NoNewline
Write-Host $reportDir
Write-Host ""
Write-Host "Files generated:"
Get-ChildItem $reportDir | Format-Table Name, Length, LastWriteTime -AutoSize
Write-Host ""
Write-ColorOutput "================================================================" -Color Cyan
Write-Host "Security health check complete!"
Write-ColorOutput "================================================================" -Color Cyan
Write-Host ""
Write-Host "To view the summary:"
Write-Host "  notepad $reportDir\SUMMARY.txt"
Write-Host ""
Write-Host "To open the reports folder:"
Write-Host "  explorer $reportDir"