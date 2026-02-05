# Drive Oversharing Report Script using GAM (PowerShell Version)
# ==============================================================
# Identifies files/folders shared with "anyone" or non-approved domains
#
# Usage:
#   .\drive-oversharing-report.ps1 -ApprovedDomains "yourdomain.com,partner.com"
#   .\drive-oversharing-report.ps1 -ApprovedDomains "yourdomain.com" -TargetUsers "user1@domain.com,user2@domain.com"
#   .\drive-oversharing-report.ps1 -ApprovedDomains "yourdomain.com" -TargetOU "/Sales"

param(
    [Parameter(Mandatory=$true)]
    [string]$ApprovedDomains,

    [string]$TargetUsers = "",
    [string]$TargetOU = "",
    [string]$OutputDir = "C:\GAM-Reports",
    [switch]$IncludeSharedDrives
)

# Configuration
$timestamp = Get-Date -Format "yyyyMMdd_HHmmss"
$reportDir = Join-Path $OutputDir "oversharing_report_$timestamp"
$approvedDomainList = $ApprovedDomains -split ',' | ForEach-Object { $_.Trim().ToLower() }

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
Write-ColorOutput "║     DRIVE OVERSHARING REPORT                                 ║" -Color White
Write-ColorOutput "╚══════════════════════════════════════════════════════════════╝" -Color White
Write-Host ""
Write-Host "Timestamp: $timestamp"
Write-Host "Report directory: $reportDir"
Write-Host "Approved domains: $($approvedDomainList -join ', ')"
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

# Initialize counters
$script:TotalFilesScanned = 0
$script:PublicFiles = 0
$script:AnyoneWithLinkFiles = 0
$script:ExternalDomainFiles = 0
$script:TotalOversharingIssues = 0

# Initialize results arrays
$script:OversharingResults = @()

# ============================================
# DETERMINE TARGET USERS
# ============================================
Write-Header "DETERMINING TARGET USERS"

$userList = @()

if ($TargetUsers -ne "") {
    # Specific users provided
    $userList = $TargetUsers -split ',' | ForEach-Object { $_.Trim() }
    Write-Host "Targeting specific users: $($userList.Count) users"
} elseif ($TargetOU -ne "") {
    # Target OU provided
    Write-Host "Fetching users from OU: $TargetOU"
    $ouUsers = gam print users query "orgUnitPath='$TargetOU'" fields primaryEmail 2>$null
    $userList = ($ouUsers | Select-Object -Skip 1) | ForEach-Object { ($_ -split ',')[0] }
    Write-Host "Found $($userList.Count) users in OU"
} else {
    # All users
    Write-Host "Fetching all users..."
    $allUsers = gam print users fields primaryEmail 2>$null
    $userList = ($allUsers | Select-Object -Skip 1) | ForEach-Object { ($_ -split ',')[0] }
    Write-Host "Found $($userList.Count) users"
}

if ($userList.Count -eq 0) {
    Write-ColorOutput "Error: No users found to scan" -Color Red
    exit 1
}

# Save user list
$userList | Out-File "$reportDir\scanned_users.txt"

# ============================================
# SCAN FOR OVERSHARED FILES
# ============================================
Write-Header "SCANNING FOR OVERSHARED FILES"

$userIndex = 0
$totalUsers = $userList.Count

foreach ($user in $userList) {
    $userIndex++
    $progressPercent = [math]::Round(($userIndex / $totalUsers) * 100, 1)

    Write-Host "[$userIndex/$totalUsers] ($progressPercent%) Scanning: $user" -NoNewline

    # Get all files with their ACLs for this user
    $tempFile = Join-Path $reportDir "temp_acls_$userIndex.csv"

    try {
        # Print file list with ACLs - this gets file permissions
        gam user $user print filelist fields id,name,mimeType,webViewLink,sharingUser,permissions,shared 2>$null | Out-File $tempFile

        $fileData = Get-Content $tempFile -ErrorAction SilentlyContinue

        if ($fileData -and $fileData.Count -gt 1) {
            # Parse CSV
            $files = $fileData | ConvertFrom-Csv -ErrorAction SilentlyContinue

            foreach ($file in $files) {
                $script:TotalFilesScanned++

                # Check if file has permissions data
                $permissionsField = $file.permissions
                if (-not $permissionsField) { continue }

                $issues = @()
                $issueTypes = @()

                # Check for "anyone" (public) sharing
                if ($permissionsField -match '"type":\s*"anyone"' -and $permissionsField -notmatch '"withLink":\s*true') {
                    $issues += "Public (anyone on internet)"
                    $issueTypes += "public"
                    $script:PublicFiles++
                }

                # Check for "anyone with link" sharing
                if ($permissionsField -match '"type":\s*"anyone"' -and $permissionsField -match '"withLink":\s*true') {
                    $issues += "Anyone with link"
                    $issueTypes += "anyoneWithLink"
                    $script:AnyoneWithLinkFiles++
                }

                # Check for external domain sharing
                $emailMatches = [regex]::Matches($permissionsField, '"emailAddress":\s*"([^"]+)"')
                foreach ($match in $emailMatches) {
                    $email = $match.Groups[1].Value.ToLower()
                    $domain = ($email -split '@')[1]

                    if ($domain -and $domain -notin $approvedDomainList) {
                        if ("External domain: $domain" -notin $issues) {
                            $issues += "External domain: $domain"
                            $issueTypes += "externalDomain"
                            $script:ExternalDomainFiles++
                        }
                    }
                }

                # If issues found, add to results
                if ($issues.Count -gt 0) {
                    $script:TotalOversharingIssues++

                    $result = [PSCustomObject]@{
                        Owner = $user
                        FileName = $file.name
                        FileId = $file.id
                        MimeType = $file.mimeType
                        WebViewLink = $file.webViewLink
                        IssueTypes = ($issueTypes -join ';')
                        Issues = ($issues -join '; ')
                        RawPermissions = $permissionsField
                    }

                    $script:OversharingResults += $result
                }
            }
        }

        Write-Host " - Done"

    } catch {
        Write-Host " - Error: $($_.Exception.Message)" -ForegroundColor Yellow
    }

    # Clean up temp file
    if (Test-Path $tempFile) {
        Remove-Item $tempFile -Force
    }
}

# ============================================
# ALTERNATIVE: USE DRIVE ACTIVITY REPORTS
# ============================================
Write-Section "Checking Drive Activity Reports for Visibility Changes"

try {
    Write-Host "Fetching visibility change events from audit logs..."
    gam report drive event change_document_visibility start -30d 2>$null | Out-File "$reportDir\visibility_events.csv"

    $visibilityEvents = Get-Content "$reportDir\visibility_events.csv" -ErrorAction SilentlyContinue
    $visibilityCount = ($visibilityEvents | Select-Object -Skip 1).Count
    Write-Host "Found $visibilityCount visibility change events in last 30 days"
} catch {
    Write-Host "Could not fetch visibility events (may need Reports API access)"
}

# ============================================
# GENERATE REPORTS
# ============================================
Write-Header "GENERATING REPORTS"

# Export main oversharing report
if ($script:OversharingResults.Count -gt 0) {
    # Full report with all details
    $script:OversharingResults | Export-Csv "$reportDir\oversharing_full_report.csv" -NoTypeInformation
    Write-Host "Full report saved: oversharing_full_report.csv"

    # Simplified report for review
    $script:OversharingResults |
        Select-Object Owner, FileName, IssueTypes, Issues, WebViewLink |
        Export-Csv "$reportDir\oversharing_summary.csv" -NoTypeInformation
    Write-Host "Summary report saved: oversharing_summary.csv"

    # Public files only
    $publicOnly = $script:OversharingResults | Where-Object { $_.IssueTypes -match 'public|anyoneWithLink' }
    if ($publicOnly.Count -gt 0) {
        $publicOnly | Export-Csv "$reportDir\public_files.csv" -NoTypeInformation
        Write-Host "Public files report saved: public_files.csv"
    }

    # External domain shares only
    $externalOnly = $script:OversharingResults | Where-Object { $_.IssueTypes -match 'externalDomain' }
    if ($externalOnly.Count -gt 0) {
        $externalOnly | Export-Csv "$reportDir\external_shares.csv" -NoTypeInformation
        Write-Host "External shares report saved: external_shares.csv"
    }

    # Generate remediation input file (for use with remediation script)
    $script:OversharingResults |
        Select-Object Owner, FileId, FileName, IssueTypes |
        Export-Csv "$reportDir\remediation_input.csv" -NoTypeInformation
    Write-Host "Remediation input file saved: remediation_input.csv"
}

# ============================================
# SUMMARY
# ============================================
Write-Header "OVERSHARING REPORT SUMMARY"

# Create summary file
$summaryContent = @"
Drive Oversharing Report
========================
Generated: $(Get-Date)
Approved Domains: $($approvedDomainList -join ', ')

SCAN STATISTICS
---------------
Users Scanned: $totalUsers
Total Files Scanned: $($script:TotalFilesScanned)

OVERSHARING ISSUES FOUND
------------------------
Total Issues: $($script:TotalOversharingIssues)

Breakdown:
- Public (anyone on internet): $($script:PublicFiles)
- Anyone with link: $($script:AnyoneWithLinkFiles)
- External domain shares: $($script:ExternalDomainFiles)

RISK ASSESSMENT
---------------
"@

if ($script:PublicFiles -gt 0) {
    $summaryContent += "`nCRITICAL: $($script:PublicFiles) files are publicly accessible to anyone on the internet!"
}

if ($script:AnyoneWithLinkFiles -gt 0) {
    $summaryContent += "`nHIGH: $($script:AnyoneWithLinkFiles) files are accessible to anyone with the link!"
}

if ($script:ExternalDomainFiles -gt 0) {
    $summaryContent += "`nMEDIUM: $($script:ExternalDomainFiles) files are shared with external/non-approved domains!"
}

$summaryContent += @"

NEXT STEPS
----------
1. Review the reports in: $reportDir
2. To remediate, run:
   .\drive-oversharing-remediate.ps1 -InputFile "$reportDir\remediation_input.csv"

FILES GENERATED
---------------
- oversharing_full_report.csv - Complete details of all overshared files
- oversharing_summary.csv - Simplified view for review
- public_files.csv - Files with public/link sharing
- external_shares.csv - Files shared with external domains
- remediation_input.csv - Input file for remediation script
- scanned_users.txt - List of users scanned
"@

$summaryContent | Out-File "$reportDir\SUMMARY.txt"

# Print summary to screen
Write-ColorOutput "Scan Statistics:" -Color Yellow
Write-Host "  Users Scanned: $totalUsers"
Write-Host "  Files Scanned: $($script:TotalFilesScanned)"
Write-Host ""

Write-ColorOutput "Oversharing Issues Found:" -Color Yellow
if ($script:PublicFiles -gt 0) {
    Write-ColorOutput "  Public files: $($script:PublicFiles)" -Color Red
} else {
    Write-ColorOutput "  Public files: 0" -Color Green
}

if ($script:AnyoneWithLinkFiles -gt 0) {
    Write-ColorOutput "  Anyone with link: $($script:AnyoneWithLinkFiles)" -Color Red
} else {
    Write-ColorOutput "  Anyone with link: 0" -Color Green
}

if ($script:ExternalDomainFiles -gt 0) {
    Write-ColorOutput "  External domain shares: $($script:ExternalDomainFiles)" -Color Yellow
} else {
    Write-ColorOutput "  External domain shares: 0" -Color Green
}

Write-Host ""
Write-ColorOutput "Total Oversharing Issues: " -Color Yellow -NoNewline
if ($script:TotalOversharingIssues -gt 0) {
    Write-ColorOutput "$($script:TotalOversharingIssues)" -Color Red
} else {
    Write-ColorOutput "0" -Color Green
}

Write-Host ""
Write-ColorOutput "Report Location: " -Color Yellow -NoNewline
Write-Host $reportDir
Write-Host ""
Write-Host "Files generated:"
Get-ChildItem $reportDir -Filter "*.csv" | Format-Table Name, Length -AutoSize
Write-Host ""
Write-ColorOutput "================================================================" -Color Cyan
Write-Host "Oversharing report complete!"
Write-ColorOutput "================================================================" -Color Cyan
Write-Host ""

if ($script:TotalOversharingIssues -gt 0) {
    Write-Host "To remediate overshared files, run:"
    Write-ColorOutput "  .\drive-oversharing-remediate.ps1 -InputFile `"$reportDir\remediation_input.csv`"" -Color Yellow
    Write-Host ""
}

Write-Host "To view the summary:"
Write-Host "  notepad `"$reportDir\SUMMARY.txt`""
