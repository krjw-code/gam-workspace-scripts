# Drive Oversharing Remediation Script using GAM (PowerShell Version)
# ====================================================================
# Removes oversharing permissions from files identified by the report script
#
# Usage:
#   .\drive-oversharing-remediate.ps1 -InputFile "C:\GAM-Reports\oversharing_report_xxx\remediation_input.csv" -WhatIf
#   .\drive-oversharing-remediate.ps1 -InputFile "C:\GAM-Reports\oversharing_report_xxx\remediation_input.csv"
#   .\drive-oversharing-remediate.ps1 -InputFile "...\remediation_input.csv" -RemoveExternalDomains -ApprovedDomains "domain.com"

param(
    [Parameter(Mandatory=$true)]
    [string]$InputFile,

    [string]$ApprovedDomains = "",
    [switch]$WhatIf,
    [switch]$RemoveExternalDomains,
    [switch]$Force,
    [string]$OutputDir = "C:\GAM-Reports"
)

# Configuration
$timestamp = Get-Date -Format "yyyyMMdd_HHmmss"
$reportDir = Join-Path $OutputDir "remediation_$timestamp"
$approvedDomainList = @()
if ($ApprovedDomains -ne "") {
    $approvedDomainList = $ApprovedDomains -split ',' | ForEach-Object { $_.Trim().ToLower() }
}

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
Write-ColorOutput "║     DRIVE OVERSHARING REMEDIATION                            ║" -Color White
Write-ColorOutput "╚══════════════════════════════════════════════════════════════╝" -Color White
Write-Host ""

if ($WhatIf) {
    Write-ColorOutput "*** WHATIF MODE - No changes will be made ***" -Color Yellow
    Write-Host ""
}

Write-Host "Timestamp: $timestamp"
Write-Host "Input file: $InputFile"
Write-Host "Report directory: $reportDir"
if ($RemoveExternalDomains -and $approvedDomainList.Count -gt 0) {
    Write-Host "Approved domains: $($approvedDomainList -join ', ')"
}
Write-Host ""

# Validate input file exists
if (-not (Test-Path $InputFile)) {
    Write-ColorOutput "Error: Input file not found: $InputFile" -Color Red
    exit 1
}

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
$script:TotalFiles = 0
$script:PublicRemoved = 0
$script:LinkSharingRemoved = 0
$script:ExternalRemoved = 0
$script:Errors = 0
$script:Skipped = 0

# Initialize results arrays
$script:RemediationLog = @()
$script:ErrorLog = @()

# ============================================
# LOAD INPUT FILE
# ============================================
Write-Header "LOADING INPUT FILE"

$inputData = Import-Csv $InputFile
$script:TotalFiles = $inputData.Count

Write-Host "Loaded $($script:TotalFiles) files for remediation"

if ($script:TotalFiles -eq 0) {
    Write-ColorOutput "No files to process. Exiting." -Color Yellow
    exit 0
}

# Analyze what will be remediated
$publicCount = ($inputData | Where-Object { $_.IssueTypes -match 'public' }).Count
$linkCount = ($inputData | Where-Object { $_.IssueTypes -match 'anyoneWithLink' }).Count
$externalCount = ($inputData | Where-Object { $_.IssueTypes -match 'externalDomain' }).Count

Write-Host ""
Write-ColorOutput "Files to remediate:" -Color Yellow
Write-Host "  Public files: $publicCount"
Write-Host "  Link-shared files: $linkCount"
Write-Host "  External domain shares: $externalCount"

# ============================================
# CONFIRMATION
# ============================================
if (-not $WhatIf -and -not $Force) {
    Write-Host ""
    Write-ColorOutput "WARNING: This will remove sharing permissions from $($script:TotalFiles) files!" -Color Red
    Write-Host ""

    $confirmation = Read-Host "Type 'YES' to proceed with remediation"
    if ($confirmation -ne "YES") {
        Write-ColorOutput "Remediation cancelled by user." -Color Yellow
        exit 0
    }
    Write-Host ""
}

# ============================================
# REMEDIATION
# ============================================
Write-Header "REMEDIATING OVERSHARED FILES"

$fileIndex = 0

foreach ($file in $inputData) {
    $fileIndex++
    $progressPercent = [math]::Round(($fileIndex / $script:TotalFiles) * 100, 1)

    $owner = $file.Owner
    $fileId = $file.FileId
    $fileName = $file.FileName
    $issueTypes = $file.IssueTypes

    Write-Host "[$fileIndex/$($script:TotalFiles)] ($progressPercent%) Processing: $fileName" -NoNewline

    $actionsPerformed = @()
    $actionsTaken = @()

    try {
        # Get current file permissions to find specific permission IDs
        $aclOutput = gam user $owner print drivefileacls $fileId 2>&1

        if ($LASTEXITCODE -ne 0) {
            throw "Failed to get file ACLs"
        }

        # Parse ACLs (GAM outputs JSON-like format)
        $aclLines = $aclOutput -join "`n"

        # Remove public sharing (anyone without link requirement)
        if ($issueTypes -match 'public') {
            if ($WhatIf) {
                $actionsPerformed += "Would remove: public sharing"
            } else {
                $result = gam user $owner delete drivefileacl $fileId anyone 2>&1
                if ($LASTEXITCODE -eq 0) {
                    $actionsPerformed += "Removed: public sharing"
                    $actionsTaken += "public"
                    $script:PublicRemoved++
                } else {
                    $actionsPerformed += "Failed to remove public sharing: $result"
                }
            }
        }

        # Remove link sharing (anyone with link)
        if ($issueTypes -match 'anyoneWithLink') {
            if ($WhatIf) {
                $actionsPerformed += "Would remove: link sharing"
            } else {
                # Try removing anyoneWithLink permission
                $result = gam user $owner delete drivefileacl $fileId anyoneWithLink 2>&1
                if ($LASTEXITCODE -eq 0) {
                    $actionsPerformed += "Removed: link sharing"
                    $actionsTaken += "anyoneWithLink"
                    $script:LinkSharingRemoved++
                } else {
                    # Fallback: try removing 'anyone' type
                    $result = gam user $owner delete drivefileacl $fileId anyone 2>&1
                    if ($LASTEXITCODE -eq 0) {
                        $actionsPerformed += "Removed: link sharing (via anyone)"
                        $actionsTaken += "anyoneWithLink"
                        $script:LinkSharingRemoved++
                    } else {
                        $actionsPerformed += "Failed to remove link sharing: $result"
                    }
                }
            }
        }

        # Remove external domain shares if requested
        if ($RemoveExternalDomains -and $issueTypes -match 'externalDomain') {
            # Need to find and remove specific external user permissions
            # Parse the ACL output to find external emails
            $permIdMatches = [regex]::Matches($aclLines, 'id:\s*([^\s,]+).*?emailAddress:\s*([^\s,]+)')

            foreach ($match in $permIdMatches) {
                $permId = $match.Groups[1].Value
                $email = $match.Groups[2].Value.ToLower()
                $domain = ($email -split '@')[1]

                if ($domain -and $domain -notin $approvedDomainList) {
                    if ($WhatIf) {
                        $actionsPerformed += "Would remove: external share to $email"
                    } else {
                        $result = gam user $owner delete drivefileacl $fileId "id:$permId" 2>&1
                        if ($LASTEXITCODE -eq 0) {
                            $actionsPerformed += "Removed: external share to $email"
                            $actionsTaken += "externalDomain"
                            $script:ExternalRemoved++
                        } else {
                            $actionsPerformed += "Failed to remove external share to $email"
                        }
                    }
                }
            }
        } elseif (-not $RemoveExternalDomains -and $issueTypes -match 'externalDomain') {
            $actionsPerformed += "Skipped: external domain shares (use -RemoveExternalDomains flag)"
            $script:Skipped++
        }

        # Log the remediation
        $logEntry = [PSCustomObject]@{
            Timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
            Owner = $owner
            FileId = $fileId
            FileName = $fileName
            IssueTypes = $issueTypes
            ActionsPerformed = ($actionsPerformed -join '; ')
            Status = if ($WhatIf) { "Preview" } else { "Completed" }
        }
        $script:RemediationLog += $logEntry

        Write-Host " - $($actionsPerformed -join ', ')" -ForegroundColor Green

    } catch {
        $script:Errors++

        $errorEntry = [PSCustomObject]@{
            Timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
            Owner = $owner
            FileId = $fileId
            FileName = $fileName
            Error = $_.Exception.Message
        }
        $script:ErrorLog += $errorEntry

        Write-Host " - Error: $($_.Exception.Message)" -ForegroundColor Red
    }
}

# ============================================
# GENERATE REPORTS
# ============================================
Write-Header "GENERATING REMEDIATION REPORTS"

# Export remediation log
if ($script:RemediationLog.Count -gt 0) {
    $script:RemediationLog | Export-Csv "$reportDir\remediation_log.csv" -NoTypeInformation
    Write-Host "Remediation log saved: remediation_log.csv"
}

# Export error log
if ($script:ErrorLog.Count -gt 0) {
    $script:ErrorLog | Export-Csv "$reportDir\remediation_errors.csv" -NoTypeInformation
    Write-Host "Error log saved: remediation_errors.csv"
}

# ============================================
# SUMMARY
# ============================================
Write-Header "REMEDIATION SUMMARY"

$modeText = if ($WhatIf) { "(PREVIEW MODE - No changes made)" } else { "" }

$summaryContent = @"
Drive Oversharing Remediation Report $modeText
================================================
Generated: $(Get-Date)
Input File: $InputFile

REMEDIATION STATISTICS
----------------------
Total Files Processed: $($script:TotalFiles)

Actions Taken:
- Public sharing removed: $($script:PublicRemoved)
- Link sharing removed: $($script:LinkSharingRemoved)
- External domain shares removed: $($script:ExternalRemoved)
- Files skipped: $($script:Skipped)
- Errors encountered: $($script:Errors)

"@

if ($WhatIf) {
    $summaryContent += @"

NOTE: This was a preview run. No actual changes were made.
To execute remediation, run without the -WhatIf flag:
  .\drive-oversharing-remediate.ps1 -InputFile "$InputFile"

"@
}

if ($script:Errors -gt 0) {
    $summaryContent += @"

ERRORS
------
$($script:Errors) errors occurred during remediation.
Review remediation_errors.csv for details.

"@
}

$summaryContent += @"

FILES GENERATED
---------------
- remediation_log.csv - Detailed log of all actions
- remediation_errors.csv - Any errors encountered
"@

$summaryContent | Out-File "$reportDir\REMEDIATION_SUMMARY.txt"

# Print summary to screen
if ($WhatIf) {
    Write-ColorOutput "*** PREVIEW MODE - No changes were made ***" -Color Yellow
    Write-Host ""
}

Write-ColorOutput "Remediation Statistics:" -Color Yellow
Write-Host "  Files Processed: $($script:TotalFiles)"
Write-Host ""

Write-ColorOutput "Actions:" -Color Yellow
if ($WhatIf) {
    Write-Host "  Public sharing (would remove): $publicCount"
    Write-Host "  Link sharing (would remove): $linkCount"
    if ($RemoveExternalDomains) {
        Write-Host "  External shares (would remove): $externalCount"
    } else {
        Write-Host "  External shares (skipped - use -RemoveExternalDomains): $externalCount"
    }
} else {
    Write-ColorOutput "  Public sharing removed: $($script:PublicRemoved)" -Color Green
    Write-ColorOutput "  Link sharing removed: $($script:LinkSharingRemoved)" -Color Green

    if ($RemoveExternalDomains) {
        Write-ColorOutput "  External shares removed: $($script:ExternalRemoved)" -Color Green
    }

    if ($script:Skipped -gt 0) {
        Write-ColorOutput "  Skipped: $($script:Skipped)" -Color Yellow
    }
}

if ($script:Errors -gt 0) {
    Write-ColorOutput "  Errors: $($script:Errors)" -Color Red
} else {
    Write-ColorOutput "  Errors: 0" -Color Green
}

Write-Host ""
Write-ColorOutput "Report Location: " -Color Yellow -NoNewline
Write-Host $reportDir
Write-Host ""
Write-ColorOutput "================================================================" -Color Cyan

if ($WhatIf) {
    Write-Host "Preview complete!"
    Write-Host ""
    Write-Host "To execute remediation, run:"
    Write-ColorOutput "  .\drive-oversharing-remediate.ps1 -InputFile `"$InputFile`"" -Color Yellow
} else {
    Write-Host "Remediation complete!"
}

Write-ColorOutput "================================================================" -Color Cyan
Write-Host ""
Write-Host "To view the summary:"
Write-Host "  notepad `"$reportDir\REMEDIATION_SUMMARY.txt`""
