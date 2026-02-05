# Google Workspace Administration Scripts (GAM PowerShell)

PowerShell scripts for Google Workspace security auditing and Drive oversharing remediation using GAMADV-XTD3.

## Prerequisites

### 1. Install GAMADV-XTD3

GAMADV-XTD3 is the advanced fork of GAM (Google Apps Manager) with extended features.

**Windows Installation:**

```powershell
# Option 1: Using the installer (recommended)
# Download from: https://github.com/taers232c/GAMADV-XTD3/releases
# Run the MSI installer

# Option 2: Using PowerShell
Invoke-WebRequest -Uri "https://github.com/taers232c/GAMADV-XTD3/releases/latest/download/gamadv-xtd3-windows-x86_64.msi" -OutFile "gam-install.msi"
Start-Process msiexec.exe -ArgumentList "/i gam-install.msi /quiet" -Wait
```

**Verify installation:**
```powershell
gam version
```

### 2. Configure GAM Authentication

After installing GAM, you need to authorize it with your Google Workspace domain:

```powershell
# Step 1: Create OAuth credentials
gam oauth create

# This will:
# - Open a browser for Google authentication
# - Ask you to select the Google Workspace admin account
# - Request permission scopes

# Step 2: Verify connection
gam info domain
```

**Required Admin Roles:**
- Super Admin (recommended), OR
- Custom role with these permissions:
  - Users: Read
  - Groups: Read
  - Drive: Read (for reporting)
  - Drive: Manage (for remediation)
  - Reports: Read

### 3. Enable Required APIs

In Google Cloud Console (console.cloud.google.com), enable:
- Admin SDK API
- Google Drive API
- Reports API

```powershell
# GAM can enable APIs automatically:
gam enable apis
```

---

## Scripts Overview

| Script | Purpose |
|--------|---------|
| `security-health-check.ps1` | Comprehensive security audit (users, MFA, OAuth, groups) |
| `gam-security-audit.ps1` | Security audit with detailed logging |
| `drive-oversharing-report.ps1` | Identify files shared with "anyone" or external domains |
| `drive-oversharing-remediate.ps1` | Remove oversharing permissions from identified files |

---

## Drive Oversharing Scripts

### Workflow

```
1. Run Report Script (identify overshared files)
         ↓
2. Review Reports (check for false positives)
         ↓
3. Preview Remediation (-WhatIf mode)
         ↓
4. Execute Remediation (remove shares)
```

### Step 1: Run the Report Script

```powershell
# Scan all users - specify your approved domains
.\drive-oversharing-report.ps1 -ApprovedDomains "yourdomain.com"

# Scan all users with multiple approved domains
.\drive-oversharing-report.ps1 -ApprovedDomains "yourdomain.com,partner.com,subsidiary.com"

# Scan specific users only
.\drive-oversharing-report.ps1 -ApprovedDomains "yourdomain.com" -TargetUsers "user1@yourdomain.com,user2@yourdomain.com"

# Scan a specific organizational unit
.\drive-oversharing-report.ps1 -ApprovedDomains "yourdomain.com" -TargetOU "/Sales"

# Custom output directory
.\drive-oversharing-report.ps1 -ApprovedDomains "yourdomain.com" -OutputDir "D:\Reports"
```

**Parameters:**
| Parameter | Required | Description |
|-----------|----------|-------------|
| `-ApprovedDomains` | Yes | Comma-separated list of approved domains |
| `-TargetUsers` | No | Comma-separated list of specific users to scan |
| `-TargetOU` | No | Organizational unit path to scan (e.g., "/Sales") |
| `-OutputDir` | No | Output directory (default: C:\GAM-Reports) |
| `-IncludeSharedDrives` | No | Include shared drive files |

**Output Files:**
- `oversharing_full_report.csv` - Complete details of all overshared files
- `oversharing_summary.csv` - Simplified view for review
- `public_files.csv` - Files with public/link sharing (Critical)
- `external_shares.csv` - Files shared with external domains
- `remediation_input.csv` - Input file for remediation script
- `SUMMARY.txt` - Executive summary

### Step 2: Review the Reports

Before remediation, review the reports to identify any false positives:

```powershell
# Open the report folder
explorer "C:\GAM-Reports\oversharing_report_TIMESTAMP"

# Or view the summary
notepad "C:\GAM-Reports\oversharing_report_TIMESTAMP\SUMMARY.txt"
```

**Review checklist:**
- [ ] Check `public_files.csv` for legitimately public files
- [ ] Check `external_shares.csv` for approved external collaborators
- [ ] Edit `remediation_input.csv` to remove files you don't want to remediate

### Step 3: Preview Remediation (WhatIf Mode)

Always preview before making changes:

```powershell
# Preview what would be remediated (no changes made)
.\drive-oversharing-remediate.ps1 -InputFile "C:\GAM-Reports\oversharing_report_TIMESTAMP\remediation_input.csv" -WhatIf
```

### Step 4: Execute Remediation

```powershell
# Remove public and link sharing only
.\drive-oversharing-remediate.ps1 -InputFile "C:\GAM-Reports\oversharing_report_TIMESTAMP\remediation_input.csv"

# Also remove external domain shares
.\drive-oversharing-remediate.ps1 -InputFile "C:\GAM-Reports\oversharing_report_TIMESTAMP\remediation_input.csv" -RemoveExternalDomains -ApprovedDomains "yourdomain.com"

# Skip confirmation prompt (for automation)
.\drive-oversharing-remediate.ps1 -InputFile "...\remediation_input.csv" -Force
```

**Remediation Parameters:**
| Parameter | Required | Description |
|-----------|----------|-------------|
| `-InputFile` | Yes | Path to remediation_input.csv from report |
| `-ApprovedDomains` | No | Required if using -RemoveExternalDomains |
| `-WhatIf` | No | Preview mode - no changes made |
| `-RemoveExternalDomains` | No | Also remove external domain shares |
| `-Force` | No | Skip confirmation prompt |
| `-OutputDir` | No | Output directory (default: C:\GAM-Reports) |

---

## Security Audit Scripts

### Security Health Check

```powershell
# Run comprehensive security audit
.\security-health-check.ps1

# Custom output directory
.\security-health-check.ps1 -OutputDir "D:\Security-Reports"
```

**Checks performed:**
- Users without MFA
- Admin accounts security
- Suspended users
- OAuth token audit
- Drive visibility changes
- Login audit (failed attempts)
- Group security settings

---

## Troubleshooting

### Common Issues

**"GAM is not installed or not in PATH"**
```powershell
# Add GAM to PATH
$env:PATH += ";C:\GAMADV-XTD3"

# Or permanently add via System Properties > Environment Variables
```

**"Cannot connect to Google Workspace"**
```powershell
# Re-authenticate
gam oauth create

# Check current auth status
gam info domain
```

**"Insufficient permissions"**
- Ensure your admin account has the required roles
- Enable APIs in Google Cloud Console
- Re-run `gam oauth create` to refresh scopes

**"Rate limit exceeded"**
- GAM handles rate limiting automatically
- For large domains, consider running during off-peak hours
- Use `-TargetOU` or `-TargetUsers` to batch the scan

### Logs

GAM logs are typically stored in:
- Windows: `C:\Users\<username>\.gam\`

---

## Best Practices

1. **Test with a small group first** - Use `-TargetUsers` to test with a few accounts
2. **Always preview** - Run with `-WhatIf` before actual remediation
3. **Keep reports** - Archive reports for compliance/audit purposes
4. **Schedule regular scans** - Set up Task Scheduler for weekly/monthly scans
5. **Review external shares** - Some external shares may be legitimate

---

## Scheduled Scanning (Optional)

Create a scheduled task for regular scans:

```powershell
# Create a scheduled task (run as admin)
$action = New-ScheduledTaskAction -Execute "PowerShell.exe" -Argument "-File C:\Scripts\drive-oversharing-report.ps1 -ApprovedDomains 'yourdomain.com'"
$trigger = New-ScheduledTaskTrigger -Weekly -DaysOfWeek Monday -At 6am
Register-ScheduledTask -TaskName "Weekly Drive Oversharing Scan" -Action $action -Trigger $trigger
```

---

## References

- [GAMADV-XTD3 Wiki](https://github.com/taers232c/GAMADV-XTD3/wiki)
- [GAM Commands Reference](https://github.com/taers232c/GAMADV-XTD3/wiki/GAM-Commands)
- [Google Workspace Admin SDK](https://developers.google.com/admin-sdk)
