# Security Audit Tools

PowerShell scripts for auditing Windows security configurations, local administrators, and compliance checks.

## 📋 Overview

Security auditing is a critical part of Windows infrastructure management. These tools help system administrators identify security risks, audit local administrator memberships, and ensure compliance with security best practices.

## 📜 Scripts

### `Get-LocalAdminAudit.ps1`

Comprehensive audit of local Administrators group membership across Windows systems.

**What it does:**

✅ Lists all members of the local Administrators group  
✅ Identifies domain vs local accounts  
✅ Flags potentially risky configurations  
✅ Checks for disabled or stale accounts  
✅ Generates compliance reports (CSV export)  

## 🚀 Usage

### Audit Local Machine
```powershell
.\Get-LocalAdminAudit.ps1
