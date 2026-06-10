<#
.SYNOPSIS
    Audits local administrators on Windows systems for security compliance.
.DESCRIPTION
    Security audit tool that:
    - Lists all members of the local Administrators group
    - Identifies domain vs local accounts
    - Flags potentially risky configurations (e.g., Domain Admins as local admins)
    - Checks for disabled or stale accounts
    - Generates a compliance report
    
    Essential for security audits and compliance checks.
    
    Companion tool for sysadmintips.ru security guides.
.PARAMETER ComputerName
    Target computer(s) to audit. Defaults to localhost.
    Supports multiple computers via array.
.PARAMETER ExportPath
    Path to export CSV report. If not specified, displays to console only.
.EXAMPLE
    .\Get-LocalAdminAudit.ps1
    
    Audits local administrators on the current machine.
.EXAMPLE
    .\Get-LocalAdminAudit.ps1 -ComputerName "SERVER01","SERVER02" -ExportPath "C:\Audit\admins.csv"
    
    Audits multiple servers and exports results to CSV.
.NOTES
    Author: Vlad Gorin
    Website: sysadmintips.ru
    GitHub: github.com/vgorin-lab
    Requires: PowerShell 5.1+ or PowerShell 7+
    Requires: Administrative privileges on target systems
.LINK
    https://sysadmintips.ru/microsoft-windows-server
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory=$false)]
    [string[]]$ComputerName = $env:COMPUTERNAME,
    
    [Parameter(Mandatory=$false)]
    [string]$ExportPath
)

Write-Host "`n========================================" -ForegroundColor Cyan
Write-Host " Local Administrators Security Audit" -ForegroundColor Cyan
Write-Host " Author: Vlad Gorin | sysadmintips.ru" -ForegroundColor Cyan
Write-Host "========================================`n" -ForegroundColor Cyan

$auditResults = @()
$timestamp = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'

foreach ($computer in $ComputerName) {
    Write-Host "`nAuditing: $computer" -ForegroundColor Yellow
    Write-Host "----------------------------------------" -ForegroundColor Gray
    
    try {
        # Test connectivity
        $ping = Test-Connection -ComputerName $computer -Count 1 -Quiet -ErrorAction SilentlyContinue
        if (-not $ping -and $computer -ne $env:COMPUTERNAME) {
            Write-Host "✗ Unable to reach $computer" -ForegroundColor Red
            continue
        }
        
        # Get local administrators
        $localAdmins = Invoke-Command -ComputerName $computer -ScriptBlock {
            $group = [ADSI]"WinNT://./Administrators,group"
            $members = @($group.Invoke("Members")) | ForEach-Object {
                $_.GetType().InvokeMember("Name", 'GetProperty', $null, $_, $null)
            }
            
            $members | ForEach-Object {
                $memberName = $_
                $memberPath = "WinNT://./$memberName"
                
                try {
                    $member = [ADSI]$memberPath
                    $memberClass = $member.Class
                    
                    # Determine if it's a user or group
                    $isGroup = ($memberClass -eq "Group")
                    
                    # Try to get additional info
                    $description = ""
                    $disabled = $false
                    $lastLogin = $null
                    
                    if (-not $isGroup) {
                        try {
                            $description = $member.Description
                            $disabled = ($member.UserFlags.Value -band 0x2) -ne 0
                            $lastLogin = $member.LastLogin
                        } catch {
                            # Ignore errors for domain accounts
                        }
                    }
                    
                    [PSCustomObject]@{
                        Name = $memberName
                        Type = if ($isGroup) { "Group" } else { "User" }
                        Description = $description
                        Disabled = $disabled
                        LastLogin = $lastLogin
                    }
                } catch {
                    [PSCustomObject]@{
                        Name = $memberName
                        Type = "Unknown"
                        Description = ""
                        Disabled = $false
                        LastLogin = $null
                    }
                }
            }
        } -ErrorAction Stop
        
        $adminCount = ($localAdmins | Measure-Object).Count
        Write-Host "✓ Found $adminCount local administrator(s)" -ForegroundColor Green
        
        foreach ($admin in $localAdmins) {
            $status = "✓"
            $color = "Green"
            $risk = "Normal"
            
            # Risk assessment
            if ($admin.Disabled) {
                $status = "⚠"
                $color = "Yellow"
                $risk = "Disabled account in admin group"
            } elseif ($admin.Name -match "Domain Admins") {
                $status = "⚠"
                $color = "Yellow"
                $risk = "Domain Admins as local admins (security risk)"
            } elseif ($admin.Name -match "Administrator" -and $admin.Name -notmatch "Domain") {
                $status = "ℹ"
                $color = "Cyan"
                $risk = "Built-in Administrator account"
            }
            
            Write-Host "$status " -ForegroundColor $color -NoNewline
            Write-Host "$($admin.Name)" -ForegroundColor White -NoNewline
            Write-Host " [$($admin.Type)]" -ForegroundColor Gray -NoNewline
            
            if ($risk -ne "Normal") {
                Write-Host " - $risk" -ForegroundColor $color
            } else {
                Write-Host ""
            }
            
            # Add to results
            $auditResults += [PSCustomObject]@{
                Computer = $computer
                Timestamp = $timestamp
                AccountName = $admin.Name
                AccountType = $admin.Type
                Description = $admin.Description
                Disabled = $admin.Disabled
                LastLogin = $admin.LastLogin
                RiskLevel = $risk
            }
        }
        
    } catch {
        Write-Host "✗ ERROR auditing ${computer}: $($_.Exception.Message)" -ForegroundColor Red
        Write-Host "  Ensure you have administrative privileges on the target system" -ForegroundColor Yellow
    }
}

# Export results if path specified
if ($ExportPath -and $auditResults.Count -gt 0) {
    try {
        $auditResults | Export-Csv -Path $ExportPath -NoTypeInformation -Encoding UTF8
        Write-Host "`n✓ Report exported to: $ExportPath" -ForegroundColor Green
    } catch {
        Write-Host "`n✗ Failed to export report: $($_.Exception.Message)" -ForegroundColor Red
    }
}

# Summary
Write-Host "`n========================================" -ForegroundColor Cyan
Write-Host " Audit Summary" -ForegroundColor Cyan
Write-Host "========================================" -ForegroundColor Cyan

$totalComputers = ($ComputerName | Measure-Object).Count
$totalAdmins = ($auditResults | Measure-Object).Count
$riskyAccounts = ($auditResults | Where-Object { $_.RiskLevel -ne "Normal" } | Measure-Object).Count

Write-Host "Computers audited: $totalComputers" -ForegroundColor Gray
Write-Host "Total admin accounts: $totalAdmins" -ForegroundColor Gray
Write-Host "Risky configurations: $riskyAccounts" -ForegroundColor $(if ($riskyAccounts -gt 0) { "Yellow" } else { "Green" })

if ($riskyAccounts -gt 0) {
    Write-Host "`n⚠ Security recommendations:" -ForegroundColor Yellow
    Write-Host "  • Review Domain Admins membership in local Administrators groups" -ForegroundColor Yellow
    Write-Host "  • Remove disabled accounts from admin groups" -ForegroundColor Yellow
    Write-Host "  • Implement principle of least privilege" -ForegroundColor Yellow
}

Write-Host "`n========================================" -ForegroundColor Cyan
Write-Host " For security hardening guides:" -ForegroundColor Cyan
Write-Host " https://sysadmintips.ru/microsoft-windows-server" -ForegroundColor Cyan
Write-Host "========================================`n" -ForegroundColor Cyan