<#
.SYNOPSIS  Collects Active Directory facts and writes them to JSON for generate_audit_report.py.
.NOTES     Run on a DC (or a machine with RSAT) as a read-only account. Read-only: changes nothing.
#>
param(
    [string]$Out = "ad_data.json",
    [switch]$BackupOffHost      # tell the report that backups are copied off the machine
)
Import-Module ActiveDirectory

$dom   = Get-ADDomain
$forest = Get-ADForest
$pp    = Get-ADDefaultDomainPasswordPolicy
$dcs   = Get-ADDomainController -Filter *
$users = Get-ADUser -Filter * -Properties Enabled, PasswordNeverExpires, LastLogonDate
$comps = Get-ADComputer -Filter * -Properties OperatingSystem
$cut   = (Get-Date).AddDays(-90)

$byDept = $users | Group-Object { ($_.DistinguishedName -split ',', 2)[1] } | ForEach-Object {
    [pscustomobject]@{ Department = ($_.Name -split ',')[0] -replace '^OU=', ''; Users = $_.Count; Enabled = @($_.Group | Where-Object Enabled).Count }
}

$backupAge = $null
try { $t = (Get-WBSummary).LastSuccessfulBackupTime; if ($t) { $backupAge = [int]((Get-Date) - $t).TotalDays } } catch {}

$dcNames = $dcs | ForEach-Object { $_.Name }
$machines = $comps | ForEach-Object {
    $role = if ($dcNames -contains $_.Name) { "Domain Controller" } elseif ($_.OperatingSystem -match "Server") { "Member server" } else { "Workstation" }
    [pscustomobject]@{ Host = $_.Name; Role = $role; OS = $_.OperatingSystem }
}

$report = [ordered]@{
    domain = $dom.DNSRoot
    date   = (Get-Date -Format "yyyy-MM-dd")
    domain_properties = @(
        [pscustomobject]@{ Property = "Domain functional level"; Value = "$($dom.DomainMode)" },
        [pscustomobject]@{ Property = "Forest functional level"; Value = "$($forest.ForestMode)" },
        [pscustomobject]@{ Property = "Domain controllers"; Value = ($dcNames -join ", ") },
        [pscustomobject]@{ Property = "PDC emulator"; Value = $dom.PDCEmulator })
    password_policy = @(
        [pscustomobject]@{ Setting = "Minimum length"; Value = "$($pp.MinPasswordLength)" },
        [pscustomobject]@{ Setting = "Complexity"; Value = "$($pp.ComplexityEnabled)" },
        [pscustomobject]@{ Setting = "Max age (days)"; Value = "$($pp.MaxPasswordAge.Days)" },
        [pscustomobject]@{ Setting = "Lockout threshold"; Value = "$($pp.LockoutThreshold)" })
    users    = @($byDept)
    ous      = @(Get-ADOrganizationalUnit -Filter * | Select-Object @{n = "OU"; e = { $_.DistinguishedName }}, @{n = "Description"; e = { "$($_.Description)" }})
    groups   = @(Get-ADGroup -Filter 'GroupCategory -eq "Security"' | ForEach-Object { [pscustomobject]@{ Group = $_.Name; Members = @(Get-ADGroupMember $_ -ErrorAction SilentlyContinue).Count } })
    gpos     = @(Get-GPO -All | Select-Object @{n = "GPO"; e = { $_.DisplayName }}, @{n = "Status"; e = { "$($_.GpoStatus)" }})
    dns      = @(Get-DnsServerZone | Select-Object @{n = "Zone"; e = { $_.ZoneName }}, @{n = "Type"; e = { "$($_.ZoneType)" }})
    machines = @($machines)
    backup   = @(
        [pscustomobject]@{ Item = "Tool"; Value = "Windows Server Backup (wbadmin)" },
        [pscustomobject]@{ Item = "Last success (days ago)"; Value = "$backupAge" })
    metrics = [ordered]@{
        dc_count             = @($dcs).Count
        min_password_length  = $pp.MinPasswordLength
        complexity_enabled   = [bool]$pp.ComplexityEnabled
        lockout_threshold    = $pp.LockoutThreshold
        never_expire_count   = @($users | Where-Object { $_.Enabled -and $_.PasswordNeverExpires }).Count
        stale_accounts_90d   = @($users | Where-Object { $_.Enabled -and $_.LastLogonDate -and $_.LastLogonDate -lt $cut }).Count
        domain_admins        = @(Get-ADGroupMember "Domain Admins").Count
        eol_os_count         = @($comps | Where-Object { $_.OperatingSystem -match "2003|2008|2012|Windows 7|XP|Vista" }).Count
        backup_age_days      = $backupAge
        backup_offhost       = [bool]$BackupOffHost
    }
}
ConvertTo-Json -InputObject $report -Depth 6 | Set-Content -Path $Out -Encoding UTF8
Write-Output "Wrote $Out"
