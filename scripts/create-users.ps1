<#
  create-users.ps1
  Creates the lab's Active Directory OU, groups and users on DC01.
  Run in an elevated PowerShell session on the domain controller.

  One account (dave.jones) is given a deliberately weak password to model
  credential reuse. svc_backup is a honey account: it is never used by anything
  legitimate, so any logon attempt against it is suspicious by definition.
#>

param(
    # Deliberately weak password for the dave.jones account (models credential reuse).
    # Passed at runtime so that no credential is committed to the repository.
    [Parameter(Mandatory = $true)]
    [string]$WeakPassword
)

Import-Module ActiveDirectory

$domainDN = (Get-ADDomain).DistinguishedName
$ouName   = "LabUsers"
$ouPath   = "OU=$ouName,$domainDN"

# Organisational unit for the lab accounts
if (-not (Get-ADOrganizationalUnit -Filter "Name -eq '$ouName'" -ErrorAction SilentlyContinue)) {
    New-ADOrganizationalUnit -Name $ouName -Path $domainDN -ProtectedFromAccidentalDeletion $false
}

# Security groups
foreach ($group in @("IT Staff", "Finance")) {
    if (-not (Get-ADGroup -Filter "Name -eq '$group'" -ErrorAction SilentlyContinue)) {
        New-ADGroup -Name $group -GroupScope Global -Path $ouPath
    }
}

# Generates a random strong password for the accounts that should not be guessable
function New-StrongPassword {
    -join ((33..126) | Get-Random -Count 20 | ForEach-Object { [char]$_ })
}

$users = @(
    @{ Name = "alice.green"; Group = "IT Staff"; Password = (New-StrongPassword) },
    @{ Name = "ben.okafor";  Group = "IT Staff"; Password = (New-StrongPassword) },
    @{ Name = "chloe.smith"; Group = "Finance";  Password = (New-StrongPassword) },
    @{ Name = "dave.jones";  Group = "Finance";  Password = $WeakPassword },   # deliberately weak, passed at runtime
    @{ Name = "emma.wright"; Group = "Finance";  Password = (New-StrongPassword) }
)

foreach ($u in $users) {
    New-ADUser -Name $u.Name -SamAccountName $u.Name `
        -AccountPassword (ConvertTo-SecureString $u.Password -AsPlainText -Force) `
        -Enabled $true -Path $ouPath -ChangePasswordAtLogon $false -PasswordNeverExpires $true
    Add-ADGroupMember -Identity $u.Group -Members $u.Name
}

# Honey account
New-ADUser -Name "svc_backup" -SamAccountName "svc_backup" `
    -AccountPassword (ConvertTo-SecureString (New-StrongPassword) -AsPlainText -Force) `
    -Enabled $true -Path $ouPath -PasswordNeverExpires $true `
    -Description "Legacy backup service account"

Write-Host "Lab users created in $ouPath"
