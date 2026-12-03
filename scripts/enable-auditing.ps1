<#
  enable-auditing.ps1
  Turns on success and failure auditing for logon events so that failed
  authentications are written as Event 4625 and shipped to Wazuh by the agent.
  This auditing is OFF by default, so without it the attacks produce no events.

  Run in an elevated PowerShell session on DC01 and on CLIENT01.
#>

auditpol /set /subcategory:"Logon" /success:enable /failure:enable
auditpol /set /subcategory:"Credential Validation" /success:enable /failure:enable

# Confirm both now report "Success and Failure"
auditpol /get /subcategory:"Logon","Credential Validation"
