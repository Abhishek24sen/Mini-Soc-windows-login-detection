param([int]$DaysBack = 7)

$ErrorActionPreference = "Stop"
$ProjectRoot = Split-Path -Parent $PSScriptRoot
$LogsFolder = Join-Path $ProjectRoot "logs"
$OutputFile = Join-Path $LogsFolder "security_events.csv"
$StartTime = (Get-Date).AddDays(-$DaysBack)
$EventIds = @(4624, 4625, 4740, 4634)

New-Item -ItemType Directory -Force -Path $LogsFolder | Out-Null

try {
    Write-Host "Reading Windows Security events since $StartTime ..."
    $Events = @(Get-WinEvent -FilterHashtable @{
        LogName = "Security"
        Id = $EventIds
        StartTime = $StartTime
    } -ErrorAction Stop)

    $Events |
        Select-Object `
            @{Name="TimeCreated"; Expression={$_.TimeCreated.ToString("o")}},
            @{Name="Id"; Expression={$_.Id}},
            @{Name="MachineName"; Expression={$_.MachineName}},
            @{Name="Message"; Expression={$_.Message}} |
        Export-Csv -Path $OutputFile -NoTypeInformation -Encoding UTF8

    Write-Host "Export complete: $OutputFile"
    Write-Host "Events exported: $($Events.Count)"
}
catch {
    Write-Error ("Could not read/export Security events. Run PowerShell as Administrator if needed. Details: " + $_.Exception.Message)
    exit 1
}
