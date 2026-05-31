# Run PowerShell as Administrator (Security log access usually requires elevation)

param(
    [string]$OutDir = (Join-Path ([Environment]::GetFolderPath('UserProfile')) "logs"),
    [int]$RefreshSeconds = 5,
    [int]$LookbackMinutes = 60,
    [int]$MaxEvents = 5000,
    [string[]]$LogNames = @("Security", "System", "Application")
)

$OutFile = Join-Path $OutDir "security.log"
$TempFile = Join-Path $OutDir "security.log.tmp"

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

Write-Host "Refreshing $OutFile every $RefreshSeconds seconds. Press Ctrl+C to stop." -ForegroundColor Cyan

function Get-EventsForLog {
    param(
        [string]$LogName,
        [datetime]$StartTime,
        [int]$Limit
    )

    $events = @()
    try {
        $events = @(Get-WinEvent -FilterHashtable @{
            LogName   = $LogName
            StartTime = $StartTime
        } -ErrorAction Stop |
        Select-Object -First $Limit |
        Sort-Object TimeCreated)
    }
    catch {
        if ($_.Exception.Message -notmatch "No events were found") {
            throw
        }
    }

    if (-not $events -or $events.Count -eq 0) {
        $events = @(Get-WinEvent -LogName $LogName -MaxEvents $Limit -ErrorAction Stop |
        Sort-Object TimeCreated)
    }

    return $events
}

while ($true) {
    try {
        $start = (Get-Date).AddMinutes(-$LookbackMinutes)

        $events = @()
        $selectedLog = $null
        foreach ($logName in $LogNames) {
            try {
                $events = Get-EventsForLog -LogName $logName -StartTime $start -Limit $MaxEvents
                if ($events -and $events.Count -gt 0) {
                    $selectedLog = $logName
                    break
                }
            }
            catch {
                if ($_.Exception.Message -match "unauthorized|access is denied|not have permission|Attempted to perform an unauthorized operation") {
                    Write-Host ("[{0}] No permission for '{1}' log; trying next fallback." -f (Get-Date).ToString("HH:mm:ss"), $logName) -ForegroundColor Yellow
                    continue
                }
                throw
            }
        }

        if (-not $selectedLog) {
            throw "No readable Windows event logs available from: $($LogNames -join ', ')"
        }

        $lines = $events | ForEach-Object {
            $msg = (($_.Message -replace "`r"," " -replace "`n"," ") -replace "\s+"," ").Trim()
            "[{0}] [{1}] [Id:{2}] [{3}] {4}" -f `
                $_.TimeCreated.ToString("s"), `
                $_.LevelDisplayName, `
                $_.Id, `
                $_.ProviderName, `
                $msg
        }

        $lines | Set-Content -Path $TempFile -Encoding UTF8
        Move-Item -Path $TempFile -Destination $OutFile -Force

        Write-Host ("[{0}] Updated: {1} events from '{2}'" -f (Get-Date).ToString("HH:mm:ss"), $events.Count, $selectedLog)
    }
    catch {
        Write-Warning ("[{0}] Refresh failed: {1}" -f (Get-Date).ToString("HH:mm:ss"), $_.Exception.Message)
    }

    Start-Sleep -Seconds $RefreshSeconds
}
