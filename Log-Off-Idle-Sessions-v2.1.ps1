
<#
    Purpose : Log off idle sessions using threshold in config settings
    Author  : Adapted from Dave Haldane
    Date    : Updated on 10 December 2025
#>

# CONFIGURATION
$IdleThresholdMinutes = 180
$Date = Get-Date -Format yyyy-MM-dd
$LogPath = "C:\ConnectedLibraries\Logs\IdleLogs\IdleLogoff-$Date.log"

# Ensure log folder exists
$logFolder = Split-Path $LogPath
if (!(Test-Path $logFolder)) {
    New-Item -Path $logFolder -ItemType Directory -Force | Out-Null
}

# Start log entry
$timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
Add-Content -Path $LogPath -Value "`n[$timestamp] Starting idle user check (Threshold: $IdleThresholdMinutes min)"

# Get session info via quser
$quserOutput = quser 2>$null
if (!$quserOutput) {
    Add-Content -Path $LogPath -Value "→ No user sessions found."
    return
}

# Skip header line
$lines = $quserOutput | Select-Object -Skip 1

foreach ($line in $lines) {
    # Normalize whitespace and tokens
    $norm = ($line -replace '\s{2,}', ' ').Trim()
    $tokens = $norm -split ' '

    if ($tokens.Length -lt 5) {
        Add-Content -Path $LogPath -Value "→ Unrecognized line format: $line"
        continue
    }

    # Username is always the first token; strip any leading '>' (quser marks current session)
    $username = ($tokens[0] -replace '^[>]+', '')

    # Find the first purely numeric token = Session ID (robust across presence/absence of SESSIONNAME)
    $idxIdToken = ($tokens | Where-Object { $_ -match '^\d+$' } | Select-Object -First 1)
    if (-not $idxIdToken) {
        Add-Content -Path $LogPath -Value "→ Could not locate numeric Session ID in: $line"
        continue
    }
    $posId = [array]::IndexOf($tokens, $idxIdToken)
    $sessionId = [int]$tokens[$posId]

    # STATE and IDLE are the next two tokens after ID
    if ($posId + 2 -ge $tokens.Length) {
        Add-Content -Path $LogPath -Value "→ Line missing STATE/IDLE after ID: $line"
        continue
    }
    $state = $tokens[$posId + 1]
    $idleRaw = $tokens[$posId + 2]

    # Convert to integer ID if possible
    if (-not ($sessionId -as [int])) {
        Add-Content -Path $LogPath -Value "→ Skipping line (non-numeric session ID): $line"
        continue
    }
    $sessionId = [int]$sessionId

    # Calculate idle minutes
    $idleMinutes = 0
    $idleRawLower = $idleRaw.ToLower()

    if ($idleRawLower -eq 'none' -or $idleRaw -eq '.') {
        $idleMinutes = 0
    }
    elseif ($idleRaw -match '^(?<days>\d+)\+(?<hours>\d{1,2}):(?<minutes>\d{2})$') {
        $days = [int]$matches['days']
        $hours = [int]$matches['hours']
        $minutes = [int]$matches['minutes']
        $idleMinutes = ($days * 24 * 60) + ($hours * 60) + $minutes
    }
    elseif ($idleRaw -match '^(?<hours>\d{1,2}):(?<minutes>\d{2})$') {
        $hours = [int]$matches['hours']
        $minutes = [int]$matches['minutes']
        $idleMinutes = ($hours * 60) + $minutes
    }
    elseif ($idleRaw -match '^\d+$') {
        $idleMinutes = [int]$idleRaw
    }
    else {
        Add-Content -Path $LogPath -Value "→ $username (Session $sessionId) idle value unrecognized: '$idleRaw' — SKIPPED"
        continue
    }

    # Skip active sessions (only act on disconnected or inactive)
    if ($state -eq 'Active') {
        Add-Content -Path $LogPath -Value "→ $username (Session $sessionId) is Active — SKIPPED"
        continue
    }

    # Log and act
    if ($idleMinutes -ge $IdleThresholdMinutes) {
        try {
            logoff $sessionId
            Add-Content -Path $LogPath -Value "→ $username (Session $sessionId) idle for $idleMinutes min — LOGGED OFF"
        }
        catch {
            Add-Content -Path $LogPath -Value "→ $username (Session $sessionId) idle for $idleMinutes min — LOGOFF FAILED: $($_.Exception.Message)"
        }
    }
    else {
        Add-Content -Path $LogPath -Value "→ $username (Session $sessionId) idle for $idleMinutes min — BELOW THRESHOLD"
    }
}
