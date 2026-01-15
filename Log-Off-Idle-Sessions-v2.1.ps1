
<#
    Purpose : Log off idle sessions using threshold in config settings
    Policy  : Do NOT log off Active users; only act on non-active (e.g., Disc/Idle)
    Author  : Adapted from Dave Haldane
    Date    : 15 January 2026 (v2.2)
#>
<#
    Version v2.2
    Dedup script added to avoid multiple runs close together triggered upon Lock and Unlock in Task Scheduler
#>

# CONFIGURATION
$IdleThresholdMinutes = 180
$Date = Get-Date -Format yyyy-MM-dd
$LogPath = "C:\ConnectedLibraries\Logs\IdleLogs\IdleLogoff-$Date.log"

# Dedup + state
$StatePath  = Join-Path $env:ProgramData 'ConnectedLibraries\IdleLogoff\state.json'
$DedupWindowSeconds = 120                        # Suppress duplicate runs within this window

# Ensure log folder exists
$logFolder = Split-Path $LogPath
if (!(Test-Path $logFolder)) {
    New-Item -Path $logFolder -ItemType Directory -Force | Out-Null
}

# Ensure state directory exists (before any read/write)
$stateDir = Split-Path $StatePath
if (!(Test-Path $stateDir)) {
    New-Item -ItemType Directory -Force -Path $stateDir | Out-Null
}

# Load state (hashtable style)
$state = @{}   # hashtable
if (Test-Path $StatePath) {
    try {
        $raw = Get-Content -Raw -Path $StatePath
        if ($raw) {
            $tmp = $raw | ConvertFrom-Json
            # Convert PSCustomObject to hashtable so we can use indexer syntax everywhere
            if ($tmp -isnot [hashtable]) {
                $state = @{}
                foreach ($p in $tmp.PSObject.Properties) { $state[$p.Name] = $p.Value }
            } else {
                $state = $tmp
            }
        }
    } catch {
        Add-Content -Path $LogPath -Value ("[{0}] [WARN] State file unreadable; starting fresh. {1}" -f (Get-Date -Format "yyyy-MM-dd HH:mm:ss.fff"), $_.Exception.Message)
        $state = @{}
    }
}

# Ensure container for non-active trackers
if (-not $state.ContainsKey('NonActive')) { $state['NonActive'] = @{} }

# --- Dedup check ---
$nowUtc = [DateTime]::UtcNow
if ($state.ContainsKey('LastRunUtc')) {
    $last = [datetime]$state['LastRunUtc']
    if ($nowUtc - $last -lt [TimeSpan]::FromSeconds($DedupWindowSeconds)) {
        $timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
        Add-Content -Path $LogPath -Value ("`n[{0}] Skipped due to dedup window ({1}s). LastRunUtc={2}" -f $timestamp, $DedupWindowSeconds, $last.ToString("o"))
        return
    }
}
# Record this run's timestamp (persist at end)
$state['LastRunUtc'] = $nowUtc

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
