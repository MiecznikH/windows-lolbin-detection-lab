<#
.SYNOPSIS
    Detects Living-off-the-Land Binary (LOLBin) abuse in Sysmon process creation telemetry.

.DESCRIPTION
    Reads Sysmon Event ID 1 (Process Creation) records from the local event log, parses the
    event XML, and raises an alert when a known LOLBin is used to retrieve a remote file from
    an interactive shell.

    The parent process condition is what keeps this usable. Every binary in the list below has
    a legitimate purpose and runs constantly on a healthy endpoint, so matching on the image
    name alone produces noise. What is unusual is a signed download-capable utility being
    launched by cmd.exe or powershell.exe with a URL on the command line — that combination is
    typical of the retrieval stage of a compromise and rare in normal use.

.NOTES
    Requires Sysmon installed and a session able to read the Sysmon operational log
    (run as Administrator, or add the account to Event Log Readers).

.EXAMPLE
    .\lolbin_detection.ps1
    .\lolbin_detection.ps1 -MaxEvents 2000 -LogPath C:\Temp\lolbin_alerts.log
#>

[CmdletBinding()]
param(
    # How many of the most recent process creation events to examine.
    [int]$MaxEvents = 1000,

    # Where alerts are appended. Each run adds to this file rather than replacing it.
    [string]$LogPath = ".\lolbin_alerts.log",

    # Only consider events newer than this. Omit to scan everything available.
    [datetime]$Since
)

$SysmonLog = "Microsoft-Windows-Sysmon/Operational"

# Binaries that are signed by Microsoft, present by default, and able to fetch a remote file.
$LolBins = @(
    "curl.exe",
    "certutil.exe",
    "bitsadmin.exe",
    "mshta.exe",
    "regsvr32.exe",
    "msiexec.exe"
)

# Command-line substrings indicating an external resource is being retrieved.
$DownloadIndicators = @(
    "http://",
    "https://",
    "ftp://",
    "urlcache",
    "/transfer",
    "DownloadString",
    "DownloadFile"
)

# Parents that mean a human (or a script acting like one) launched this interactively.
# Office applications are included because a document spawning a downloader is a classic
# macro-delivery pattern, not ordinary use.
$InteractiveParents = @(
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "winword.exe",
    "excel.exe",
    "outlook.exe"
)

function Get-SysmonProcessEvents {
    param([int]$Max, [datetime]$From)

    $filter = @{ LogName = $SysmonLog; Id = 1 }
    if ($PSBoundParameters.ContainsKey('From') -and $From) { $filter['StartTime'] = $From }

    try {
        Get-WinEvent -FilterHashtable $filter -MaxEvents $Max -ErrorAction Stop
    }
    catch [System.Diagnostics.Eventing.Reader.EventLogNotFoundException] {
        Write-Error "Sysmon log '$SysmonLog' not found. Is Sysmon installed?"
        exit 1
    }
    catch [UnauthorizedAccessException] {
        Write-Error "Access denied reading the Sysmon log. Run this session as Administrator."
        exit 1
    }
    catch {
        # Get-WinEvent throws when the filter matches nothing; that is not a failure.
        if ($_.Exception.Message -match "No events were found") {
            Write-Verbose "No process creation events matched the filter."
            return @()
        }
        throw
    }
}

function ConvertTo-EventData {
    <#
        Sysmon stores its fields as named <Data Name="..."> elements rather than as properties,
        so the event XML is flattened into a hashtable for straightforward lookup.
    #>
    param([System.Diagnostics.Eventing.Reader.EventRecord]$Event)

    $xml = [xml]$Event.ToXml()
    $data = @{}
    foreach ($node in $xml.Event.EventData.Data) {
        $data[$node.Name] = $node.'#text'
    }
    return $data
}

function Test-LolBinDownload {
    param([hashtable]$Data)

    $image       = $Data['Image']
    $parentImage = $Data['ParentImage']
    $commandLine = $Data['CommandLine']

    if ([string]::IsNullOrWhiteSpace($image) -or [string]::IsNullOrWhiteSpace($commandLine)) {
        return $false
    }

    $imageName  = Split-Path $image -Leaf
    $parentName = if ($parentImage) { Split-Path $parentImage -Leaf } else { "" }

    # All three conditions must hold. Dropping any one of them makes the rule unusable:
    # without the parent check, developer tooling floods the results; without the download
    # indicator, every ordinary invocation matches.
    $isLolBin      = $LolBins -contains $imageName
    $isDownload    = $DownloadIndicators | Where-Object { $commandLine -like "*$_*" }
    $isInteractive = $InteractiveParents -contains $parentName

    return ($isLolBin -and $isDownload -and $isInteractive)
}

function Write-Alert {
    param([hashtable]$Data, [datetime]$TimeCreated, [string]$Path)

    $timestamp = $TimeCreated.ToString("yyyy-MM-dd HH:mm:ss")
    $line = "$timestamp ALERT: Suspicious LOLBin download detected" +
            " | Process: $($Data['Image'])" +
            " | Parent: $($Data['ParentImage'])" +
            " | CommandLine: $($Data['CommandLine'])"

    Write-Host $line -ForegroundColor Red

    # Context kept in the log but not on screen, so the console stays scannable while the
    # written record has what an analyst needs to decide whether to escalate.
    $detail = "    User: $($Data['User']) | IntegrityLevel: $($Data['IntegrityLevel'])" +
              " | ProcessId: $($Data['ProcessId']) | Hashes: $($Data['Hashes'])"

    try {
        Add-Content -Path $Path -Value $line   -ErrorAction Stop
        Add-Content -Path $Path -Value $detail -ErrorAction Stop
    }
    catch {
        Write-Warning "Could not write to '$Path': $($_.Exception.Message)"
    }
}

# --- main ---

Write-Host "Reading Sysmon process creation events (max $MaxEvents)..." -ForegroundColor Cyan

$events = if ($PSBoundParameters.ContainsKey('Since')) {
    Get-SysmonProcessEvents -Max $MaxEvents -From $Since
} else {
    Get-SysmonProcessEvents -Max $MaxEvents
}

$alertCount = 0

foreach ($event in $events) {
    $data = ConvertTo-EventData -Event $event
    if (Test-LolBinDownload -Data $data) {
        Write-Alert -Data $data -TimeCreated $event.TimeCreated -Path $LogPath
        $alertCount++
    }
}

Write-Host ""
Write-Host "Examined $($events.Count) events. Alerts raised: $alertCount" -ForegroundColor Cyan
if ($alertCount -gt 0) {
    Write-Host "Alerts appended to: $LogPath" -ForegroundColor Cyan
}
