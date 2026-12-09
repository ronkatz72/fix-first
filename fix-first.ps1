<#
.SYNOPSIS
    Runs fix-first with today's CISA KEV catalog and EPSS scores.

.DESCRIPTION
    .\fix-first.ps1 semgrep.sarif trivy.sarif

    Downloads the two data files into a cache directory once a day, then runs the jar with
    --kev and --epss pointing at them. Every argument is passed on unchanged, so all of
    fix-first's own options work as usual. If you pass --kev or --epss yourself, the script
    does not add its own.

    The data is never read from the current directory: in CI that is usually the repository
    being scanned, and files there should not be able to change the ranking.

    Environment:
      FIX_FIRST_JAR      path to the jar      (default: target\fix-first.jar next to this script)
      FIX_FIRST_CACHE    data file directory  (default: %LOCALAPPDATA%\fix-first on Windows,
                         else $XDG_CACHE_HOME/fix-first or ~/.cache/fix-first, as in fix-first.sh)
      FIX_FIRST_OFFLINE  set to 1 to never download; cached files are used if present
      FIX_FIRST_KEV_URL, FIX_FIRST_EPSS_URL
                         HTTPS mirrors of the data files, for networks that cannot reach the sources

    Works in Windows PowerShell 5.1 and PowerShell 7 on Windows, Linux and macOS.
#>

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$KevUrl = if ($env:FIX_FIRST_KEV_URL) { $env:FIX_FIRST_KEV_URL } else { 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json' }
$EpssUrl = if ($env:FIX_FIRST_EPSS_URL) { $env:FIX_FIRST_EPSS_URL } else { 'https://epss.empiricalsecurity.com/epss_scores-current.csv.gz' }
$MaxAge = New-TimeSpan -Hours 24
# Same limit as the tool applies when it reads a KEV file. The real files are a few MB.
$MaxDownloadBytes = 50MB

$Jar = if ($env:FIX_FIRST_JAR) { $env:FIX_FIRST_JAR } else { Join-Path $PSScriptRoot (Join-Path 'target' 'fix-first.jar') }
$Cache = if ($env:FIX_FIRST_CACHE) { $env:FIX_FIRST_CACHE }
         elseif ($env:LOCALAPPDATA) { Join-Path $env:LOCALAPPDATA 'fix-first' }
         elseif ($env:XDG_CACHE_HOME) { Join-Path $env:XDG_CACHE_HOME 'fix-first' }
         else { Join-Path $HOME (Join-Path '.cache' 'fix-first') }

function Write-Note([string] $Message) {
    [Console]::Error.WriteLine("fix-first.ps1: $Message")
}

function Stop-WithError([string] $Message) {
    Write-Note $Message
    exit 3
}

if (-not (Get-Command java -ErrorAction SilentlyContinue)) {
    Stop-WithError 'java not found; fix-first needs Java 21 or later'
}
if (-not (Test-Path -LiteralPath $Jar -PathType Leaf)) {
    Stop-WithError "jar not found at $Jar; build it with 'mvnw.cmd package' or set FIX_FIRST_JAR"
}

# Did the caller already choose a KEV or EPSS file? Only options before "--" count, and
# --epss-threshold is a different option.
$UserKev = $false
$UserEpss = $false
foreach ($arg in $args) {
    if ($arg -eq '--') { break }
    if ($arg -eq '--kev' -or $arg -like '--kev=*') { $UserKev = $true }
    if ($arg -eq '--epss' -or $arg -like '--epss=*') { $UserEpss = $true }
}

function Test-Fresh([string] $File) {
    (Test-Path -LiteralPath $File -PathType Leaf) -and
        ((Get-Date) - (Get-Item -LiteralPath $File).LastWriteTime -lt $MaxAge)
}

# Downloads over HTTPS only, size and time limited, to a temporary file first so an
# interrupted download never replaces a good cached copy. The temporary file is in the same
# directory, so Move-Item is a rename on every platform. Neither curl (no --remote-time) nor
# Invoke-WebRequest copies the server's date onto the file, so LastWriteTime is the download
# time, which is what the daily freshness check needs.
function Get-DataFile([string] $Url, [string] $Target) {
    if (-not $Url.StartsWith('https://', [StringComparison]::OrdinalIgnoreCase)) {
        Write-Note "refusing to download from a non-HTTPS URL: $Url"
        return $false
    }
    $tmp = "$Target.$([Guid]::NewGuid().ToString('N')).tmp"
    try {
        # curl enforces the size limit while downloading. Prefer it where it exists
        # (Windows 10 and later ship curl.exe; "curl" alone is an alias in Windows PowerShell).
        $curl = Get-Command -Name 'curl.exe', 'curl' -CommandType Application -ErrorAction SilentlyContinue |
            Select-Object -First 1
        if ($curl) {
            & $curl.Source --silent --show-error --fail --location `
                --proto '=https' --proto-redir '=https' --tlsv1.2 `
                --max-time 120 --max-filesize $MaxDownloadBytes `
                --output $tmp $Url
            if ($LASTEXITCODE -ne 0) { return $false }
        } else {
            $params = @{ Uri = $Url; OutFile = $tmp; TimeoutSec = 120; MaximumRedirection = 5 }
            if ($PSVersionTable.PSVersion.Major -lt 6) { $params.UseBasicParsing = $true }
            Invoke-WebRequest @params
            if ((Get-Item -LiteralPath $tmp).Length -gt $MaxDownloadBytes) {
                Write-Note "download from $Url is larger than $MaxDownloadBytes bytes"
                return $false
            }
        }
        Move-Item -LiteralPath $tmp -Destination $Target -Force
        return $true
    } catch {
        Write-Note $_.Exception.Message
        return $false
    } finally {
        if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force }
    }
}

# Makes the file current, or explains what will be used instead. Returns $false when no
# file is available at all.
function Confirm-DataFile([string] $Name, [string] $Url, [string] $File) {
    if (Test-Fresh $File) { return $true }
    $hasCopy = Test-Path -LiteralPath $File -PathType Leaf
    if ($env:FIX_FIRST_OFFLINE -eq '1') {
        if ($hasCopy) {
            Write-Note "offline: using cached $Name data older than a day ($File)"
            return $true
        }
        Write-Note "offline and no cached $Name data; ranking without it"
        return $false
    }
    if (Get-DataFile $Url $File) { return $true }
    if ($hasCopy) {
        Write-Note "could not download $Name data; using the cached copy older than a day ($File)"
        return $true
    }
    Stop-WithError "could not download $Name data from $Url and there is no cached copy. Set FIX_FIRST_OFFLINE=1 to rank without it."
}

New-Item -ItemType Directory -Force -Path $Cache | Out-Null
$KevFile = Join-Path $Cache 'kev.json'
$EpssFile = Join-Path $Cache 'epss.csv.gz'

$IntelArgs = @()
if (-not $UserKev -and (Confirm-DataFile 'CISA KEV' $KevUrl $KevFile)) {
    $IntelArgs += @('--kev', $KevFile)
}
if (-not $UserEpss -and (Confirm-DataFile 'EPSS' $EpssUrl $EpssFile)) {
    $IntelArgs += @('--epss', $EpssFile)
}

& java -jar $Jar @IntelArgs @args
exit $LASTEXITCODE
