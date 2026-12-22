#requires -Version 5.1

[CmdletBinding()]
param(
    [string]$OutputDirectory,
    [ValidateRange(1, 365)]
    [int]$EventDays = 14,
    [string]$OsqueryPath = 'C:\Program Files\Perimeter 81\bin\osqueryi.exe'
)

$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'

# This collector requires elevation. Fail early with a clear message instead of
# allowing individual security/network collection commands to fail later.
try {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    $isAdmin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}
catch {
    $isAdmin = $false
}

if (-not $isAdmin) {
    Write-Host
    Write-Host ('=' * 78) -ForegroundColor Red
    Write-Host '  ERROR: THIS POWERSHELL SESSION IS NOT RUNNING AS ADMINISTRATOR' -ForegroundColor Red
    Write-Host ('=' * 78) -ForegroundColor Red
    Write-Host
    Write-Host 'This diagnostic collector requires Administrator privileges.' -ForegroundColor Yellow
    Write-Host 'Close this session, open PowerShell with "Run as administrator",' -ForegroundColor Yellow
    Write-Host 'and run the same command again.' -ForegroundColor Yellow
    Write-Host

    # IMPORTANT: do not use Exit here. This script is commonly launched through
    # Invoke-Expression (iex); Exit would terminate the caller's PowerShell host and
    # can make this message disappear before the user has a chance to read it.
    return
}

function Get-DownloadsFolder {
    try {
        $shellFoldersPath = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders'
        $downloadsId = '{374DE290-123F-4565-9164-39C4925E467B}'
        $path = (Get-ItemProperty -Path $shellFoldersPath -Name $downloadsId -ErrorAction Stop).$downloadsId
        return [Environment]::ExpandEnvironmentVariables($path)
    }
    catch {
        return (Join-Path $env:USERPROFILE 'Downloads')
    }
}

if ([string]::IsNullOrWhiteSpace($OutputDirectory)) {
    # Use the same directory as the Check Point Harmony SASE Log Collector.
    $OutputDirectory = 'C:\Users\Public\Harmony SASE Logfiles'
}

try {
    $OutputDirectory = (New-Item -ItemType Directory -Path $OutputDirectory -Force -ErrorAction Stop).FullName
}
catch {
    Write-Error "Unable to create the report directory: $($_.Exception.Message)"
    exit 1
}

$timestamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$safeComputerName = ($env:COMPUTERNAME -replace '[^A-Za-z0-9_.-]', '_')
$reportName = "Windows-Security-Report-${safeComputerName}-${timestamp}.txt"
$report = New-Object System.Collections.Generic.List[string]
$collectionStep = 0
$totalCollectionSteps = 14

function Add-Line {
    param([AllowEmptyString()][string]$Text = '')
    $script:report.Add($Text)
}

function Add-Section {
    param([Parameter(Mandatory)][string]$Title)
    Add-Line
    Add-Line ('=' * 80)
    Add-Line $Title
    Add-Line ('=' * 80)
}

function Add-CommandResult {
    param(
        [Parameter(Mandatory)][string]$Title,
        [Parameter(Mandatory)][scriptblock]$Command
    )

    $script:collectionStep++
    $stepNumber = $script:collectionStep
    $stopwatch = [System.Diagnostics.Stopwatch]::StartNew()

    Write-Host ("[{0}/{1}] {2} ..." -f $stepNumber, $script:totalCollectionSteps, $Title) -ForegroundColor Cyan

    Add-Section $Title
    try {
        $result = & $Command 2>&1
        if ($null -eq $result -or @($result).Count -eq 0) {
            Add-Line '[No data found]'
        }
        else {
            Add-Line (($result | Out-String -Width 300).TrimEnd())
        }
    }
    catch {
        Add-Line ("ERROR: {0}" -f $_.Exception.Message)
    }
    finally {
        $stopwatch.Stop()
        Write-Host ("      Completed in {0:N1} seconds" -f $stopwatch.Elapsed.TotalSeconds) -ForegroundColor DarkGray
    }
}

Add-Line 'WINDOWS SECURITY DIAGNOSTIC REPORT'
Add-Line ("Created:                  {0}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss K'))
Add-Line ("Computer:                 {0}" -f $env:COMPUTERNAME)
Add-Line ("User:                     {0}\{1}" -f $env:USERDOMAIN, $env:USERNAME)
Add-Line ("PowerShell:               {0}" -f $PSVersionTable.PSVersion)
Add-Line ("Running as administrator: {0}" -f $isAdmin)
Add-Line 'Collection mode: read-only; this script does not change security settings.'

Write-Host
Write-Host 'Windows Security Diagnostic Collector' -ForegroundColor Green
Write-Host ("Computer: {0}    User: {1}\{2}" -f $env:COMPUTERNAME, $env:USERDOMAIN, $env:USERNAME)
Write-Host ("Collecting {0} diagnostic sections. Please wait..." -f $totalCollectionSteps)
Write-Host

Add-CommandResult 'HARMONY SASE CLIENT VERSION' {
    $agentNamePattern = '(?:Check\s*Point|Harmony)[\s_-]+SASE|Perimeter[\s_-]*81'
    $uninstallPaths = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
        'HKCU:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
    )

    $installedAgents = @(Get-ItemProperty -Path $uninstallPaths -ErrorAction SilentlyContinue |
        Where-Object { $_.DisplayName -match $agentNamePattern })
    if ($installedAgents) {
        'Source: Windows uninstall registry'
        $installedAgents |
            Select-Object DisplayName, DisplayVersion, Publisher, InstallDate, InstallLocation |
            Format-List
    }

    if (-not ($installedAgents | Where-Object { $_.DisplayVersion })) {
        $programDirectories = @($env:ProgramW6432, $env:ProgramFiles, ${env:ProgramFiles(x86)}) |
            Where-Object { $_ } | Select-Object -Unique
        $relativePaths = @(
            'Harmony SASE\Harmony SASE.exe'
            'Check Point SASE\CheckPointSASE.exe'
            'Check Point SASE\Check Point SASE.exe'
            'Check Point\SASE\Check Point SASE.exe'
            'Perimeter 81\Perimeter81.exe'
            'Perimeter 81\Perimeter 81.exe'
        )
        $executables = @(foreach ($directory in $programDirectories) {
            foreach ($relativePath in $relativePaths) {
                $path = Join-Path $directory $relativePath
                if (Test-Path -LiteralPath $path -PathType Leaf) {
                    $item = Get-Item -LiteralPath $path -ErrorAction Stop
                    [PSCustomObject]@{
                        Path           = $item.FullName
                        ProductName    = $item.VersionInfo.ProductName
                        ProductVersion = $item.VersionInfo.ProductVersion
                        FileVersion    = $item.VersionInfo.FileVersion
                    }
                }
            }
        })

        if ($executables) {
            'Source: agent executable version metadata'
            $executables | Format-List
        }
        else {
            '[Agent version unavailable from the uninstall registry or checked executable paths]'
        }
    }
}

Add-CommandResult 'WINDOWS INFORMATION' {
    Get-CimInstance Win32_OperatingSystem -ErrorAction Stop |
        Select-Object Caption, Version, BuildNumber, OSArchitecture, LastBootUpTime

    Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction Stop |
        Select-Object DisplayVersion, CurrentBuildNumber, UBR
}

Add-CommandResult 'HARMONY SASE EU TCP CONNECTIVITY' {
    # EU and shared hosts from Check Point's agent connectivity guide.
    # The additional SDP 5050 probe is retained for comparison with earlier reports.
    $endpoints = @(
        @{ HostName = 'api.eu.sase.checkpoint.com'; Port = 443 }
        @{ HostName = 'sdp.eu.sase.checkpoint.com'; Port = 5050 }
        @{ HostName = 'sdp.eu.sase.checkpoint.com'; Port = 443 }
        @{ HostName = 'sdpv2-agent-ws.eu.sase.checkpoint.com'; Port = 443 }
        @{ HostName = 'yarkon-events.eu.sase.checkpoint.com'; Port = 443 }
        @{ HostName = 'auth.eu.sase.checkpoint.com'; Port = 443 }
        @{ HostName = 'static.eu.sase.checkpoint.com'; Port = 443 }
        @{ HostName = 'cp-external.eu.sase.checkpoint.com'; Port = 443 }
        @{ HostName = 'yarkon-443.eu.sase.checkpoint.com'; Port = 443 }
        @{ HostName = 'yarkon.eu.sase.checkpoint.com'; Port = 50051 }
        @{ HostName = 'swg-pu-lb-production.safersoftware.net'; Port = 50051 }
        @{ HostName = 'cdn.auth0.com'; Port = 443 }
        @{ HostName = 'upgrade.bitdefender.com'; Port = 443 }
        @{ HostName = 'p81-assets.perimeter81.com'; Port = 443 }
        @{ HostName = 'fonts.googleapis.com'; Port = 443 }
        @{ HostName = 'url-rep.kube1.iaas.checkpoint.com'; Port = 443 }
        @{ HostName = 'cws.checkpoint.com'; Port = 443 }
        @{ HostName = 'web-rep.iaas.checkpoint.com'; Port = 443 }
        @{ HostName = 'te.checkpoint.com'; Port = 443 }
        @{ HostName = 'url-rep.iaas.checkpoint.com'; Port = 443 }
        @{ HostName = 'www.w3.org'; Port = 443 }
        @{ HostName = 'c2pa.org'; Port = 443 }
        @{ HostName = 'cloudinfra-gw.portal.checkpoint.com'; Port = 443 }
    )

    'Source: Check Point SASE connectivity and firewall guides, plus the SDP 5050 comparison.'
    'Scope: Direct TCP connections to fixed hosts. Tenant-specific hosts, wildcards, TLS and HTTP are outside this test.'
    $timeoutMs = 8000
    $timer = [System.Diagnostics.Stopwatch]::StartNew()
    $probes = foreach ($endpoint in $endpoints) {
        $probe = @{
            Client = $null
            Task   = $null
            Result = [PSCustomObject]@{
                ComputerName     = $endpoint.HostName
                RemotePort       = $endpoint.Port
                RemoteAddress    = $null
                TcpTestSucceeded = $false
                Details          = $null
            }
        }
        try {
            if ([System.Net.Sockets.Socket]::OSSupportsIPv6) {
                $probe.Client = [System.Net.Sockets.TcpClient]::new([System.Net.Sockets.AddressFamily]::InterNetworkV6)
                $probe.Client.Client.DualMode = $true
            }
            else {
                $probe.Client = [System.Net.Sockets.TcpClient]::new()
            }
            $probe.Task = $probe.Client.ConnectAsync([string]$endpoint.HostName, [int]$endpoint.Port)
        }
        catch {
            $probe.Result.Details = $_.Exception.GetBaseException().Message
        }
        $probe
    }

    $tcpChecks = foreach ($probe in $probes) {
        try {
            if ($null -ne $probe.Task) {
                $remainingMs = [int][Math]::Max(0, $timeoutMs - $timer.ElapsedMilliseconds)
                if ($probe.Task.Wait($remainingMs)) {
                    $remoteAddress = $probe.Client.Client.RemoteEndPoint.Address
                    if ($remoteAddress.IsIPv4MappedToIPv6) {
                        $remoteAddress = $remoteAddress.MapToIPv4()
                    }
                    $probe.Result.RemoteAddress = $remoteAddress.ToString()
                    $probe.Result.TcpTestSucceeded = $true
                }
                else {
                    $probe.Result.Details = "DNS lookup or TCP connect timed out within the ${timeoutMs} ms test window."
                }
            }
        }
        catch {
            $probe.Result.Details = $_.Exception.GetBaseException().Message
        }
        finally {
            if ($null -ne $probe.Client) {
                $probe.Client.Dispose()
            }
        }
        $probe.Result
    }

    $passed = @($tcpChecks | Where-Object { $_.TcpTestSucceeded }).Count
    "Direct TCP succeeded for $passed of $($endpoints.Count) host and port pairs."
    $tcpChecks | Format-List
}

Add-CommandResult 'WINDOWS SECURITY CENTER HEALTH AND OSQUERY' {
    if (-not $PSBoundParameters.ContainsKey('OsqueryPath') -and -not (Test-Path -LiteralPath $OsqueryPath -PathType Leaf)) {
        $candidate = 'C:\Program Files\Check Point SASE\bin\osqueryi.exe'
        if (Test-Path -LiteralPath $candidate -PathType Leaf) { $OsqueryPath = $candidate }
    }
    if ($OsqueryPath -and (Test-Path -LiteralPath $OsqueryPath -PathType Leaf)) {
        try {
            $osqueryExecutable = Get-Item -LiteralPath $OsqueryPath -ErrorAction Stop
            if ($osqueryExecutable.Extension -ne '.exe') {
                throw 'OsqueryPath must point to an executable file.'
            }

            $queries = @(
                'SELECT * FROM windows_security_center;'
                'SELECT * FROM windows_security_products;'
            )
            foreach ($query in $queries) {
                $output = & $osqueryExecutable.FullName -json $query 2>&1
                if ($LASTEXITCODE -ne 0) {
                    throw ("osquery exit code {0}: {1}" -f $LASTEXITCODE, ($output -join ' '))
                }
                "Source: $($osqueryExecutable.FullName)"
                $query
                $output
            }
            return
        }
        catch {
            "Osquery failed: $($_.Exception.Message)"
        }
    }
    else {
        "[Osquery skipped: osqueryi.exe was not found at $OsqueryPath]"
    }

    'Source: Windows Security Center API (WscGetSecurityProviderHealth)'
    'See ANTIVIRUS PRODUCTS REGISTERED WITH WINDOWS SECURITY CENTER for per-product antivirus data.'
    if (-not ('SaseDiagnostics.WindowsSecurityCenter' -as [type])) {
        Add-Type -ErrorAction Stop -TypeDefinition @'
using System.Runtime.InteropServices;

namespace SaseDiagnostics
{
    public static class WindowsSecurityCenter
    {
        [DllImport("wscapi.dll", ExactSpelling = true)]
        public static extern int WscGetSecurityProviderHealth(uint provider, out int health);
    }
}
'@
    }

    $providers = [ordered]@{
        Firewall         = 0x01
        AutomaticUpdates = 0x02
        Antivirus        = 0x04
        InternetSettings = 0x10
        UAC              = 0x20
        SecurityCenter   = 0x40
    }
    $states = @{ 0 = 'Good'; 1 = 'Not monitored'; 2 = 'Poor'; 3 = 'Snoozed' }
    $healthRows = foreach ($provider in $providers.GetEnumerator()) {
        $health = 0
        $result = [SaseDiagnostics.WindowsSecurityCenter]::WscGetSecurityProviderHealth(
            [uint32]$provider.Value, [ref]$health
        )
        $state = switch ($result) {
            0 {
                if ($states.ContainsKey($health)) { $states[$health] }
                else { "Unknown ($health)" }
            }
            1 { 'Poor (Security Center service unavailable)' }
            default { 'Unavailable' }
        }
        [PSCustomObject]@{
            Provider = $provider.Key
            Health   = $state
            HResult  = '0x{0:X8}' -f $result
        }
    }
    $healthRows | Format-Table -AutoSize
}

Add-CommandResult 'ANTIVIRUS PRODUCTS REGISTERED WITH WINDOWS SECURITY CENTER' {
    Get-CimInstance -Namespace 'root\SecurityCenter2' -ClassName 'AntiVirusProduct' -ErrorAction Stop |
        Select-Object displayName, productState, pathToSignedProductExe, pathToSignedReportingExe
}

Add-CommandResult 'SECURITY CENTER ANTIVIRUS STATE (DECODED)' {
    Get-CimInstance -Namespace 'root\SecurityCenter2' -ClassName 'AntiVirusProduct' -ErrorAction Stop |
        ForEach-Object {
            $hex = '{0:x6}' -f $_.productState
            [PSCustomObject]@{
                Product             = $_.displayName
                RealTimeOn          = ($hex.Substring(2, 2) -in '10', '11')
                DefinitionsUpToDate = ($hex.Substring(4, 2) -eq '00')
                RawState            = $hex
            }
        } | Format-Table -AutoSize
}

Add-CommandResult 'SECURITY CENTER ANTIVIRUS PRODUCTS (FULL DATA)' {
    Get-CimInstance -Namespace 'root\SecurityCenter2' -ClassName 'AntiVirusProduct' -ErrorAction Stop |
        Format-List *
}

Add-CommandResult 'MICROSOFT DEFENDER SUMMARY' {
    if (-not (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue)) {
        throw 'The Get-MpComputerStatus command is not available.'
    }

    Get-MpComputerStatus -ErrorAction Stop |
        Select-Object AMRunningMode,
                      AMServiceEnabled,
                      AntivirusEnabled,
                      AntispywareEnabled,
                      RealTimeProtectionEnabled,
                      BehaviorMonitorEnabled,
                      IoavProtectionEnabled,
                      NISEnabled,
                      OnAccessProtectionEnabled,
                      IsTamperProtected,
                      AntivirusSignatureVersion,
                      AntivirusSignatureLastUpdated,
                      AntivirusSignatureAge,
                      AMEngineVersion,
                      AMProductVersion,
                      QuickScanStartTime,
                      QuickScanEndTime,
                      QuickScanAge,
                      FullScanStartTime,
                      FullScanEndTime,
                      FullScanAge |
        Format-List
}

Add-CommandResult 'MICROSOFT DEFENDER (FULL STATUS)' {
    if (-not (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue)) {
        throw 'The Get-MpComputerStatus command is not available.'
    }

    Get-MpComputerStatus -ErrorAction Stop | Format-List *
}

Add-CommandResult 'WINDOWS SECURITY SERVICES' {
    Get-CimInstance Win32_Service -Filter "Name='WinDefend' OR Name='SecurityHealthService' OR Name='wscsvc'" -ErrorAction Stop |
        Select-Object Name, DisplayName, State, StartMode, Status |
        Format-Table -AutoSize
}

Add-CommandResult 'RECENT DEFENDER THREAT DETECTIONS' {
    if (-not (Get-Command Get-MpThreatDetection -ErrorAction SilentlyContinue)) {
        throw 'The Get-MpThreatDetection command is not available.'
    }

    Get-MpThreatDetection -ErrorAction Stop |
        Sort-Object InitialDetectionTime -Descending |
        Select-Object -First 20 InitialDetectionTime,
                                LastThreatStatusChangeTime,
                                ThreatID,
                                ActionSuccess,
                                CurrentThreatExecutionStatusID,
                                Resources |
        Format-List
}

Add-CommandResult "DEFENDER EVENTS FROM THE LAST $EventDays DAYS" {
    $importantIds = 1000, 1001, 1002, 1005, 1116, 1117, 1118, 1119, 2000, 2001, 5000, 5001, 5004, 5007
    Get-WinEvent -FilterHashtable @{
        LogName   = 'Microsoft-Windows-Windows Defender/Operational'
        StartTime = (Get-Date).AddDays(-$EventDays)
        Id        = $importantIds
    } -ErrorAction Stop |
        Sort-Object TimeCreated -Descending |
        Select-Object -First 100 TimeCreated, Id, LevelDisplayName, Message |
        Format-List
}

Add-CommandResult "DEFENDER ERRORS AND WARNINGS FROM THE LAST $EventDays DAYS" {
    Get-WinEvent -FilterHashtable @{
        LogName   = 'Microsoft-Windows-Windows Defender/Operational'
        StartTime = (Get-Date).AddDays(-$EventDays)
        Level     = 2, 3
    } -ErrorAction Stop |
        Sort-Object TimeCreated -Descending |
        Select-Object -First 50 TimeCreated, Id, LevelDisplayName, Message |
        Format-List
}

Add-CommandResult 'SASE 13.4 UPGRADE READINESS (WINDOWS)' {
    'Reference: Check Point Preparing for SASE Agent 13.4 Upgrade, 2026-12-21.'
    'Read-only inventory. Missing new files on older agents is expected; missing exclusions are readiness findings, not proof of blocking.'
    $old = 'C:\Program Files\Perimeter 81'
    $new = 'C:\Program Files\Check Point SASE'
    $profiles = @(Get-CimInstance Win32_UserProfile -ErrorAction SilentlyContinue | Where-Object { -not $_.Special -and $_.LocalPath -and (Test-Path -LiteralPath $_.LocalPath) })
    $folders = @($new, 'C:\ProgramData\CheckPointSASE', 'C:\Windows\System32\config\systemprofile\AppData\Local\CheckPointSASE', 'C:\Windows\Temp\CheckPointSASEDowngrade', 'C:\Windows\Temp\CheckPointSASELegacyState', 'C:\ProgramData\Check Point SASE Logs')
    $folders += @(Join-Path $env:LOCALAPPDATA 'CheckPointSASE')
    $folders += @($profiles | ForEach-Object { Join-Path $_.LocalPath 'AppData\Local\CheckPointSASE' })
    $processes = @('CheckPointSASE.exe','CheckPointSASE.Service.exe','CheckPointSASE.HelperService.exe','CheckPointSASE.VpnHost.exe','CheckPointSASE.Updater.exe','CheckPointSASE.Cli.exe','CheckPointSASE.DumpCreator.exe')
    $legacy = @($old, 'C:\Windows\System32\drivers\Perimeter81netfilter2.sys')
    $pref = $null
    try { $pref = Get-MpPreference -ErrorAction Stop } catch { "Defender exclusions unavailable: $($_.Exception.Message)" }
    function Test-SaseExclusion {
        param([string]$Target, [string[]]$Entries, [switch]$Process)
        foreach ($entry in $Entries) {
            if (-not $entry) { continue }
            $expanded = [Environment]::ExpandEnvironmentVariables($entry).TrimEnd('\')
            if ($Target -ieq $expanded) { return 'Exact' }
            if ($Process -and ([IO.Path]::GetFileName($Target) -ieq $expanded)) { return 'Name only (review scope)' }
            if (-not $Process -and $Target.StartsWith($expanded + '\', [StringComparison]::OrdinalIgnoreCase)) { return 'Parent path (review scope)' }
        }
        return 'Not confirmed (review wildcard, variables and managed policy)'
    }
    '--- Defender folder and legacy driver exclusions ---'
    @($folders + $legacy | Select-Object -Unique | ForEach-Object {
        [pscustomobject]@{ Path = $_; Exists = Test-Path -LiteralPath $_; Exclusion = if ($null -eq $pref) { 'Unknown' } else { Test-SaseExclusion $_ $pref.ExclusionPath } }
    }) | Format-Table -AutoSize
    '--- Defender process exclusions (separate from path exclusions) ---'
    $processes | ForEach-Object {
        $path = Join-Path $new $_
        [pscustomobject]@{ Path = $path; Exists = Test-Path -LiteralPath $path; Exclusion = if ($null -eq $pref) { 'Unknown' } else { Test-SaseExclusion $path $pref.ExclusionProcess -Process } }
    } | Format-Table -AutoSize
    'Other EDR and centrally managed exclusions require administrator verification. Environment variables are expanded in the collector context only.'
    '--- Services and executable paths ---'
    $services = @(Get-CimInstance Win32_Service -ErrorAction Stop | Where-Object { $_.Name -match '^(Perimeter81|CheckPointSASE)\.' })
    $services | Select-Object Name, DisplayName, State, StartMode, PathName | Format-List
    foreach ($role in @('Service','HelperService','VpnHost')) {
        $matches = @($services | Where-Object { $_.Name -in "Perimeter81.$role", "CheckPointSASE.$role" })
        if ($matches | Where-Object State -eq 'Running') { "$role : running (legacy or new)" }
        elseif ($role -eq 'VpnHost') { "$role : not running; may be normal when disconnected" }
        else { "$role : neither service running; investigate" }
    }
    Get-Process -Name 'Perimeter81*','CheckPointSASE*' -ErrorAction SilentlyContinue | Select-Object ProcessName, Id, Path | Format-Table -AutoSize
    '--- Registry and data locations ---'
    $paths = @($old,$new,'HKLM:\SOFTWARE\Perimeter81','HKLM:\SOFTWARE\CheckPointSASE','HKLM:\SOFTWARE\WOW6432Node\Perimeter81','HKLM:\SOFTWARE\WOW6432Node\CheckPointSASE','C:\ProgramData\Perimeter81','C:\ProgramData\Harmony SASE Logs','C:\Windows\System32\config\systemprofile\AppData\Local\Perimeter81') + $folders
    $paths += @($profiles | ForEach-Object { Join-Path $_.LocalPath 'AppData\Local\Perimeter81' })
    $paths | Select-Object -Unique | ForEach-Object { [pscustomobject]@{ Path = $_; Exists = Test-Path -LiteralPath $_ } } | Format-Table -AutoSize
    'Both installation folders and the legacy launcher can remain after upgrade.'
    '--- Root CA inventory ---'
    Get-ChildItem Cert:\LocalMachine\Root, Cert:\CurrentUser\Root -ErrorAction Continue | Where-Object { $_.Subject -match 'Check Point (Harmony )?SASE' -or $_.FriendlyName -match 'Check Point (Harmony )?SASE' } | Select-Object PSParentPath, Subject, FriendlyName, Thumbprint, NotBefore, NotAfter | Format-List
    'Certificate policy and GPO references must be reviewed centrally; local CA presence does not prove policy readiness.'
    '--- Effective firewall application rules ---'
    try {
        Get-NetFirewallApplicationFilter -PolicyStore ActiveStore -ErrorAction Stop | Where-Object { $_.Program -match 'Perimeter\s*81|Check\s*Point\s*SASE' } | ForEach-Object {
            $program = $_.Program
            $_ | Get-NetFirewallRule -ErrorAction Continue | Select-Object DisplayName, Enabled, Direction, Action, PolicyStoreSource, @{Name='Program';Expression={$program}}
        } | Format-Table -AutoSize
    } catch { "Firewall inventory unavailable: $($_.Exception.Message)" }
    'Review legacy path-based allow/block rules; no rules are modified.'
    '--- Unchanged network drivers ---'
    Get-CimInstance Win32_SystemDriver -ErrorAction Continue | Where-Object { $_.Name -match 'Perimeter81netfilter2|tap0901|WireGuard' -or $_.PathName -match 'Perimeter81netfilter2|tap0901|WireGuard' } | Select-Object Name, State, StartMode, PathName | Format-List
    '--- Pending file operations ---'
    $pending = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -ErrorAction Stop
    foreach ($name in @('PendingFileRenameOperations','PendingFileRenameOperations2')) {
        $values = @($pending.$name)
        if ($pending.$name) { "$name : pending"; $values | ForEach-Object { if ($_ -match 'Perimeter\s*81|Check\s*Point\s*SASE|tap0901|WireGuard') { "SASE-related candidate: $_" } else { $_ } } }
        else { "$name : none" }
    }
    '--- Windows Insider configuration (not a compatibility verdict) ---'
    Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\WindowsSelfHost\Applicability','HKLM:\SOFTWARE\Microsoft\WindowsSelfHost\UI\Selection' -ErrorAction SilentlyContinue | Select-Object PSPath, BranchName, Ring, ContentType, UIBranch, UIRing, UIContentType | Format-List
    'Review external monitoring, SIEM paths, GPO registry references and certificate policies for both generations.'
}

Add-Section 'NOTES'
Add-Line 'The decoded productState fields use the same interpretation as the original diagnostic script; RawState is included for verification.'
Add-Line 'If a third-party antivirus is installed, Microsoft Defender may be in passive mode or disabled.'
Add-Line 'An ERROR in one section does not prevent the remaining sections from being collected.'
if (-not $isAdmin) {
    Add-Line 'The script was not run as administrator. Some information or events may be unavailable.'
}

Write-Host
Write-Host '[Report] Saving diagnostics to a temporary folder during Check Point collection...' -ForegroundColor Cyan
try {
    # The vendor collector rotates its log folder into Previous Runs.
    $saseStagingPath = Join-Path ([IO.Path]::GetTempPath()) ('SaseDiagnostics-' + [guid]::NewGuid().ToString('N'))
    $null = New-Item -ItemType Directory -Path $saseStagingPath -ErrorAction Stop
    $saseStagedReportPath = Join-Path $saseStagingPath $reportName
    $saseEdgeCaseFallbackPath = [IO.Path]::ChangeExtension($saseStagedReportPath, 'edge-case-checks.txt')
    $saseVendorConnectivityPath = [IO.Path]::ChangeExtension($saseStagedReportPath, 'checkpoint-connectivity.txt')
    $utf8Bom = New-Object System.Text.UTF8Encoding($true)
    [IO.File]::WriteAllLines($saseStagedReportPath, $report, $utf8Bom)
}
catch {
    Write-Error "Unable to save the report: $($_.Exception.Message)"
    exit 1
}

function Publish-SaseReports {
    param([switch]$KeepStaged)

    try {
        $null = New-Item -ItemType Directory -Path $OutputDirectory -Force -ErrorAction Stop
        foreach ($stagedFile in @($saseStagedReportPath, $saseEdgeCaseFallbackPath, $saseVendorConnectivityPath)) {
            if (Test-Path -LiteralPath $stagedFile -PathType Leaf) {
                $destination = Join-Path $OutputDirectory ([IO.Path]::GetFileName($stagedFile))
                try {
                    if ($KeepStaged) {
                        Copy-Item -LiteralPath $stagedFile -Destination $destination -Force -ErrorAction Stop
                    }
                    else {
                        Move-Item -LiteralPath $stagedFile -Destination $destination -Force -ErrorAction Stop
                    }
                    Microsoft.PowerShell.Utility\Write-Host ("[Report] Saved: {0}" -f $destination) -ForegroundColor Green
                }
                catch {
                    Write-Warning ("Unable to publish the report to {0}. Copy available at {1}. {2}" -f $destination, $stagedFile, $_.Exception.Message)
                }
            }
        }
    }
    catch {
        Write-Warning ("Unable to use the report folder. Reports are available at {0}. {1}" -f $saseStagingPath, $_.Exception.Message)
    }
}

Write-Host
Write-Host '[Log Collector] Downloading Check Point support Log Collector...' -ForegroundColor Yellow
$logCollectorUrl = 'https://supportbucketshare.s3.us-east-1.amazonaws.com/Custom+Scripts/Log+Collector/Log+Collector+PS.ps1'

try {
    $downloadTimer = [System.Diagnostics.Stopwatch]::StartNew()
    $logCollectorScript = (New-Object System.Net.WebClient).DownloadString($logCollectorUrl)
    $downloadTimer.Stop()
    Write-Host ("[Log Collector] Download completed in {0:N1} seconds." -f $downloadTimer.Elapsed.TotalSeconds) -ForegroundColor Green
    # Locate the legacy Test-Port function without relying on adjacent comments.
    $newTestPort = @'
function Test-Port {
    param(
        $RemoteHost,
        $Port
    )

    $TCPClient = $null
    try {
        $TCPClient = [System.Net.Sockets.TcpClient]::new()
        $connectTask = $TCPClient.ConnectAsync($RemoteHost, $Port)

        try {
            $completed = $connectTask.Wait(250)
        }
        catch {
            $reason = $_.Exception.Message
            if ($_.Exception.InnerException) {
                $reason = $_.Exception.InnerException.Message
            }
            return "TCP Port check for $RemoteHost on port $Port failed! Reason: $reason"
        }

        if ($completed -and $TCPClient.Connected) {
            return "TCP Port check for $RemoteHost on port $Port was a success!"
        }

        return "TCP Port check for $RemoteHost on port $Port failed!"
    }
    catch {
        $reason = $_.Exception.Message
        if ($_.Exception.InnerException) {
            $reason = $_.Exception.InnerException.Message
        }
        return "TCP Port check for $RemoteHost on port $Port failed! Reason: $reason"
    }
    finally {
        if ($null -ne $TCPClient) {
            $TCPClient.Dispose()
        }
    }
}

'@

    $tokens = $null
    $parseErrors = $null
    $collectorAst = [System.Management.Automation.Language.Parser]::ParseInput(
        $logCollectorScript, [ref]$tokens, [ref]$parseErrors
    )
    if ($parseErrors) {
        throw "Downloaded Check Point Log Collector could not be parsed: $($parseErrors[0].Message)"
    }

    $legacyWait = '\$TCPClient\s*\.\s*ConnectAsync\s*\(\s*\$RemoteHost\s*,\s*\$Port\s*\)\s*\.\s*Wait\s*\(\s*250\s*\)'
    $legacyFunctions = @($collectorAst.FindAll({
        param($node)
        $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
        $node.Name -eq 'Test-Port' -and
        $node.Body.Extent.Text -match $legacyWait
    }, $true))

    if ($legacyFunctions.Count -eq 1) {
        $extent = $legacyFunctions[0].Extent
        $logCollectorScript = $logCollectorScript.Substring(0, $extent.StartOffset) +
            $newTestPort + $logCollectorScript.Substring($extent.EndOffset)

        if ($logCollectorScript -match $legacyWait) {
            throw 'Compatibility patch verification failed: the legacy Test-Port call is still present.'
        }
        Write-Host '[Log Collector] Applied the legacy Test-Port compatibility fix.' -ForegroundColor Green
    }
    else {
        Write-Host '[Log Collector] No unique legacy Test-Port pattern found. Using the vendor script as supplied.' -ForegroundColor Cyan
    }

    # v16 can pass a certificate record to Out-File during the edge-case checks.
    # Preserve the normal destination and use a separate report only for that record.
    if ($legacyFunctions.Count -eq 1) {
        $collectorAst = [System.Management.Automation.Language.Parser]::ParseInput(
            $logCollectorScript, [ref]$tokens, [ref]$parseErrors
        )
        if ($parseErrors) {
            throw "Check Point Log Collector did not parse after the Test-Port patch: $($parseErrors[0].Message)"
        }
    }

    $edgeCaseFunctions = @($collectorAst.FindAll({
        param($node)
        $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
        $node.Name -eq 'Invoke-EdgeCaseChecks'
    }, $true))
    if ($edgeCaseFunctions.Count -eq 1) {
        $edgeCaseWriters = @($edgeCaseFunctions[0].Body.FindAll({
            param($node)
            $node -is [System.Management.Automation.Language.PipelineAst] -and
            $node.Extent.Text -match '^\(\s*\$summary\s*\+\s*\$o\s*\)\s*\|\s*Out-File\s+-FilePath\s+\$f\s+-Encoding\s+UTF8$'
        }, $true))
        if ($edgeCaseWriters.Count -eq 1) {
            $extent = $edgeCaseWriters[0].Extent
            $edgeCaseWriterReplacement = @'
if (($f -isnot [string] -and $null -ne $f.Cert) -or
    ($f -is [string] -and $f -match '^\s*@\{Name=.*;\s*Cert=')) {
        ($summary + $o) | Out-File -LiteralPath $saseEdgeCaseFallbackPath -Encoding UTF8 -ErrorAction Stop
        Write-Host ("[Log Collector] Edge case checks saved separately: {0}" -f $saseEdgeCaseFallbackPath) -ForegroundColor Yellow
    }
    else {
        ($summary + $o) | Out-File -FilePath $f -Encoding UTF8
    }
'@
            $logCollectorScript = $logCollectorScript.Substring(0, $extent.StartOffset) +
                $edgeCaseWriterReplacement + $logCollectorScript.Substring($extent.EndOffset)
            $null = [scriptblock]::Create($logCollectorScript)
        }
    }

    # Preserve the vendor's actual report before it deletes its unpacked log folder.
    $vendorConnectivityFilePattern = '(?im)^\$connFile\s*=\s*"\$outDir\\connectivity_tests\.txt"'
    $vendorTcpEndPattern = '(?im)^function\s+Invoke-EdgeCaseChecks\s*\{'
    $vendorTlsEndPattern = '(?im)^\$ciphers\s*=\s*\(Get-TlsCipherSuite\)'
    $vendorTcpEnd = [regex]::Matches($logCollectorScript, $vendorTcpEndPattern)
    if ($logCollectorScript -match $vendorConnectivityFilePattern -and $vendorTcpEnd.Count -eq 1) {
        $captureVendorTcp = @'
try {
    Copy-Item -LiteralPath $connFile -Destination $saseVendorConnectivityPath -Force -ErrorAction Stop
}
catch {
    Write-Warning ("Unable to save the Check Point connectivity results: {0}" -f $_.Exception.Message)
}

'@
        $logCollectorScript = $logCollectorScript.Insert($vendorTcpEnd[0].Index, $captureVendorTcp + [Environment]::NewLine)

        $vendorTlsEnd = [regex]::Matches($logCollectorScript, $vendorTlsEndPattern)
        if ($vendorTlsEnd.Count -eq 1) {
            $captureVendorPingAndTls = @'
try {
    if (Test-Path -LiteralPath $saseVendorConnectivityPath -PathType Leaf) {
        $vendorNetworkFiles = Get-ChildItem -LiteralPath $outDir -File -Filter '*.txt' -ErrorAction Stop |
            Where-Object { $_.Name -match '^(?:ping_[A-Za-z0-9.-]+|cert_[A-Za-z0-9.-]+_\d+|cert_skipped)\.txt$' } |
            Sort-Object Name
        foreach ($vendorNetworkFile in $vendorNetworkFiles) {
            $vendorNetworkText = Get-Content -LiteralPath $vendorNetworkFile.FullName -Raw -ErrorAction Stop
            Add-Content -LiteralPath $saseVendorConnectivityPath -Encoding UTF8 -ErrorAction Stop -Value @(
                ''
                "--- $($vendorNetworkFile.Name) ---"
                $vendorNetworkText
            )
        }
    }
}
catch {
    Write-Warning ("Unable to append Check Point ping or TLS results: {0}" -f $_.Exception.Message)
}

'@
            $logCollectorScript = $logCollectorScript.Insert($vendorTlsEnd[0].Index, $captureVendorPingAndTls + [Environment]::NewLine)
        }
        $null = [scriptblock]::Create($logCollectorScript)
    }
    else {
        Write-Warning 'This Check Point collector layout does not expose the expected connectivity report. The independent TCP results are in the main TXT.'
    }

    Write-Host '[Log Collector] Starting collector...' -ForegroundColor Yellow
    Write-Host '[Log Collector] Recognized prompts are answered automatically: Extended logs = N, Data Residency = EU (2).' -ForegroundColor Cyan
    Write-Host

    # The vendor can print the region menu separately from the Read-Host prompt.
    & {
        $collectorMenu = New-Object 'System.Collections.Generic.Queue[string]'
        $euOptionPattern = '(?:\[\s*2\s*\]|\(\s*2\s*\)|\b2\s*[.):=\-]|\b2(?=\s))\s*(?:EU|Europe|European Union)\b|\b(?:EU|Europe|European Union)\s*\(\s*2\s*\)'
        $genericChoicePattern = '^\s*(?:(?:(?:please\s+)?(?:enter|select|choose|type)\s+)?(?:(?:an?|the|your)\s+)?(?:choice|selection|option|number|region)(?:\s*\([^)]*\))?\s*[:?]?|[:>])?\s*$'

        $enterPausePattern = '(?im)^\s*(?:please\s+)?(?:press|hit)\s+(?:(?:the\s+)?[<\[]?(?:enter|return)\b[>\]]?|any\s+key\b)'

        function Pause {
            Publish-SaseReports -KeepStaged
            $null = Microsoft.PowerShell.Utility\Read-Host 'Press Enter to continue'
        }

        function Write-Host {
            [CmdletBinding()]
            param(
                [Parameter(Position = 0, ValueFromPipeline, ValueFromRemainingArguments)]
                [object]$Object,
                [ConsoleColor]$ForegroundColor,
                [ConsoleColor]$BackgroundColor,
                [switch]$NoNewline,
                [object]$Separator = ' '
            )

            process {
                if ($null -ne $Object) {
                    $message = @($Object) -join ([string]$Separator)
                    if ($message -match $enterPausePattern) {
                        Publish-SaseReports -KeepStaged
                    }
                    $collectorMenu.Enqueue($message)
                    if ($collectorMenu.Count -gt 12) {
                        $null = $collectorMenu.Dequeue()
                    }
                }
                Microsoft.PowerShell.Utility\Write-Host @PSBoundParameters
            }
        }

        function Read-Host {
            param(
                [Parameter(Position = 0)][string]$Prompt,
                [switch]$AsSecureString,
                [switch]$MaskInput
            )

            $recentMenu = $collectorMenu -join "`n"
            $collectorMenu.Clear()
            if (-not $AsSecureString -and -not $MaskInput) {
                if ($Prompt -match '\bextended\s+logs?\b') {
                    Microsoft.PowerShell.Utility\Write-Host '[Log Collector] Extended logs: N (automatic)'
                    return 'n'
                }
                if ($Prompt -match '\bdata\s+residency\b' -or
                    ($Prompt -match $genericChoicePattern -and "$recentMenu`n$Prompt" -match $euOptionPattern)) {
                    Microsoft.PowerShell.Utility\Write-Host '[Log Collector] Data Residency: 2 (EU, automatic)'
                    return '2'
                }
            }

            if ($Prompt -match $enterPausePattern) {
                Publish-SaseReports -KeepStaged
            }
            Microsoft.PowerShell.Utility\Read-Host @PSBoundParameters
        }

        Invoke-Expression $logCollectorScript
    }
}
catch {
    Write-Host
    Write-Host ("[Log Collector] ERROR: {0}" -f $_.Exception.Message) -ForegroundColor Red

    # Show useful source/stack information for errors thrown inside the downloaded
    # Check Point collector. This is especially useful for the v11 async Wait/DNS issue.
    if ($_.InvocationInfo) {
        if ($_.InvocationInfo.ScriptLineNumber) {
            Write-Host ("[Log Collector] Script line: {0}" -f $_.InvocationInfo.ScriptLineNumber) -ForegroundColor DarkYellow
        }
        if ($_.InvocationInfo.PositionMessage) {
            Write-Host '[Log Collector] Position:' -ForegroundColor DarkYellow
            Write-Host $_.InvocationInfo.PositionMessage -ForegroundColor DarkGray
        }
    }
    if ($_.ScriptStackTrace) {
        Write-Host '[Log Collector] Stack trace:' -ForegroundColor DarkYellow
        Write-Host $_.ScriptStackTrace -ForegroundColor DarkGray
    }

    if ($_.Exception.Message -match 'Wait|requested name|name.*valid|data.*type') {
        Write-Host
        Write-Host '[Log Collector] The failure looks like a DNS-resolution exception inside the Check Point collector.' -ForegroundColor Yellow
        Write-Host '[Log Collector] Testing the main EU Harmony SASE DNS names...' -ForegroundColor Yellow

        $euHosts = @(
            'eu.sase.checkpoint.com',
            'api.eu.sase.checkpoint.com',
            'auth.eu.sase.checkpoint.com',
            'sdp.eu.sase.checkpoint.com',
            'yarkon.eu.sase.checkpoint.com'
        )

        foreach ($hostName in $euHosts) {
            try {
                if (Get-Command Resolve-DnsName -ErrorAction SilentlyContinue) {
                    $records = Resolve-DnsName -Name $hostName -Type A -DnsOnly -ErrorAction Stop |
                        Where-Object { $_.IPAddress } |
                        Select-Object -ExpandProperty IPAddress
                }
                else {
                    $records = [System.Net.Dns]::GetHostAddresses($hostName) |
                        ForEach-Object { $_.IPAddressToString }
                }

                if ($records) {
                    Write-Host ("  OK   {0} -> {1}" -f $hostName, ($records -join ', ')) -ForegroundColor Green
                }
                else {
                    Write-Host ("  WARN {0} -> no A records returned" -f $hostName) -ForegroundColor Yellow
                }
            }
            catch {
                Write-Host ("  FAIL {0} -> {1}" -f $hostName, $_.Exception.Message) -ForegroundColor Red
            }
        }

        # Print Wait() locations from the exact downloaded vendor script so the failing
        # statement can be patched safely if this is a Check Point script defect.
        if ($logCollectorScript) {
            $vendorLines = $logCollectorScript -split "`r?`n"
            $waitMatches = for ($i = 0; $i -lt $vendorLines.Count; $i++) {
                if ($vendorLines[$i] -match '\.Wait\s*\(') {
                    [PSCustomObject]@{ Line = $i + 1; Text = $vendorLines[$i].Trim() }
                }
            }
            if ($waitMatches) {
                Write-Host
                Write-Host '[Log Collector] Wait() calls found in downloaded Check Point script:' -ForegroundColor DarkYellow
                $waitMatches | ForEach-Object {
                    Write-Host ("  Line {0}: {1}" -f $_.Line, $_.Text) -ForegroundColor DarkGray
                }
            }
        }
    }
}
finally {
    Publish-SaseReports

    if (-not (Get-ChildItem -LiteralPath $saseStagingPath -Force -ErrorAction SilentlyContinue)) {
        Remove-Item -LiteralPath $saseStagingPath -ErrorAction SilentlyContinue
    }
}

Write-Host
Write-Host '[Done] Opening log folder...' -ForegroundColor Green
if (Test-Path -LiteralPath $OutputDirectory) {
    Start-Process explorer.exe -ArgumentList "`"$OutputDirectory`""
}
