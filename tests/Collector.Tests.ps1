# =====================================================================
# FIX MY PC - Collector.Tests.ps1
# Offline fail-closed integration test harness for all 6 collectors.
# Never queries the real Windows host: every collector executes inside a
# locked-down PowerShell Runspace with Registry provider removed,
# PSModuleAutoLoadingPreference='None', real query cmdlets removed, and
# Applications/Scripts cleared.
# =====================================================================
param()
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3.0

$root = Split-Path -Parent $PSScriptRoot
. (Join-Path $root 'src\common\Common.ps1')
. (Join-Path $root 'src\security\ReadOnlyPolicy.ps1')
. (Join-Path $root 'src\security\Privacy.ps1')
. (Join-Path $root 'src\analysis\Evidence.ps1')
. (Join-Path $root 'src\analysis\Rules.ps1')
. (Join-Path $root 'src\analysis\HealthScore.ps1')
. (Join-Path $root 'src\reports\HtmlRenderer.ps1')

$script:PassCount = 0
$script:FailCount = 0
$script:Failures = New-Object System.Collections.Generic.List[string]
$script:CurrentSuite = ''

function Assert-FmpTrue {
    param([Parameter(Mandatory)][string]$Name, [bool]$Condition, [string]$Detail = '')
    if ($Condition) {
        $script:PassCount++
        Write-Host ('  [PASS] ' + $Name)
    }
    else {
        $script:FailCount++
        $msg = $Name
        if ($Detail -ne '') { $msg = $msg + ' :: ' + $Detail }
        $script:Failures.Add('[' + $script:CurrentSuite + '] ' + $msg)
        Write-Host ('  [FAIL] ' + $msg) -ForegroundColor Red
    }
}

function Assert-FmpEqual {
    param([Parameter(Mandatory)][string]$Name, $Expected, $Actual)
    $ok = ($Expected -eq $Actual)
    if ($Expected -is [double] -and $Actual -is [double]) { $ok = ([Math]::Abs($Expected - $Actual) -lt 0.01) }
    Assert-FmpTrue -Name $Name -Condition $ok -Detail ('expected=' + $Expected + ' actual=' + $Actual)
}

function Start-FmpSuite {
    param([Parameter(Mandatory)][string]$Name)
    $script:CurrentSuite = $Name
    Write-Host ('== ' + $Name + ' ==')
}

$script:BlockedCmdlets = @(
    'Get-CimInstance', 'Get-WinEvent', 'Get-Process', 'Get-Volume',
    'Get-PhysicalDisk', 'Get-StorageReliabilityCounter', 'Get-ScheduledTask', 'Get-MpComputerStatus',
    'Get-HotFix', 'Get-ItemProperty', 'Get-ItemPropertyValue',
    'Get-Item', 'Get-ChildItem', 'Test-Path', 'Resolve-Path',
    'Start-Sleep', 'Get-Date', 'Get-Service', 'Get-WmiObject',
    'Get-Counter', 'Get-AuthenticodeSignature', 'Get-CimAssociatedInstance',
    'Get-Disk', 'Get-Partition', 'Import-Module', 'Get-Module'
)

$script:SourceCache = @{
    Common       = [System.IO.File]::ReadAllText((Join-Path $root 'src\common\Common.ps1'))
    Policy       = [System.IO.File]::ReadAllText((Join-Path $root 'src\security\ReadOnlyPolicy.ps1'))
    Evidence     = [System.IO.File]::ReadAllText((Join-Path $root 'src\analysis\Evidence.ps1'))
    SmartNative  = [System.IO.File]::ReadAllText((Join-Path $root 'src\common\SmartNative.ps1'))
    StorageSmart = [System.IO.File]::ReadAllText((Join-Path $root 'src\collectors\StorageSmart.ps1'))
}

# Default probe stub: the native layer never touches a real device inside the
# sandbox. Scenario tests override these functions via -MockScript (defined
# after this stub, so the mock wins).
$script:NativeStub = @'
function Get-FmpSmartNativeDescriptor { param([int]$DiskNumber) return [ordered]@{ state = 'unsupported'; bytes = $null; win32 = 1 } }
function Get-FmpSmartNativeNvmeLog { param([int]$DiskNumber, [int]$PropertyId, [int]$DataType, [int]$RequestValue) return [ordered]@{ state = 'unsupported'; bytes = $null; win32 = 1 } }
function Get-FmpSmartNativeAtaLog { param([int]$DiskNumber, [int]$PropertyId, [int]$LogAddress, [int]$SubValue) return [ordered]@{ state = 'unsupported'; bytes = $null; win32 = 1 } }
function Get-FmpSmartNativeAtaPredict { param([int]$DiskNumber) return [ordered]@{ state = 'unsupported'; bytes = $null; win32 = 1 } }
'@

function Invoke-FmpIsolatedCollector {
    param(
        [AllowEmptyString()][string]$CollectorFile = '',
        [Parameter(Mandatory)][string]$InvocationScript,
        [AllowEmptyString()][string]$MockScript = '',
        [string[]]$MissingCmdlets = @(),
        [switch]$NoSentinels
    )

    $iss = [System.Management.Automation.Runspaces.InitialSessionState]::CreateDefault()
    $iss.Variables.Add([System.Management.Automation.Runspaces.SessionStateVariableEntry]::new('PSModuleAutoLoadingPreference', 'None', ''))
    for ($i = $iss.Providers.Count - 1; $i -ge 0; $i--) {
        if ($iss.Providers[$i].Name -in @('Registry', 'Certificate', 'WSMan')) {
            $iss.Providers.RemoveItem($i)
        }
    }
    for ($i = $iss.Commands.Count - 1; $i -ge 0; $i--) {
        if ($iss.Commands[$i].Name -in $script:BlockedCmdlets) {
            $iss.Commands.RemoveItem($i)
        }
    }

    $sentinelSb = New-Object System.Text.StringBuilder
    if (-not $NoSentinels) {
        foreach ($cmd in $script:BlockedCmdlets) {
            if ($MissingCmdlets -contains $cmd) { continue }
            [void]$sentinelSb.Append("function $cmd { `$script:FmpMockEscape = 'UNMOCKED_COMMAND: $cmd'; throw `$script:FmpMockEscape }`n")
        }
    }

    $collectorCode = ''
    if ($CollectorFile -ne '') {
        $collectorCode = [System.IO.File]::ReadAllText((Join-Path $root ('src\collectors\' + $CollectorFile)))
    }

    $fullScript = @"
`$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3.0
`$ExecutionContext.SessionState.Applications.Clear()
`$ExecutionContext.SessionState.Scripts.Clear()
`$script:FmpMockEscape = `$null
`$script:FmpRoot = '$($root.Replace("'", "''"))'
$($sentinelSb.ToString())
$($script:SourceCache.Common)
$($script:SourceCache.Policy)
$($script:SourceCache.Evidence)
$($script:SourceCache.SmartNative)
$($script:SourceCache.StorageSmart)
function Get-FmpRoot { return `$script:FmpRoot }
$collectorCode
$($script:NativeStub)
$MockScript
`$__res = & {
    $InvocationScript
}
[ordered]@{
    Result = `$__res
    Escape = `$script:FmpMockEscape
}
"@

    $rs = [System.Management.Automation.Runspaces.RunspaceFactory]::CreateRunspace($iss)
    $rs.Open()
    $ps = [PowerShell]::Create()
    $ps.Runspace = $rs
    try {
        $null = $ps.AddScript($fullScript)
        $output = $ps.Invoke()
        if ($ps.HadErrors) {
            $errMsgs = @($ps.Streams.Error | ForEach-Object { $_.Exception.Message }) -join ' | '
            return [ordered]@{ Threw = $true; Error = $errMsgs; Output = $null; Escape = $null }
        }
        $last = $output | Select-Object -Last 1
        return [ordered]@{ Threw = $false; Error = $null; Output = $last.Result; Escape = $last.Escape }
    }
    catch {
        return [ordered]@{ Threw = $true; Error = $_.Exception.Message; Output = $null; Escape = $null }
    }
    finally {
        $ps.Dispose()
        $rs.Dispose()
    }
}

function New-FmpErrorRecord {
    param([string]$Message, [string]$Category = 'NotSpecified', [string]$FullyQualifiedId = 'MockError', [string]$ExceptionType = 'Exception')
    $ex = switch ($ExceptionType) {
        'UnauthorizedAccessException' { New-Object System.UnauthorizedAccessException($Message) }
        'CommandNotFoundException'    { New-Object System.Management.Automation.CommandNotFoundException($Message) }
        default                       { New-Object System.Exception($Message) }
    }
    $cat = [System.Management.Automation.ErrorCategory]$Category
    return (New-Object System.Management.Automation.ErrorRecord($ex, $FullyQualifiedId, $cat, $null))
}

function Get-FmpSubCheckState {
    param([object]$Module, [string]$Id)
    foreach ($sc in @($Module.subChecks)) {
        if ($sc.id -eq $Id) { return $sc.state }
    }
    return $null
}

# =====================================================================
Start-FmpSuite '0. Fail-closed sandbox isolation proof'
# =====================================================================

$probeCmd = Invoke-FmpIsolatedCollector -CollectorFile '' -NoSentinels -MockScript '' -InvocationScript 'Get-CimInstance -ClassName Win32_OperatingSystem'
Assert-FmpTrue -Name 'unmocked Get-CimInstance fails closed (CommandNotFound)' -Condition ($probeCmd.Threw) -Detail ([string]$probeCmd.Error)

$probeReg = Invoke-FmpIsolatedCollector -CollectorFile '' -NoSentinels -MockScript '' -InvocationScript 'Get-ItemProperty -Path HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
Assert-FmpTrue -Name 'unmocked Get-ItemProperty fails closed' -Condition ($probeReg.Threw) -Detail ([string]$probeReg.Error)

$probeProv = Invoke-FmpIsolatedCollector -CollectorFile '' -NoSentinels -MockScript '' -InvocationScript 'Get-PSDrive -PSProvider Registry -ErrorAction Stop'
Assert-FmpTrue -Name 'Registry PSProvider is absent in sandbox' -Condition ($probeProv.Threw) -Detail ([string]$probeProv.Error)

$probeSentinel = Invoke-FmpIsolatedCollector -CollectorFile '' -MockScript '' -InvocationScript 'Get-Process'
Assert-FmpTrue -Name 'unmocked cmdlet triggers fail-closed escape sentinel' -Condition ($probeSentinel.Threw -and $probeSentinel.Error -match 'UNMOCKED_COMMAND: Get-Process') -Detail ([string]$probeSentinel.Error)

# =====================================================================
Start-FmpSuite '1. System collector (Win10/Win11, malformed, invalid numbers)'
# =====================================================================

$sysWin11Mock = @'
function Get-Date { return [DateTime]::new(2026, 11, 20, 12, 0, 0, [DateTimeKind]::Utc) }
function Get-FmpSystemDrive { return 'C:' }
function Get-CimInstance {
    param([string]$ClassName, [string]$Namespace, [string]$Filter, [int]$OperationTimeoutSec, $ErrorAction)
    switch ($ClassName) {
        'Win32_OperatingSystem' {
            return [pscustomobject]@{
                Caption = 'Microsoft Windows 11 Pro '
                Version = '10.0.26100'
                BuildNumber = '26100'
                OSArchitecture = '64-bit'
                InstallDate = [DateTime]::new(2025, 1, 10, 9, 0, 0, [DateTimeKind]::Utc)
                LastBootUpTime = [DateTime]::new(2026, 11, 18, 12, 0, 0, [DateTimeKind]::Utc)
                TotalVisibleMemorySize = [uint64]33554432
                FreePhysicalMemory = [uint64]16777216
            }
        }
        'Win32_Processor' {
            return [pscustomobject]@{ Name = 'Mock Ryzen 7'; NumberOfCores = 8; NumberOfLogicalProcessors = 16; MaxClockSpeed = 4500 }
        }
        'Win32_VideoController' {
            return @(
                [pscustomobject]@{ Name = 'Integrated GPU'; DriverVersion = '31.0.1'; Status = 'OK' },
                [pscustomobject]@{ Name = 'Discrete GPU'; DriverVersion = '32.0.2'; Status = 'OK' }
            )
        }
        'Win32_DiskDrive' {
            return @(
                [pscustomobject]@{ Model = 'NVMe 1TB'; Size = [uint64]1000204886016; Status = 'OK'; InterfaceType = 'SCSI' },
                [pscustomobject]@{ Model = 'SATA SSD'; Size = [uint64]500107862016; Status = 'OK'; InterfaceType = 'IDE' }
            )
        }
        'Win32_LogicalDisk' {
            return @(
                [pscustomobject]@{ DeviceID = 'C:'; VolumeName = 'Windows'; Size = [uint64]500000000000; FreeSpace = [uint64]250000000000 },
                [pscustomobject]@{ DeviceID = 'D:'; VolumeName = 'Data'; Size = [uint64]500000000000; FreeSpace = [uint64]400000000000 }
            )
        }
    }
}
function Get-ItemProperty {
    param([string]$Path, $ErrorAction)
    return [pscustomobject]@{ DisplayVersion = '24H2'; ReleaseId = '2009'; CurrentBuildNumber = '26100'; UBR = 2161; EditionID = 'Professional' }
}
'@
$sys11 = Invoke-FmpIsolatedCollector -CollectorFile 'System.ps1' -MockScript $sysWin11Mock -InvocationScript 'Get-FmpSystemData'
Assert-FmpTrue -Name 'System Win11 executed without escape' -Condition (-not $sys11.Threw -and $null -eq $sys11.Escape) -Detail ([string]$sys11.Error)
if ($null -eq $sys11.Output) { throw ('System Win11 failed early: ' + $sys11.Error) }
Assert-FmpEqual -Name 'System Win11 status ok' -Expected 'ok' -Actual $sys11.Output.status
Assert-FmpEqual -Name 'System Win11 caption trimmed' -Expected 'Microsoft Windows 11 Pro' -Actual $sys11.Output.data.os.caption
Assert-FmpEqual -Name 'System Win11 uptimeHours 48' -Expected 48.0 -Actual $sys11.Output.data.os.uptimeHours
Assert-FmpEqual -Name 'System Win11 2 GPUs' -Expected 2 -Actual $sys11.Output.data.gpu.Count
Assert-FmpTrue -Name 'System Win11 limitation recorded as object (not OrderedDictionary string)' -Condition ($sys11.Output.limits.Count -gt 0 -and $sys11.Output.limits[0] -is [System.Collections.IDictionary] -and $sys11.Output.limits[0].key -eq 'gpu_ram_uint32')

# Malformed CIM objects & invalid numeric strings under StrictMode
$sysMalformedMock = @'
function Get-Date { return [DateTime]::new(2026, 11, 20, 12, 0, 0, [DateTimeKind]::Utc) }
function Get-FmpSystemDrive { return 'C:' }
function Get-CimInstance {
    param([string]$ClassName, [string]$Namespace, [string]$Filter, [int]$OperationTimeoutSec, $ErrorAction)
    switch ($ClassName) {
        'Win32_OperatingSystem' {
            # Missing OSArchitecture, InstallDate, LastBootUpTime; invalid numeric memory strings
            return [pscustomobject]@{
                Caption = 'Microsoft Windows 10 Home'
                Version = '10.0.19045'
                BuildNumber = '19045'
                TotalVisibleMemorySize = 'invalid_num'
                FreePhysicalMemory = -100
            }
        }
        'Win32_Processor' {
            # Missing NumberOfCores, MaxClockSpeed = $null
            return [pscustomobject]@{ Name = 'Partial CPU'; NumberOfLogicalProcessors = 'bad'; MaxClockSpeed = $null }
        }
        'Win32_VideoController' { return @() }
        'Win32_DiskDrive' { return @([pscustomobject]@{ Model = 'DiskNoSize'; Status = 'OK' }) }
        'Win32_LogicalDisk' { return @([pscustomobject]@{ DeviceID = 'C:'; Size = 'notanumber'; FreeSpace = 100 }) }
    }
}
function Get-ItemProperty {
    param([string]$Path, $ErrorAction)
    # Missing UBR, missing DisplayVersion (older Win10 style with ReleaseId)
    return [pscustomobject]@{ ReleaseId = '1909'; CurrentBuildNumber = '18363'; EditionID = 'Core' }
}
'@
$sysMal = Invoke-FmpIsolatedCollector -CollectorFile 'System.ps1' -MockScript $sysMalformedMock -InvocationScript 'Get-FmpSystemData'
Assert-FmpTrue -Name 'System malformed CIM objects do not crash collector' -Condition (-not $sysMal.Threw -and $null -eq $sysMal.Escape -and $null -ne $sysMal.Output)
Assert-FmpTrue -Name 'System malformed OS data still populated' -Condition ($null -ne (Get-FmpValue $sysMal.Output 'data.os') -and (Get-FmpValue $sysMal.Output 'data.os.caption') -eq 'Microsoft Windows 10 Home')
Assert-FmpTrue -Name 'System invalid memory string does not crash -> unknown' -Condition ((Get-FmpSubCheckState $sysMal.Output 'system.memory') -eq 'unknown')
Assert-FmpTrue -Name 'System missing UBR stays null (not fabricated 0)' -Condition ($null -eq (Get-FmpValue $sysMal.Output 'data.os.ubr'))
Assert-FmpTrue -Name 'System missing CPU cores stays null (not fabricated 0)' -Condition ($null -eq (Get-FmpValue $sysMal.Output 'data.cpu') -or $null -eq (Get-FmpValue $sysMal.Output 'data.cpu.cores'))
Assert-FmpTrue -Name 'System missing disk size stays null (not fabricated 0)' -Condition (@(Get-FmpValue $sysMal.Output 'data.disks').Count -eq 1 -and $null -eq (Get-FmpValue $sysMal.Output 'data.disks[0].sizeBytes'))
Assert-FmpTrue -Name 'System invalid volume size -> freePct null' -Condition (@(Get-FmpValue $sysMal.Output 'data.volumes').Count -eq 1 -and $null -eq (Get-FmpValue $sysMal.Output 'data.volumes[0].freePct'))

# Multi-CPU, future clock skew, timeout & empty arrays
$sysSkewTimeoutMock = @'
function Get-Date { return [DateTime]::new(2026, 11, 20, 12, 0, 0, [DateTimeKind]::Utc) }
function Get-FmpSystemDrive { return 'C:' }
function Get-CimInstance {
    param([string]$ClassName, [string]$Namespace, [string]$Filter, [int]$OperationTimeoutSec, $ErrorAction)
    switch ($ClassName) {
        'Win32_OperatingSystem' {
            return [pscustomobject]@{
                Caption = 'Microsoft Windows 10 Home '
                Version = '10.0.19045'
                BuildNumber = '19045'
                LastBootUpTime = [DateTime]::new(2026, 11, 21, 12, 0, 0, [DateTimeKind]::Utc)
                TotalVisibleMemorySize = [uint64]8388608
                FreePhysicalMemory = [uint64]4194304
            }
        }
        'Win32_Processor' {
            return @(
                [pscustomobject]@{ Name = 'Dual Xeon'; NumberOfCores = 4; NumberOfLogicalProcessors = 8; MaxClockSpeed = 3000 },
                [pscustomobject]@{ Name = 'Dual Xeon'; NumberOfCores = 4; NumberOfLogicalProcessors = 8; MaxClockSpeed = 3000 }
            )
        }
        'Win32_VideoController' { return @() }
        'Win32_DiskDrive' { throw (New-Object System.TimeoutException('CIM OperationTimeout')) }
        'Win32_LogicalDisk' { return @() }
    }
}
function Get-ItemProperty { param([string]$Path, $ErrorAction) throw (New-Object System.UnauthorizedAccessException('Denied')) }
'@
$sysSkew = Invoke-FmpIsolatedCollector -CollectorFile 'System.ps1' -MockScript $sysSkewTimeoutMock -InvocationScript 'Get-FmpSystemData'
Assert-FmpTrue -Name 'System future LastBootUpTime -> null uptimeHours + unknown' -Condition ($null -eq (Get-FmpValue $sysSkew.Output 'data.os.uptimeHours') -and (Get-FmpSubCheckState $sysSkew.Output 'system.uptime') -eq 'unknown')
Assert-FmpEqual -Name 'System multi-socket CPU sums cores (8)' -Expected 8 -Actual (Get-FmpValue $sysSkew.Output 'data.cpu.cores')
Assert-FmpEqual -Name 'System multi-socket CPU sums logicalProcessors (16)' -Expected 16 -Actual (Get-FmpValue $sysSkew.Output 'data.cpu.logicalProcessors')
Assert-FmpEqual -Name 'System disk CIM timeout -> error subcheck' -Expected 'error' -Actual (Get-FmpSubCheckState $sysSkew.Output 'system.disks')
Assert-FmpEqual -Name 'System registry denied -> access_denied subcheck' -Expected 'access_denied' -Actual (Get-FmpSubCheckState $sysSkew.Output 'system.build')
Assert-FmpEqual -Name 'System partial failure yields module partial' -Expected 'partial' -Actual $sysSkew.Output.status

# =====================================================================
Start-FmpSuite '2. Storage collector (SMART, unlettered volumes, disk map, errors)'
# =====================================================================

$storageEdgeMock = @'
function Get-FmpSystemDrive { return 'C:' }
function Get-Volume {
    param($ErrorAction)
    return @(
        [pscustomobject]@{ DriveLetter = 'C'; FileSystemLabel = 'OS'; DriveType = 'Fixed'; HealthStatus = 'Healthy'; OperationalStatus = 'OK'; Size = 250GB; SizeRemaining = 100GB },
        # Unlettered volume with [char]0 (real Windows behavior for EFI/Recovery!) and Warning health!
        [pscustomobject]@{ DriveLetter = [char]0; FileSystemLabel = 'Recovery'; DriveType = 'Fixed'; HealthStatus = 'Warning'; OperationalStatus = 'Degraded'; Size = 1GB; SizeRemaining = 200MB }
    )
}
function Get-PhysicalDisk {
    param($ErrorAction)
    return @(
        [pscustomobject]@{ DeviceId = '0'; FriendlyName = 'Example NVMe'; MediaType = 'SSD'; BusType = 'NVMe'; HealthStatus = 'Healthy'; SerialNumber = 'SYNTH-NVME'; Size = 256GB },
        [pscustomobject]@{ DeviceId = '1'; FriendlyName = 'Twin SSD'; MediaType = 'SSD'; BusType = 'SATA'; HealthStatus = 'Healthy'; SerialNumber = 'SYNTH-SATA-A'; Size = 2TB },
        [pscustomobject]@{ DeviceId = '2'; FriendlyName = 'Twin SSD'; MediaType = 'SSD'; BusType = 'SATA'; HealthStatus = 'Healthy'; SerialNumber = 'SYNTH-SATA-B'; Size = 2TB },
        [pscustomobject]@{ DeviceId = '3'; FriendlyName = 'Example HDD'; MediaType = 'HDD'; BusType = 'SATA'; HealthStatus = 'Healthy'; SerialNumber = 'SYNTH-HDD'; Size = 8TB }
    )
}
function Get-StorageReliabilityCounter {
    param($PhysicalDisk, $ErrorAction)
    switch ($PhysicalDisk.DeviceId) {
        '0' { return [pscustomobject]@{ Temperature = 38; PowerOnHours = 0; Wear = 0; ReadErrorsUncorrected = 0; WriteErrorsUncorrected = 0 } }
        '1' { throw [System.UnauthorizedAccessException]::new('denied') }
        '2' { return [pscustomobject]@{ Temperature = 35; PowerOnHours = 47; ReadErrorsTotal = 0 } }
        '3' { throw [System.UnauthorizedAccessException]::new('denied') }
    }
}
function Get-CimAssociatedInstance {
    param($InputObject, $Association, $ResultClassName, $OperationTimeoutSec, $ErrorAction)
    switch ($InputObject.DeviceId) {
        '1' { return [pscustomobject]@{ Temperature = 37; PowerOnHours = 77; Wear = 4; ReadErrorsUncorrected = 0; WriteErrorsUncorrected = 0 } }
        '3' { throw [System.UnauthorizedAccessException]::new('denied') }
    }
}
function Get-CimInstance {
    param([string]$ClassName, [string]$Namespace, [string]$Filter, [string[]]$Property, [int]$OperationTimeoutSec, $ErrorAction)
    switch ($ClassName) {
        'Win32_LogicalDisk' {
            return @(
                [pscustomobject]@{ DeviceID = 'C:'; VolumeName = 'OS'; Size = 250GB; FreeSpace = 100GB },
                [pscustomobject]@{ DeviceID = 'Z:'; VolumeName = 'ZeroVol'; Size = 0; FreeSpace = 0 }
            )
        }
        'Win32_LogicalDiskToPartition' {
            return @([pscustomobject]@{
                Antecedent = [pscustomobject]@{ DeviceID = 'Disk #0, Partition #1' }
                Dependent  = [pscustomobject]@{ DeviceID = 'C:' }
            })
        }
        'Win32_DiskDriveToDiskPartition' {
            return @([pscustomobject]@{
                Antecedent = [pscustomobject]@{ DeviceID = '\\.\PHYSICALDRIVE0' }
                Dependent  = [pscustomobject]@{ DeviceID = 'Disk #0, Partition #1' }
            })
        }
        'MSStorageDriver_FailurePredictStatus' {
            # The second identically named SSD predicts failure. The first is checked and clear.
            return @(
                [pscustomobject]@{ InstanceName = 'SYNTH-PNP-A_0'; PredictFailure = $false; Active = $true },
                [pscustomobject]@{ InstanceName = 'SYNTH-PNP-B_0'; PredictFailure = $true; Active = $true; Reason = 7 }
            )
        }
        'Win32_DiskDrive' {
            return @(
                [pscustomobject]@{ Index = 2; PNPDeviceID = 'SYNTH-PNP-A'; SerialNumber = 'SYNTH-SATA-A' },
                [pscustomobject]@{ Index = 1; PNPDeviceID = 'SYNTH-PNP-B'; SerialNumber = 'SYNTH-SATA-B' }
            )
        }
    }
}
'@
$stEdge = Invoke-FmpIsolatedCollector -CollectorFile 'Storage.ps1' -MockScript $storageEdgeMock -InvocationScript 'Get-FmpStorageData'
Assert-FmpTrue -Name 'Storage edge executed without escape' -Condition (-not $stEdge.Threw -and $null -eq $stEdge.Escape)
Assert-FmpTrue -Name 'Storage zero-size volume has null freePct' -Condition ($stEdge.Output.data.volumes[1].freePct -eq $null)
$pd = @($stEdge.Output.data.physicalDisks)
Assert-FmpEqual -Name 'Storage failure prediction cannot pass for an incomplete inventory' -Expected 'unknown' -Actual (Get-FmpSubCheckState $stEdge.Output 'storage.smart')
Assert-FmpTrue -Name 'NVMe: complete expected counters preserve true zero values' -Condition ($pd[0].diskType -eq 'nvme' -and $pd[0].reliability.coverage -eq 'available' -and $pd[0].reliability.metrics.Wear -eq 0 -and $pd[0].reliability.metrics.PowerOnHours -eq 0)
Assert-FmpTrue -Name 'Identical SATA names have distinct references and exactly matched predictions' -Condition ($pd[1].diskType -eq 'sata_ssd' -and $pd[1].diskRef -ne $pd[2].diskRef -and $pd[1].reliability.predictFailure -eq $false -and $pd[2].reliability.predictFailure -eq $true -and $pd[1].osDiskNumber -eq 2)
Assert-FmpTrue -Name 'CIM fallback recovers a denied cmdlet independently for this disk' -Condition ($pd[1].reliability.sources.counters -eq 'access_denied' -and $pd[1].reliability.sources.association -eq 'ok' -and $pd[1].reliability.metricSources.Temperature -eq 'association' -and $pd[1].reliability.coverage -eq 'available')
Assert-FmpTrue -Name 'Missing wear is absent and partial while zero errors are retained' -Condition ($pd[2].reliability.coverage -eq 'partial' -and -not $pd[2].reliability.metrics.Contains('Wear') -and $pd[2].reliability.metrics.ReadErrorsTotal -eq 0)
Assert-FmpTrue -Name 'HDD Windows health does not hide denied sources or manufacture prediction' -Condition ($pd[3].diskType -eq 'hdd' -and $pd[3].healthStatus -eq 'Healthy' -and $pd[3].reliability.coverage -eq 'unavailable' -and $pd[3].reliability.sources.association -eq 'access_denied' -and $null -eq $pd[3].reliability.predictFailure)
Assert-FmpTrue -Name 'Storage identifiers used for matching never leave the collector' -Condition ((ConvertTo-FmpJsonText -Data $stEdge.Output) -notmatch 'SYNTH-(NVME|SATA|PNP|HDD)')
Assert-FmpTrue -Name 'Storage unlettered Warning volume is captured (not dropped or NUL-char keyed)' -Condition (@(Get-FmpValue $stEdge.Output 'data.volumes' | Where-Object { $_.healthStatus -eq 'Warning' }).Count -eq 1) -Detail (ConvertTo-FmpJsonText @{ vols = $stEdge.Output.data.volumes; errs = $stEdge.Output.errors })
Assert-FmpTrue -Name 'Storage maps volume C: to physical disk index 0' -Condition (@(Get-FmpValue $stEdge.Output 'data.volumes[0].physicalDiskIndices') -contains 0)

# ---- 2b. Native consultative SMART reads inside the storage collector ----
# The probe layer is mocked per device number; parsing and identity gating run
# for real. Byte builders mirror the wire format (see SmartNative.Tests.ps1).
$nativeBuilders = @'
function Test-PutU32 { param([byte[]]$Buffer, [int]$Offset, [uint32]$Value) for ($i = 0; $i -lt 4; $i++) { $Buffer[$Offset + $i] = [byte](($Value -shr (8 * $i)) -band 0xFF) } }
function Test-NewDescriptor { param([string]$Serial, [int]$BusType)
    $b = New-Object byte[] 4096
    Test-PutU32 $b 0 ([uint32]1)
    Test-PutU32 $b 4 ([uint32]4096)
    Test-PutU32 $b 24 ([uint32]100)
    $b[28] = [byte]$BusType
    $bytes = [System.Text.Encoding]::ASCII.GetBytes($Serial)
    [Array]::Copy($bytes, 0, $b, 100, $bytes.Length)
    return $b
}
function Test-NewNvmeHealth { param([int]$Kelvin, [uint64]$Hours, [byte]$Used, [byte]$Spare)
    $b = New-Object byte[] 512
    $b[0] = 0
    $b[1] = [byte]($Kelvin -band 0xFF); $b[2] = [byte](($Kelvin -shr 8) -band 0xFF)
    $b[3] = $Spare; $b[4] = 10; $b[5] = $Used
    for ($i = 0; $i -lt 8; $i++) { $b[128 + $i] = [byte](($Hours -shr (8 * $i)) -band 0xFF) }
    return $b
}
function Test-NewProtocol { param([byte[]]$Payload, [int]$ProtocolType = 3, [int]$DataType, [int]$RequestValue, [int]$SubValue = 0, [int]$DataLength)
    $out = New-Object byte[] (48 + $Payload.Length)
    Test-PutU32 $out 0 ([uint32]48)
    Test-PutU32 $out 4 ([uint32](48 + $Payload.Length))
    Test-PutU32 $out 8 ([uint32]$ProtocolType)
    Test-PutU32 $out 12 ([uint32]$DataType)
    Test-PutU32 $out 16 ([uint32]$RequestValue)
    Test-PutU32 $out 20 ([uint32]$SubValue)
    Test-PutU32 $out 24 ([uint32]40)
    Test-PutU32 $out 28 ([uint32]$DataLength)
    [Array]::Copy($Payload, 0, $out, 48, $Payload.Length)
    return $out
}
function Test-NewAtaSector { param([byte[]]$Attrs)
    $b = New-Object byte[] 512
    $b[0] = 0xA2
    [Array]::Copy($Attrs, 0, $b, 2, $Attrs.Length)
    $sum = 0
    foreach ($v in $b) { $sum = ($sum + $v) -band 0xFF }
    $b[511] = [byte]((256 - $sum) -band 0xFF)
    return $b
}
function Test-NewPredict { param([int]$Predict, [byte[]]$Attrs)
    $out = New-Object byte[] 516
    Test-PutU32 $out 0 ([uint32]$Predict)
    $sector = Test-NewAtaSector -Attrs $Attrs
    [Array]::Copy($sector, 0, $out, 4, 512)
    return $out
}
'@
$nativeStorageMock = $nativeBuilders + @'
function Get-FmpSystemDrive { return 'C:' }
function Get-Volume { param($ErrorAction) return @([pscustomobject]@{ DriveLetter = 'C'; FileSystemLabel = 'OS'; DriveType = 'Fixed'; HealthStatus = 'Healthy'; OperationalStatus = 'OK'; Size = 250GB; SizeRemaining = 100GB }) }
function Get-PhysicalDisk {
    param($ErrorAction)
    return @(
        [pscustomobject]@{ DeviceId = '0'; FriendlyName = 'Example NVMe'; MediaType = 'SSD'; BusType = 'NVMe'; HealthStatus = 'Healthy'; SerialNumber = 'SYNTH-NVME'; Size = 256GB },
        [pscustomobject]@{ DeviceId = '1'; FriendlyName = 'Twin SSD'; MediaType = 'SSD'; BusType = 'SATA'; HealthStatus = 'Healthy'; SerialNumber = 'SYNTH-SATA-A'; Size = 2TB },
        [pscustomobject]@{ DeviceId = '2'; FriendlyName = 'Twin SSD'; MediaType = 'SSD'; BusType = 'SATA'; HealthStatus = 'Healthy'; SerialNumber = 'SYNTH-SATA-B'; Size = 2TB }
    )
}
function Get-StorageReliabilityCounter { param($PhysicalDisk, $ErrorAction) throw [System.UnauthorizedAccessException]::new('denied') }
function Get-CimAssociatedInstance { param($InputObject, $Association, $ResultClassName, $OperationTimeoutSec, $ErrorAction) throw [System.UnauthorizedAccessException]::new('denied') }
function Get-CimInstance {
    param([string]$ClassName, [string]$Namespace, [string]$Filter, [string[]]$Property, [int]$OperationTimeoutSec, $ErrorAction)
    if ($ClassName -eq 'Win32_LogicalDisk') { return @([pscustomobject]@{ DeviceID = 'C:'; VolumeName = 'OS'; Size = 250GB; FreeSpace = 100GB }) }
    if ($ClassName -eq 'MSStorageDriver_FailurePredictStatus') { return @([pscustomobject]@{ InstanceName = 'SYNTH-PNP-B_0'; PredictFailure = $true; Active = $true; Reason = 7 }) }
    if ($ClassName -eq 'Win32_DiskDrive') { return @([pscustomobject]@{ Index = 2; PNPDeviceID = 'SYNTH-PNP-B'; SerialNumber = 'SYNTH-SATA-B' }) }
    return @()
}
$script:MockDescriptor = @{}
$script:MockDescriptor['0'] = [ordered]@{ state = 'ok'; bytes = (Test-NewDescriptor -Serial 'SYNTH-NVME' -BusType 17); win32 = 0 }
$script:MockDescriptor['1'] = [ordered]@{ state = 'access_denied'; bytes = $null; win32 = 5 }
$script:MockDescriptor['2'] = [ordered]@{ state = 'ok'; bytes = (Test-NewDescriptor -Serial 'SYNTH-SATA-B' -BusType 11); win32 = 0 }
function Get-FmpSmartNativeDescriptor { param([int]$DiskNumber) return $script:MockDescriptor[[string]$DiskNumber] }
$healthBytes = Test-NewProtocol -Payload (Test-NewNvmeHealth -Kelvin 311 -Hours ([uint64]8765) -Used 5 -Spare 87) -DataType 2 -RequestValue 2 -DataLength 512
$identifyBytes = New-Object byte[] (48 + 4096)
Test-PutU32 $identifyBytes 0 ([uint32]48)
Test-PutU32 $identifyBytes 4 ([uint32](48 + 4096))
Test-PutU32 $identifyBytes 8 ([uint32]3)
Test-PutU32 $identifyBytes 12 ([uint32]1)
Test-PutU32 $identifyBytes 16 ([uint32]1)
Test-PutU32 $identifyBytes 24 ([uint32]40)
Test-PutU32 $identifyBytes 28 ([uint32]4096)
$identifyBytes[48 + 266] = 0x55; $identifyBytes[48 + 267] = 0x01
$script:MockNvme = @{}
$script:MockNvme['0/2'] = [ordered]@{ state = 'ok'; bytes = $healthBytes; win32 = 0 }
$script:MockNvme['0/1'] = [ordered]@{ state = 'ok'; bytes = $identifyBytes; win32 = 0 }
function Get-FmpSmartNativeNvmeLog {
    param([int]$DiskNumber, [int]$PropertyId, [int]$DataType, [int]$RequestValue)
    $key = [string]$DiskNumber + '/' + [string]$DataType
    if (-not $script:MockNvme.ContainsKey($key)) { return [ordered]@{ state = 'access_denied'; bytes = $null; win32 = 5 } }
    return $script:MockNvme[$key]
}
$pendingAttrs = New-Object byte[] 12
$pendingAttrs[0] = 5
$pendingAttrs[3] = 98
$pendingAttrs[5] = 8
$predictBytes = Test-NewPredict -Predict 0 -Attrs $pendingAttrs
function Get-FmpSmartNativeAtaPredict {
    param([int]$DiskNumber)
    if ($DiskNumber -eq 2) { return [ordered]@{ state = 'ok'; bytes = $predictBytes; win32 = 0 } }
    return [ordered]@{ state = 'access_denied'; bytes = $null; win32 = 5 }
}
function Get-FmpSmartNativeAtaLog {
    param([int]$DiskNumber, [int]$PropertyId, [int]$LogAddress, [int]$SubValue)
    if ($DiskNumber -ne 2) { return [ordered]@{ state = 'access_denied'; bytes = $null; win32 = 5 } }
    if ($LogAddress -eq 0xE0) {
        $sct = New-Object byte[] 512
        $sct[0] = 0x02; $sct[1] = 0x00; $sct[200] = 41
        return [ordered]@{ state = 'ok'; bytes = (Test-NewProtocol -Payload $sct -ProtocolType 2 -DataType 2 -RequestValue $LogAddress -DataLength 512); win32 = 0 }
    }
    if ($LogAddress -eq 4 -and $SubValue -eq 1) {
        $stat = New-Object byte[] 512
        $stat[0] = 0x01; $stat[2] = 1
        $v = [uint64]8765
        for ($i = 0; $i -lt 4; $i++) { $stat[16 + $i] = [byte](($v -shr (8 * $i)) -band 0xFF) }
        $stat[16 + 6] = 0xC0; $stat[16 + 7] = 0xC0
        return [ordered]@{ state = 'ok'; bytes = (Test-NewProtocol -Payload $stat -ProtocolType 2 -DataType 2 -RequestValue 4 -SubValue 1 -DataLength 512); win32 = 0 }
    }
    if ($LogAddress -eq 4 -and $SubValue -eq 7) {
        $stat = New-Object byte[] 512
        $stat[0] = 0x01; $stat[2] = 7
        $stat[8] = 9; $stat[14] = 0xC0; $stat[15] = 0xC0
        return [ordered]@{ state = 'ok'; bytes = (Test-NewProtocol -Payload $stat -ProtocolType 2 -DataType 2 -RequestValue 4 -SubValue 7 -DataLength 512); win32 = 0 }
    }
    return [ordered]@{ state = 'unsupported'; bytes = $null; win32 = 1 }
}
'@
$stNative = Invoke-FmpIsolatedCollector -CollectorFile 'Storage.ps1' -MockScript $nativeStorageMock -InvocationScript 'Get-FmpStorageData'
Assert-FmpTrue -Name 'Storage native executed without escape' -Condition (-not $stNative.Threw -and $null -eq $stNative.Escape) -Detail ([string]$stNative.Error)
$pdn = @($stNative.Output.data.physicalDisks)
Assert-FmpTrue -Name 'NVMe native: verified identity and device readings attributed to device 0' -Condition ($pdn[0].smartNative.state -eq 'ok' -and $pdn[0].smartNative.identity -eq 'verified' -and $pdn[0].smartNative.metrics.temperatureC -eq 38 -and $pdn[0].smartNative.metrics.powerOnHours -eq 8765)
Assert-FmpTrue -Name 'NVMe native: wear and hours filled from the device when counters were denied' -Condition ($pdn[0].reliability.metricSources.PowerOnHours -eq 'native' -and $pdn[0].reliability.metricSources.Wear -eq 'native')
Assert-FmpTrue -Name 'Native sub-check passes when at least one device answered' -Condition ((Get-FmpSubCheckState $stNative.Output 'storage.smartNative') -eq 'pass')
Assert-FmpTrue -Name 'Twin SATA B: SCT temperature, statistics and sector counts from its own device' -Condition ((Get-FmpValue $pdn[2] 'smartNative.state') -eq 'ok' -and (Get-FmpValue $pdn[2] 'smartNative.metrics.temperatureC') -eq 41 -and (Get-FmpValue $pdn[2] 'smartNative.metrics.percentageUsed') -eq 9 -and (Get-FmpValue $pdn[2] 'smartNative.metrics.reallocatedSectors') -eq 8) -Detail (ConvertTo-FmpJsonText -Data (Get-FmpValue $pdn[2] 'smartNative'))
Assert-FmpTrue -Name 'Twin SATA A keeps its own denied native state (no cross-attribution)' -Condition ((Get-FmpValue $pdn[1] 'smartNative.state') -eq 'access_denied' -and (Get-FmpValue $pdn[1] 'smartNative.identity') -eq 'device-number' -and @((Get-FmpValue $pdn[1] 'smartNative.metrics').Keys).Count -eq 0)
Assert-FmpTrue -Name 'Native ATA prediction never overrides an existing WMI prediction' -Condition ((Get-FmpValue $pdn[2] 'reliability.predictFailure') -eq $true -and (Get-FmpValue $pdn[2] 'smartNative.predictFailure') -eq $false)
Assert-FmpTrue -Name 'Storage identifiers used for native matching never leave the collector' -Condition ((ConvertTo-FmpJsonText -Data $stNative.Output) -notmatch 'SYNTH-')
Assert-FmpTrue -Name 'Native limitation recorded for every-disk failure is absent when devices answered' -Condition (@(Get-FmpValue $stNative.Output 'limits' | Where-Object { (Get-FmpValue $_ 'key') -eq 'native_smart_unavailable' }).Count -eq 0)

# Regressao (auditoria 2026-11-30): com leitura nativa valida em parte dos
# discos, a limitacao generica "SMART indisponivel nesta execucao" nao pode
# existir; a limitacao deve apontar o provedor WMI/CIM e a cobertura.
Assert-FmpTrue -Name 'Native readings: generic smart_unavailable limitation is absent' -Condition (@(Get-FmpValue $stNative.Output 'limits' | Where-Object { (Get-FmpValue $_ 'key') -eq 'smart_unavailable' }).Count -eq 0)
$provLim = @(Get-FmpValue $stNative.Output 'limits' | Where-Object { (Get-FmpValue $_ 'key') -eq 'smart_prediction_provider_unavailable' })
Assert-FmpEqual -Name 'Native readings: WMI/CIM provider limitation is recorded once' -Expected 1 -Actual $provLim.Count
Assert-FmpEqual -Name 'Provider limitation records prediction coverage (checked/inventory)' -Expected '1/3' -Actual ('{0}/{1}' -f (Get-FmpValue $provLim[0] 'values[0]'), (Get-FmpValue $provLim[0] 'values[1]'))
Assert-FmpEqual -Name 'Prediction provenance stays with its source (wmi)' -Expected 'wmi' -Actual (Get-FmpValue $pdn[2] 'reliability.predictionSource')

# Variante da auditoria: predicao WMI negada por completo, leitura nativa OK.
$nativeWmiDeniedMock = $nativeStorageMock.Replace(
    "    if (`$ClassName -eq 'MSStorageDriver_FailurePredictStatus') { return @([pscustomobject]@{ InstanceName = 'SYNTH-PNP-B_0'; PredictFailure = `$true; Active = `$true; Reason = 7 }) }",
    "    if (`$ClassName -eq 'MSStorageDriver_FailurePredictStatus') { throw [System.UnauthorizedAccessException]::new('Access denied') }").Replace(
    "    if (`$ClassName -eq 'Win32_DiskDrive') { return @([pscustomobject]@{ Index = 2; PNPDeviceID = 'SYNTH-PNP-B'; SerialNumber = 'SYNTH-SATA-B' }) }",
    "    if (`$ClassName -eq 'Win32_DiskDrive') { throw [System.UnauthorizedAccessException]::new('Access denied') }")
Assert-FmpTrue -Name 'pre-condicao: mock da auditoria montado (predicao WMI negada)' -Condition ($nativeWmiDeniedMock -notmatch 'SYNTH-PNP-B_0' -and $nativeWmiDeniedMock -match 'FailurePredictStatus.{0,40}UnauthorizedAccess')
$stDen2 = Invoke-FmpIsolatedCollector -CollectorFile 'Storage.ps1' -MockScript $nativeWmiDeniedMock -InvocationScript 'Get-FmpStorageData'
Assert-FmpEqual -Name 'WMI denied: smart subcheck stays access_denied (scoring unchanged)' -Expected 'access_denied' -Actual (Get-FmpSubCheckState $stDen2.Output 'storage.smart')
Assert-FmpTrue -Name 'WMI denied with native readings: no generic smart_unavailable' -Condition (@(Get-FmpValue $stDen2.Output 'limits' | Where-Object { (Get-FmpValue $_ 'key') -eq 'smart_unavailable' }).Count -eq 0)
$provLim2 = @(Get-FmpValue $stDen2.Output 'limits' | Where-Object { (Get-FmpValue $_ 'key') -eq 'smart_prediction_provider_unavailable' })
Assert-FmpEqual -Name 'WMI denied: provider limitation coverage is 1/3 (native prediction counted)' -Expected '1/3' -Actual ('{0}/{1}' -f (Get-FmpValue $provLim2[0] 'values[0]'), (Get-FmpValue $provLim2[0] 'values[1]'))
Assert-FmpTrue -Name 'WMI denied: native readings keep native subcheck passing' -Condition ((Get-FmpSubCheckState $stDen2.Output 'storage.smartNative') -eq 'pass')
Assert-FmpEqual -Name 'Prediction provenance from the native read (native)' -Expected 'native' -Actual (Get-FmpValue @($stDen2.Output.data.physicalDisks)[2] 'reliability.predictionSource')

# Storage access_denied vs missing cmdlets
$storageDeniedMock = @'
function Get-FmpSystemDrive { return 'C:' }
function Get-Volume { param($ErrorAction) throw (New-Object System.UnauthorizedAccessException('Access denied to Get-Volume')) }
function Get-PhysicalDisk { param($ErrorAction) throw (New-Object System.UnauthorizedAccessException('Access denied to Get-PhysicalDisk')) }
function Get-CimInstance {
    param([string]$ClassName, [string]$Namespace, [string]$Filter, [int]$OperationTimeoutSec, $ErrorAction)
    if ($ClassName -eq 'Win32_LogicalDisk') { return @([pscustomobject]@{ DeviceID = 'C:'; VolumeName = 'OS'; Size = 100GB; FreeSpace = 50GB }) }
    if ($ClassName -eq 'MSStorageDriver_FailurePredictStatus') { throw (New-Object System.UnauthorizedAccessException('Access denied')) }
    return @()
}
'@
$stDen = Invoke-FmpIsolatedCollector -CollectorFile 'Storage.ps1' -MockScript $storageDeniedMock -InvocationScript 'Get-FmpStorageData'
Assert-FmpEqual -Name 'Storage Get-Volume UnauthorizedAccess -> access_denied (not unsupported)' -Expected 'access_denied' -Actual (Get-FmpSubCheckState $stDen.Output 'storage.volumeHealth')
Assert-FmpEqual -Name 'Storage Get-PhysicalDisk UnauthorizedAccess -> access_denied' -Expected 'access_denied' -Actual (Get-FmpSubCheckState $stDen.Output 'storage.physicalDisks')
Assert-FmpEqual -Name 'Storage SMART UnauthorizedAccess -> access_denied' -Expected 'access_denied' -Actual (Get-FmpSubCheckState $stDen.Output 'storage.smart')
Assert-FmpTrue -Name 'No SMART source at all: generic smart_unavailable limitation is kept' -Condition (@(Get-FmpValue $stDen.Output 'limits' | Where-Object { (Get-FmpValue $_ 'key') -eq 'smart_unavailable' }).Count -eq 1)

# Missing Storage cmdlets (CommandNotFoundException)
$storageMissingMock = @'
function Get-FmpSystemDrive { return 'C:' }
function Get-CimInstance {
    param([string]$ClassName, [string]$Namespace, [string]$Filter, [int]$OperationTimeoutSec, $ErrorAction)
    if ($ClassName -eq 'Win32_LogicalDisk') { return @([pscustomobject]@{ DeviceID = 'C:'; VolumeName = 'OS'; Size = 100GB; FreeSpace = 50GB }) }
    if ($ClassName -eq 'MSStorageDriver_FailurePredictStatus') { return @() }
    throw (New-Object System.Management.Automation.ErrorRecord((New-Object System.Exception('Invalid class')), 'InvalidClass', [System.Management.Automation.ErrorCategory]::ObjectNotFound, $null))
}
'@
$stMiss = Invoke-FmpIsolatedCollector -CollectorFile 'Storage.ps1' -MockScript $storageMissingMock -MissingCmdlets @('Get-Volume', 'Get-PhysicalDisk') -InvocationScript 'Get-FmpStorageData'
Assert-FmpTrue -Name 'Storage missing cmdlets executed without escape' -Condition (-not $stMiss.Threw -and $null -eq $stMiss.Escape)
Assert-FmpEqual -Name 'Storage missing Get-Volume -> unsupported' -Expected 'unsupported' -Actual (Get-FmpSubCheckState $stMiss.Output 'storage.volumeHealth')
Assert-FmpEqual -Name 'Storage missing Get-PhysicalDisk -> unsupported' -Expected 'unsupported' -Actual (Get-FmpSubCheckState $stMiss.Output 'storage.physicalDisks')
Assert-FmpEqual -Name 'Storage empty SMART -> unknown subcheck' -Expected 'unknown' -Actual (Get-FmpSubCheckState $stMiss.Output 'storage.smart')

# =====================================================================
Start-FmpSuite '3. Startup collector (UNC/reparse, COM tasks, WOW64, nulls)'
# =====================================================================

$startupEdgeMock = @'
function Get-FmpStartupFolderPath {
    param([string]$Scope)
    if ($Scope -eq 'user') { return '\\fileserver\redirected\Startup' }
    return 'C:\Synthetic\ProgramData\Startup'
}
function Test-FmpIsWow64Process { return $true }
function Test-Path {
    param([string]$LiteralPath, $ErrorAction)
    if ($LiteralPath -like 'HK*') { return $true }
    if ($LiteralPath -eq 'C:\Synthetic\ProgramData\Startup') { return $true }
    return $false
}
function Get-Item {
    param([string]$LiteralPath, [switch]$Force, $ErrorAction)
    if ($LiteralPath -eq 'C:\') { return [pscustomobject]@{ Attributes = [System.IO.FileAttributes]::Directory } }
    if ($LiteralPath -eq 'C:\Synthetic') { return [pscustomobject]@{ Attributes = [System.IO.FileAttributes]::Directory } }
    if ($LiteralPath -eq 'C:\Synthetic\ProgramData') { return [pscustomobject]@{ Attributes = [System.IO.FileAttributes]::Directory } }
    if ($LiteralPath -eq 'C:\Synthetic\ProgramData\Startup') {
        # ReparsePoint (junction)!
        return [pscustomobject]@{ Attributes = ([System.IO.FileAttributes]::Directory -bor [System.IO.FileAttributes]::ReparsePoint) }
    }
    throw (New-Object System.Management.Automation.ItemNotFoundException('Not found'))
}
function Get-ItemProperty {
    param([string]$Path, $ErrorAction)
    if ($Path -like 'HKCU:\*\Run') {
        return [pscustomobject]@{
            PSPath = $Path
            ValidTool = '"C:\Program Files\Tool\tool.exe" --bg'
            UncApp = '\\server\share\app.exe'
            NoPath = 'justname'
        }
    }
    return [pscustomobject]@{ PSPath = $Path }
}
function Get-ScheduledTask {
    param($ErrorAction)
    return @(
        # COM Handler task (no Execute property on Actions[0], and one trigger has null CimClass!)
        [pscustomobject]@{
            TaskName = 'ComLogonTask'
            TaskPath = '\Custom\'
            State = 'Ready'
            Triggers = @(
                [pscustomobject]@{ CimClass = $null },
                [pscustomobject]@{ CimClass = [pscustomobject]@{ CimClassName = 'MSFT_TaskLogonTrigger' } }
            )
            Actions = @([pscustomobject]@{ ClassId = '{12345678-1234-1234-1234-1234567890AB}' })
        }
    )
}
function Get-CimInstance {
    param([string]$ClassName, [string]$Filter, [int]$OperationTimeoutSec, $ErrorAction)
    if ($ClassName -eq 'Win32_Service') {
        return @([pscustomobject]@{ Name = 'Svc1'; DisplayName = 'Service 1'; State = 'Running'; StartMode = 'Auto'; DelayedAutoStart = $null; StartName = 'LocalSystem' })
    }
    return @()
}
'@
$suEdge = Invoke-FmpIsolatedCollector -CollectorFile 'Startup.ps1' -MockScript $startupEdgeMock -InvocationScript 'Get-FmpStartupData'
Assert-FmpTrue -Name 'Startup edge executed without escape' -Condition (-not $suEdge.Threw -and $null -eq $suEdge.Escape)
Assert-FmpEqual -Name 'Startup UNC/reparse Startup folders do not crash as error -> unknown/pass with limitation' -Expected 'unknown' -Actual (Get-FmpSubCheckState $suEdge.Output 'startup.folders')
Assert-FmpTrue -Name 'Startup UNC/reparse folder limitation recorded' -Condition (@($suEdge.Output.limits | Where-Object { $_.key -match 'startup_folder' }).Count -ge 1)
Assert-FmpTrue -Name 'Startup COM logon task without Execute still collected safely' -Condition ($suEdge.Output.data.logonTasks.Count -eq 1 -and $suEdge.Output.data.logonTasks[0].name -eq 'ComLogonTask' -and $null -eq $suEdge.Output.data.logonTasks[0].action)
Assert-FmpTrue -Name 'Startup DelayedAutoStart null stays null (not false)' -Condition ($suEdge.Output.data.autoServices.Count -eq 1 -and $null -eq $suEdge.Output.data.autoServices[0].delayed)
Assert-FmpTrue -Name 'Startup WOW64 32-bit process skips duplicate HKLM32 view and records limitation' -Condition ($suEdge.Output.data.items.Count -eq 3 -and @($suEdge.Output.limits | Where-Object { $_.key -eq 'wow64_32bit_process' }).Count -eq 1)
Assert-FmpTrue -Name 'Startup pathState classifies UNC and unidentifiable strings passively' -Condition ($suEdge.Output.data.items[1].pathState -eq 'unc' -and $suEdge.Output.data.items[2].pathState -eq 'unidentifiable')

# Valid Startup folders (with duplicate user/common resolution + reparse file) and missing Get-ScheduledTask
$startupDupFolderMock = @'
function Get-FmpStartupFolderPath { param([string]$Scope) return 'C:\Synthetic\Shared\Startup' }
function Test-FmpIsWow64Process { return $false }
function Test-Path { param([string]$LiteralPath, $ErrorAction) return ($LiteralPath -eq 'C:\Synthetic\Shared\Startup') }
function Get-Item {
    param([string]$LiteralPath, [switch]$Force, $ErrorAction)
    return [pscustomobject]@{ Attributes = [System.IO.FileAttributes]::Directory }
}
function Get-ChildItem {
    param([string]$LiteralPath, [switch]$File, $ErrorAction)
    return @(
        [pscustomobject]@{ Name = 'Normal.lnk'; Attributes = [System.IO.FileAttributes]::Archive },
        [pscustomobject]@{ Name = 'Link.lnk'; Attributes = [System.IO.FileAttributes]::ReparsePoint }
    )
}
function Get-CimInstance { param([string]$ClassName, [string]$Filter, [int]$OperationTimeoutSec, $ErrorAction) return @() }
'@
$suDup = Invoke-FmpIsolatedCollector -CollectorFile 'Startup.ps1' -MockScript $startupDupFolderMock -MissingCmdlets @('Get-ScheduledTask') -InvocationScript 'Get-FmpStartupData'
Assert-FmpTrue -Name 'Startup missing Get-ScheduledTask executed without escape' -Condition (-not $suDup.Threw -and $null -eq $suDup.Escape)
Assert-FmpEqual -Name 'Startup duplicate user/common Startup path scanned once (2 items)' -Expected 2 -Actual $suDup.Output.data.items.Count
Assert-FmpEqual -Name 'Startup reparse file flagged passively' -Expected $true -Actual $suDup.Output.data.items[1].reparsePoint
Assert-FmpEqual -Name 'Startup missing Get-ScheduledTask -> unsupported' -Expected 'unsupported' -Actual (Get-FmpSubCheckState $suDup.Output 'startup.logonTasks')

# =====================================================================
Start-FmpSuite '4. Performance collector (PIDs, invalid CPU %, terminated procs)'
# =====================================================================

$perfMock = @'
function Start-Sleep { param([int]$Seconds) }
function Get-CimInstance {
    param([string]$ClassName, [string]$Filter, [int]$OperationTimeoutSec, $ErrorAction)
    switch ($ClassName) {
        'Win32_PerfFormattedData_PerfOS_Memory' {
            return [pscustomobject]@{ PercentCommittedBytesInUse = 42; CommittedBytes = 4GB; CommitLimit = 10GB; AvailableMBytes = 8192 }
        }
        'Win32_OperatingSystem' {
            return [pscustomobject]@{ TotalVisibleMemorySize = [uint64]16777216; FreePhysicalMemory = [uint64]8388608 }
        }
        'Win32_Processor' {
            return @([pscustomobject]@{ NumberOfLogicalProcessors = 8 })
        }
        'Win32_PerfFormattedData_PerfOS_Processor' {
            return [pscustomobject]@{ PercentProcessorTime = 25 }
        }
        'Win32_PerfFormattedData_PerfProc_Process' {
            return @(
                [pscustomobject]@{ Name = '_Total'; IDProcess = 0; PercentProcessorTime = 100 },
                [pscustomobject]@{ Name = 'Idle'; IDProcess = 0; PercentProcessorTime = 75 },
                [pscustomobject]@{ Name = 'worker'; IDProcess = 4321; PercentProcessorTime = 120 }
            )
        }
        'Win32_PageFileUsage' {
            return @([pscustomobject]@{ Name = 'C:\pagefile.sys'; AllocatedBaseSize = 2048; CurrentUsage = 256; PeakUsage = 512 })
        }
    }
}
function Get-Process {
    param($ErrorAction)
    return @(
        [pscustomobject]@{ ProcessName = 'worker'; Id = 4321; WorkingSet64 = 512MB },
        [pscustomobject]@{ ProcessName = 'exited_proc'; Id = 9999 }
    )
}
'@
$pfRes = Invoke-FmpIsolatedCollector -CollectorFile 'Performance.ps1' -MockScript $perfMock -InvocationScript 'Get-FmpPerformanceData'
Assert-FmpTrue -Name 'Performance executed without escape' -Condition (-not $pfRes.Threw -and $null -eq $pfRes.Escape)
Assert-FmpEqual -Name 'Performance status ok' -Expected 'ok' -Actual $pfRes.Output.status
Assert-FmpTrue -Name 'Performance topProcessesByMemory includes id (PID)' -Condition (@(Get-FmpValue $pfRes.Output 'data.topProcessesByMemory').Count -ge 1 -and (Get-FmpValue $pfRes.Output 'data.topProcessesByMemory[0].id') -eq 4321)
Assert-FmpTrue -Name 'Performance topProcessesByCpu includes idProcess (PID)' -Condition (@(Get-FmpValue $pfRes.Output 'data.topProcessesByCpu').Count -eq 1 -and (Get-FmpValue $pfRes.Output 'data.topProcessesByCpu[0].idProcess') -eq 4321)
Assert-FmpEqual -Name 'Performance logicalProcessors recorded' -Expected 8 -Actual (Get-FmpValue $pfRes.Output 'data.cpu.logicalProcessors')

# Out-of-range CPU counter (>100%)
$perfBadCpuMock = @'
function Start-Sleep { param([int]$Seconds) }
function Get-CimInstance {
    param([string]$ClassName, [string]$Filter, [int]$OperationTimeoutSec, $ErrorAction)
    switch ($ClassName) {
        'Win32_PerfFormattedData_PerfOS_Memory' { return [pscustomobject]@{ PercentCommittedBytesInUse = 50; CommittedBytes = 4GB; CommitLimit = 8GB; AvailableMBytes = 4096 } }
        'Win32_OperatingSystem' { return [pscustomobject]@{ TotalVisibleMemorySize = [uint64]8388608; FreePhysicalMemory = [uint64]4194304 } }
        'Win32_PerfFormattedData_PerfOS_Processor' { return [pscustomobject]@{ PercentProcessorTime = 250 } }
        'Win32_PerfFormattedData_PerfProc_Process' { return @() }
        'Win32_PageFileUsage' { return $null }
    }
}
function Get-Process { param($ErrorAction) return @() }
'@
$pfBad = Invoke-FmpIsolatedCollector -CollectorFile 'Performance.ps1' -MockScript $perfBadCpuMock -InvocationScript 'Get-FmpPerformanceData'
Assert-FmpEqual -Name 'Performance invalid CPU >100% rejected -> subcheck error' -Expected 'error' -Actual (Get-FmpSubCheckState $pfBad.Output 'performance.cpu')
Assert-FmpEqual -Name 'Performance invalid CPU -> sampleCount 0' -Expected 0 -Actual $pfBad.Output.data.cpu.sampleCount

# Incomplete CPU sampling (1 of 3 samples succeeds) + multiple pagefiles
$perfPartialMock = @'
$script:cpuCalls = 0
function Start-Sleep { param([int]$Seconds) }
function Get-CimInstance {
    param([string]$ClassName, [string]$Filter, [int]$OperationTimeoutSec, $ErrorAction)
    switch ($ClassName) {
        'Win32_PerfFormattedData_PerfOS_Memory' { return [pscustomobject]@{ PercentCommittedBytesInUse = 50; CommittedBytes = 4GB; CommitLimit = 8GB; AvailableMBytes = 4096 } }
        'Win32_OperatingSystem' { return [pscustomobject]@{ TotalVisibleMemorySize = [uint64]8388608; FreePhysicalMemory = [uint64]4194304 } }
        'Win32_PerfFormattedData_PerfOS_Processor' {
            $script:cpuCalls++
            if ($script:cpuCalls -eq 1) { return [pscustomobject]@{ PercentProcessorTime = 15 } }
            throw (New-Object System.TimeoutException('CPU sample timeout'))
        }
        'Win32_PerfFormattedData_PerfProc_Process' { return @() }
        'Win32_PageFileUsage' {
            return @(
                [pscustomobject]@{ Name = 'C:\pagefile.sys'; AllocatedBaseSize = 2048; CurrentUsage = 100; PeakUsage = 300 },
                [pscustomobject]@{ Name = 'D:\pagefile.sys'; AllocatedBaseSize = 4096; CurrentUsage = 200; PeakUsage = 400 }
            )
        }
    }
}
function Get-Process { param($ErrorAction) return @() }
'@
$pfPart = Invoke-FmpIsolatedCollector -CollectorFile 'Performance.ps1' -MockScript $perfPartialMock -InvocationScript 'Get-FmpPerformanceData'
Assert-FmpEqual -Name 'Performance partial CPU sampleCount 1' -Expected 1 -Actual $pfPart.Output.data.cpu.sampleCount
Assert-FmpEqual -Name 'Performance partial CPU -> error subcheck' -Expected 'error' -Actual (Get-FmpSubCheckState $pfPart.Output 'performance.cpu')
Assert-FmpEqual -Name 'Performance multiple pagefiles summed (6144 MB)' -Expected 6144.0 -Actual $pfPart.Output.data.pagefile.allocatedMB

# =====================================================================
Start-FmpSuite '5. Events collector (scalar, duplicates, RAC, Security order, privacy)'
# =====================================================================

$eventsMock = @'
function Get-Date { return [DateTime]::new(2026, 11, 20, 12, 0, 0, [DateTimeKind]::Utc) }
function Get-WinEvent {
    param([hashtable]$FilterHashtable, [int]$MaxEvents, $ErrorAction)
    if ($FilterHashtable.LogName -eq 'System') {
        # Include duplicate RecordId=101 and a scalar/single-like set + Message (must NOT be collected!)
        return @(
            [pscustomobject]@{ RecordId = 101; ProviderName = 'Disk'; Id = 7; Level = 2; TimeCreated = [DateTime]::new(2026, 11, 19, 10, 0, 0, [DateTimeKind]::Utc); Message = 'SECRET_EVENT_MESSAGE_1' },
            [pscustomobject]@{ RecordId = 101; ProviderName = 'Disk'; Id = 7; Level = 2; TimeCreated = [DateTime]::new(2026, 11, 19, 10, 0, 0, [DateTimeKind]::Utc); Message = 'SECRET_EVENT_MESSAGE_1' }
        )
    }
    if ($FilterHashtable.LogName -eq 'Application') {
        # Single scalar object return!
        return [pscustomobject]@{ RecordId = 201; ProviderName = 'AppErr'; Id = 1000; Level = 2; TimeCreated = [DateTime]::new(2026, 11, 19, 11, 0, 0, [DateTimeKind]::Utc); Message = 'SECRET_APP_MSG' }
    }
    if ($FilterHashtable.LogName -eq 'Security') {
        # Deliberately NOT sorted descending by TimeCreated!
        return @(
            [pscustomobject]@{ RecordId = 301; Id = 4625; TimeCreated = [DateTime]::new(2026, 11, 18, 8, 0, 0, [DateTimeKind]::Utc) },
            [pscustomobject]@{ RecordId = 302; Id = 4625; TimeCreated = [DateTime]::new(2026, 11, 15, 6, 0, 0, [DateTimeKind]::Utc) },
            [pscustomobject]@{ RecordId = 303; Id = 4625; TimeCreated = [DateTime]::new(2026, 11, 19, 22, 0, 0, [DateTimeKind]::Utc) }
        )
    }
}
function Get-CimInstance {
    param([string]$ClassName, [int]$OperationTimeoutSec, $ErrorAction)
    if ($ClassName -eq 'Win32_ReliabilityRecords') {
        return @([pscustomobject]@{ SourceName = 'AppErr'; EventIdentifier = 1000; ProductName = 'Example'; TimeGenerated = [DateTime]::new(2026, 11, 19, 11, 0, 0, [DateTimeKind]::Utc) })
    }
    if ($ClassName -eq 'Win32_ReliabilityStabilityMetrics') {
        return @([pscustomobject]@{ TimeGenerated = [DateTime]::new(2026, 11, 19, 0, 0, 0, [DateTimeKind]::Utc); SystemStabilityIndex = 8.5 })
    }
}
'@
$evRes = Invoke-FmpIsolatedCollector -CollectorFile 'Events.ps1' -MockScript $eventsMock -InvocationScript 'Get-FmpEventData -WindowDays 7 -Full:$true'
Assert-FmpTrue -Name 'Events executed without escape' -Condition (-not $evRes.Threw -and $null -eq $evRes.Escape)
Assert-FmpEqual -Name 'Events System deduplicates duplicate RecordId' -Expected 1 -Actual $evRes.Output.data.logs.System.totalEvents
Assert-FmpEqual -Name 'Events Application single scalar handled' -Expected 1 -Actual $evRes.Output.data.logs.Application.totalEvents
Assert-FmpEqual -Name 'Events Security firstSeen is min timestamp' -Expected ([DateTime]::new(2026, 11, 15, 6, 0, 0, [DateTimeKind]::Utc)) -Actual $evRes.Output.data.security.firstSeen
Assert-FmpEqual -Name 'Events Security lastSeen is max timestamp' -Expected ([DateTime]::new(2026, 11, 19, 22, 0, 0, [DateTimeKind]::Utc)) -Actual $evRes.Output.data.security.lastSeen
$evJson = ConvertTo-FmpJsonText -Data $evRes.Output
Assert-FmpTrue -Name 'Events never stores raw event Message' -Condition ($evJson -notmatch 'SECRET_EVENT_MESSAGE|SECRET_APP_MSG')

# Truncation, empty channel, timezone offset, and disabled RAC
$eventsTruncMock = @'
function Get-Date { return [DateTime]::new(2026, 11, 20, 12, 0, 0, [DateTimeKind]::Utc) }
function Get-WinEvent {
    param([hashtable]$FilterHashtable, [int]$MaxEvents, $ErrorAction)
    if ($FilterHashtable.LogName -eq 'System') {
        $list = New-Object System.Collections.Generic.List[object]
        for ($i = 1; $i -le 5; $i++) {
            $list.Add([pscustomobject]@{ RecordId = $i; ProviderName = ('Prov' + $i); Id = $i; Level = 2; TimeCreated = '2026-11-20T10:00:00-03:00' })
        }
        return $list.ToArray()
    }
    if ($FilterHashtable.LogName -eq 'Application') {
        throw (New-Object System.Management.Automation.ErrorRecord((New-Object System.Exception('No events')), 'NoMatchingEventsFound,Microsoft.PowerShell.Commands.GetWinEventCommand', [System.Management.Automation.ErrorCategory]::ObjectNotFound, $null))
    }
    throw (New-Object System.UnauthorizedAccessException('Security denied'))
}
function Get-CimInstance {
    param([string]$ClassName, [int]$OperationTimeoutSec, $ErrorAction)
    throw (New-Object System.Management.Automation.ErrorRecord((New-Object System.Exception('Invalid class')), 'InvalidClass', [System.Management.Automation.ErrorCategory]::ObjectNotFound, $null))
}
'@
$evTr = Invoke-FmpIsolatedCollector -CollectorFile 'Events.ps1' -MockScript $eventsTruncMock -InvocationScript 'Get-FmpEventData -WindowDays 7 -Full:$true -MaxPerLog 5 -MaxGroups 2'
Assert-FmpEqual -Name 'Events System truncated=true at MaxPerLog' -Expected $true -Actual $evTr.Output.data.logs.System.truncated
Assert-FmpEqual -Name 'Events System truncated -> subcheck unknown' -Expected 'unknown' -Actual (Get-FmpSubCheckState $evTr.Output 'events.log.System')
Assert-FmpEqual -Name 'Events Application empty -> status empty' -Expected 'empty' -Actual $evTr.Output.data.logs.Application.status
Assert-FmpEqual -Name 'Events Application empty -> subcheck pass' -Expected 'pass' -Actual (Get-FmpSubCheckState $evTr.Output 'events.log.Application')
Assert-FmpEqual -Name 'Events disabled RAC -> unsupported' -Expected 'unsupported' -Actual $evTr.Output.data.reliability.status
Assert-FmpEqual -Name 'Events denied Security -> access_denied' -Expected 'access_denied' -Actual $evTr.Output.data.security.status

# =====================================================================
Start-FmpSuite '6. Advanced collector (null IsSigned, empty rename, hotfix dates, partial apps)'
# =====================================================================

$advMock = @'
function Test-FmpIsWow64Process { return $false }
function Get-CimInstance {
    param([string]$ClassName, [string]$Namespace, [string]$Filter, [int]$OperationTimeoutSec, $ErrorAction)
    switch ($ClassName) {
        'Win32_PnPEntity' {
            return @([pscustomobject]@{ Name = 'USB Device'; DeviceID = 'USB\VID_0001'; ConfigManagerErrorCode = 43 })
        }
        'Win32_PnPSignedDriver' {
            # IsSigned is $null (unknown) and DriverProviderName missing!
            return @([pscustomobject]@{ DeviceID = 'USB\VID_0001'; DriverVersion = '1.0.0.0'; IsSigned = $null; DriverDate = $null })
        }
        'AntiVirusProduct' {
            throw (New-Object System.Management.Automation.ErrorRecord((New-Object System.Exception('Invalid namespace')), 'InvalidNamespace', [System.Management.Automation.ErrorCategory]::ObjectNotFound, $null))
        }
    }
}
function Get-MpComputerStatus {
    param($ErrorAction)
    throw (New-Object System.Management.Automation.CommandNotFoundException('Get-MpComputerStatus not found'))
}
function Test-Path {
    param([string]$LiteralPath, $ErrorAction)
    if ($LiteralPath -like '*RebootRequired*' -or $LiteralPath -like '*RebootPending*') { return $false }
    if ($LiteralPath -like '*Uninstall*') { return $true }
    return $false
}
function Get-ItemProperty {
    param([string]$Path, $ErrorAction)
    if ($Path -like '*Session Manager*') {
        # Empty string in PendingFileRenameOperations must NOT trigger false positive pending reboot!
        return [pscustomobject]@{ PendingFileRenameOperations = @('') }
    }
    if ($Path -like 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*') {
        return @([pscustomobject]@{ DisplayName = 'App64'; DisplayVersion = '1.0'; Publisher = 'Pub'; EstimatedSize = 1024 })
    }
    if ($Path -like 'HKCU:\*') {
        throw (New-Object System.UnauthorizedAccessException('HKCU uninstall denied'))
    }
    return @()
}
function Get-HotFix {
    param($ErrorAction)
    return @(
        # String dates where lexicographical sort ('12/01/2025' > '01/15/2026') would pick the WRONG latest date!
        [pscustomobject]@{ HotFixID = 'KB5000001'; Description = 'Update'; InstalledOn = '12/01/2025' },
        [pscustomobject]@{ HotFixID = 'KB5000002'; Description = 'Update'; InstalledOn = '01/15/2026' }
    )
}
'@
$advRes = Invoke-FmpIsolatedCollector -CollectorFile 'Advanced.ps1' -MockScript $advMock -InvocationScript 'Get-FmpAdvancedData'
Assert-FmpTrue -Name 'Advanced executed without escape' -Condition (-not $advRes.Threw -and $null -eq $advRes.Escape)
Assert-FmpTrue -Name 'Advanced driver IsSigned=$null stays null (not false)' -Condition ($advRes.Output.data.driverInfo.items.Count -eq 1 -and $null -eq $advRes.Output.data.driverInfo.items[0].signed)
Assert-FmpEqual -Name 'Advanced PendingFileRenameOperations empty string is not pending reboot' -Expected $false -Actual $advRes.Output.data.pendingReboot.any
Assert-FmpEqual -Name 'Advanced HotFix chronological sort picks 2026-01-15 over 2025-12-01' -Expected 'KB5000002' -Actual (Get-FmpValue $advRes.Output 'data.hotfixes.items[0].hotFixId')
Assert-FmpTrue -Name 'Advanced partial uninstall access denied preserves HKLM64 apps' -Condition ($advRes.Output.data.installedApps.items.Count -eq 1)
Assert-FmpEqual -Name 'Advanced Authenticode remains not_collected' -Expected 'not_collected' -Actual $advRes.Output.data.signatures.status
Assert-FmpEqual -Name 'Advanced updates remains not_collected' -Expected 'not_collected' -Actual $advRes.Output.data.updates.status

# Regressao (auditoria 2026-11-30): 65535 e a sentinela WMI (0xFFFF) de
# MSFT_MpComputerStatus.AntivirusSignatureAge quando o Defender esta
# desativado; nao pode ser exibida como idade real de assinatura.
$advSentinelMock = $advMock.Replace(
    "    throw (New-Object System.Management.Automation.CommandNotFoundException('Get-MpComputerStatus not found'))",
    "    return [pscustomobject]@{ AMServiceEnabled = `$false; AntivirusEnabled = `$false; RealTimeProtectionEnabled = `$false; BehaviorMonitorEnabled = `$false; AntivirusSignatureLastUpdated = `$null; AntivirusSignatureAge = 65535; QuickScanEndTime = `$null; FullScanEndTime = `$null }")
Assert-FmpTrue -Name 'pre-condicao: mock do Defender com sentinela montado' -Condition ($advSentinelMock -match 'AntivirusSignatureAge = 65535' -and $advSentinelMock -notmatch 'CommandNotFoundException\(''Get-MpComputerStatus')
$advSent = Invoke-FmpIsolatedCollector -CollectorFile 'Advanced.ps1' -MockScript $advSentinelMock -InvocationScript 'Get-FmpAdvancedData'
Assert-FmpTrue -Name 'Advanced sentinel mock executed without escape' -Condition (-not $advSent.Threw -and $null -eq $advSent.Escape)
$defSent = Get-FmpValue $advSent.Output 'data.defender.data'
Assert-FmpTrue -Name 'Defender disabled: signatureAgeDays sentinel 65535 is absent, never a real age' -Condition ($null -eq (Get-FmpValue $defSent 'signatureAgeDays'))
Assert-FmpTrue -Name 'Defender disabled: signature age is not 65535' -Condition ((ConvertTo-FmpJsonText -Data $defSent) -notmatch '65535')
Assert-FmpEqual -Name 'Defender disabled: flags stay false (evidence preserved)' -Expected $false -Actual (Get-FmpValue $defSent 'antivirusEnabled')

# =====================================================================
Start-FmpSuite '7. End-to-End 6-collector pipeline + Simple/Full equivalence + Volume stress'
# =====================================================================

$ruleConfig = Get-FmpRuleConfig -Root $root
$locPt = (Read-FmpJsonFile -Path (Join-Path $root 'locales\pt-BR.json')).Data
$locEn = (Read-FmpJsonFile -Path (Join-Path $root 'locales\en.json')).Data

$e2eMeta = @{ Id = 'fmp-e2e-mock'; Mode = 'full'; Language = 'pt-BR'; Synthetic = $true; StartedAt = '2026-11-20T12:00:00.000Z' }
$mSys = (Invoke-FmpIsolatedCollector -CollectorFile 'System.ps1' -MockScript $sysWin11Mock -InvocationScript 'Get-FmpSystemData').Output
$mEv  = (Invoke-FmpIsolatedCollector -CollectorFile 'Events.ps1' -MockScript $eventsTruncMock -InvocationScript 'Get-FmpEventData -WindowDays 7 -Full:$true -MaxPerLog 5 -MaxGroups 2').Output
$mSu  = (Invoke-FmpIsolatedCollector -CollectorFile 'Startup.ps1' -MockScript $startupDupFolderMock -MissingCmdlets @('Get-ScheduledTask') -InvocationScript 'Get-FmpStartupData').Output
$mPf  = (Invoke-FmpIsolatedCollector -CollectorFile 'Performance.ps1' -MockScript $perfMock -InvocationScript 'Get-FmpPerformanceData').Output
$mSt  = (Invoke-FmpIsolatedCollector -CollectorFile 'Storage.ps1' -MockScript $storageEdgeMock -InvocationScript 'Get-FmpStorageData').Output
$mAd  = (Invoke-FmpIsolatedCollector -CollectorFile 'Advanced.ps1' -MockScript $advMock -InvocationScript 'Get-FmpAdvancedData').Output

$diagFull = Merge-FmpDiagnostics -Modules @($mSys, $mEv, $mSt, $mPf, $mSu, $mAd) -RunMeta $e2eMeta
$anFull = Invoke-FmpRules -Diagnostic $diagFull -RuleConfig $ruleConfig -Mode 'full'
$scFull = Get-FmpHealthScore -Analysis $anFull -RuleConfig $ruleConfig -Modules @($mSys, $mEv, $mSt, $mPf, $mSu, $mAd)
$diagFull['analysis'] = $anFull
$diagFull['healthScore'] = $scFull

$e2eMetaSimple = @{ Id = 'fmp-e2e-mock'; Mode = 'simple'; Language = 'pt-BR'; Synthetic = $true; StartedAt = '2026-11-20T12:00:00.000Z' }
$diagSimple = Merge-FmpDiagnostics -Modules @($mSys, $mEv, $mSt, $mPf, $mSu) -RunMeta $e2eMetaSimple
$anSimple = Invoke-FmpRules -Diagnostic $diagSimple -RuleConfig $ruleConfig -Mode 'simple'
$scSimple = Get-FmpHealthScore -Analysis $anSimple -RuleConfig $ruleConfig -Modules @($mSys, $mEv, $mSt, $mPf, $mSu)

Assert-FmpEqual -Name 'E2E Simple vs Full base score identical' -Expected $scSimple.score -Actual $scFull.score
Assert-FmpEqual -Name 'E2E Simple vs Full coverage identical' -Expected $scSimple.coveragePct -Actual $scFull.coveragePct
$sanFull = ConvertTo-FmpSanitizedDiagnostic -Diagnostic $diagFull -PrivateIdentifiers @('SYNTH-PC', 'SynthUser')
Set-FmpRenderLocale -Primary $locPt -Fallback $locEn -Language 'pt-BR'
$htmlFull = Get-FmpHtmlReportText -Diagnostic $sanFull -Synthetic:$true -RedactionCount (Get-FmpRedactionCount)
Assert-FmpTrue -Name 'E2E HTML renders process PID 4321' -Condition ($htmlFull -match '<td data-label="[^"]*">4321</td>')
Assert-FmpTrue -Name 'E2E HTML renders truncated event count as 5+' -Condition ($htmlFull -match '5\+')
Assert-FmpTrue -Name 'E2E HTML renders localized gpu_ram_uint32 limitation, never the key (FMP-04)' -Condition ($htmlFull -match 'VRAM acima de 4 GB' -and $htmlFull -notmatch 'gpu_ram_uint32' -and $htmlFull -notmatch 'OrderedDictionary')
Assert-FmpTrue -Name 'E2E HTML renders Build label cleanly' -Condition ($htmlFull -match 'Compila&#231;&#227;o / build|Compilação / build')

# Regression (VM-06): Sort-Object returns PSObject-wrapped numbers, which were scrubbed into {} by the sanitizer.
$sanStatWrapped = @([double]13.2, [double]9.4, [double]11.9) | Sort-Object
$sanStatProbe = [ordered]@{ observation = [ordered]@{ cpu = [ordered]@{
    stats = [ordered]@{ count = 3; avg = [double]11.5; min = $sanStatWrapped[0]; max = $sanStatWrapped[2]; p90 = $sanStatWrapped[2] } } } }
$sanStatOut = (ConvertTo-FmpSanitizedDiagnostic -Diagnostic $sanStatProbe).observation.cpu.stats
Assert-FmpTrue -Name 'Sanitizer keeps scalar stats numeric (min/max/p90 not {})' -Condition (
    $sanStatOut.min -is [double] -and $sanStatOut.max -is [double] -and $sanStatOut.p90 -is [double] -and
    $sanStatOut.min -eq 9.4 -and $sanStatOut.max -eq 13.2 -and $sanStatOut.p90 -eq 13.2)

# Regressao (auditoria 2026-11-30, pagina 22): a lista de comandos do modulo
# Armazenamento usa a mesma expressao do ponto de entrada (Sort-Object -Unique).
# O HTML da metodologia deve mostrar os comandos reconhecidos pelo inventario
# estatico, nunca uma estrutura interna nem o nome de um tipo .NET.
$invSrc = Join-Path $root 'src\collectors'
$mStCmd = (Invoke-FmpIsolatedCollector -CollectorFile 'Storage.ps1' -MockScript $storageEdgeMock -InvocationScript 'Get-FmpStorageData').Output
$mStCmd['commands'] = @((Get-FmpCommandInventory -Path (Join-Path $invSrc 'Storage.ps1')) +
    (Get-FmpCommandInventory -Path (Join-Path $invSrc 'StorageSmart.ps1')) | Sort-Object -Unique)
Assert-FmpTrue -Name 'pre-condicao: inventario estatico reconhece comandos do storage como strings' -Condition (@($mStCmd['commands']).Count -ge 4 -and @(@($mStCmd['commands']) | Where-Object { $_ -isnot [string] }).Count -eq 0)
$diagCmds = Merge-FmpDiagnostics -Modules @($mSys, $mEv, $mStCmd, $mPf, $mSu, $mAd) -RunMeta $e2eMeta
$anCmds = Invoke-FmpRules -Diagnostic $diagCmds -RuleConfig $ruleConfig -Mode 'full'
$diagCmds['analysis'] = $anCmds
$diagCmds['healthScore'] = Get-FmpHealthScore -Analysis $anCmds -RuleConfig $ruleConfig -Modules @($mSys, $mEv, $mStCmd, $mPf, $mSu, $mAd)
$sanCmds = ConvertTo-FmpSanitizedDiagnostic -Diagnostic $diagCmds
$stCmdRow = @(@($sanCmds['modules']) | Where-Object { (Get-FmpValue $_ 'id') -eq 'storage' })[0]
Assert-FmpTrue -Name 'sanitizado: comandos do storage permanecem strings do inventario' -Condition (@(Get-FmpValue $stCmdRow 'commands') -contains 'Get-StorageReliabilityCounter' -and @(@($stCmdRow['commands']) | Where-Object { $_ -is [System.Collections.IDictionary] }).Count -eq 0)
$htmlCmds = Get-FmpHtmlReportText -Diagnostic $sanCmds -Synthetic:$true -RedactionCount (Get-FmpRedactionCount)
Assert-FmpTrue -Name 'metodologia HTML: lista do Armazenamento mostra os comandos reconhecidos' -Condition ($htmlCmds -match 'Armazenamento: [^<]*Get-StorageReliabilityCounter')
Assert-FmpTrue -Name 'metodologia HTML: nenhum nome de tipo .NET exposto como comando' -Condition ($htmlCmds -notmatch 'OrderedDictionary')

# Coerencia (auditoria 2026-11-30): com leitura nativa valida, a secao de
# limitacoes nao pode dizer "SMART indisponivel nesta execucao"; o texto deve
# apontar o provedor WMI/CIM com a cobertura de dispositivos da execucao.
$mStLim = (Invoke-FmpIsolatedCollector -CollectorFile 'Storage.ps1' -MockScript $nativeWmiDeniedMock -InvocationScript 'Get-FmpStorageData').Output
$diagLim = Merge-FmpDiagnostics -Modules @($mStLim) -RunMeta $e2eMeta
$sanLim = ConvertTo-FmpSanitizedDiagnostic -Diagnostic $diagLim
$htmlLim = Get-FmpHtmlReportText -Diagnostic $sanLim -Synthetic:$true -RedactionCount (Get-FmpRedactionCount)
Assert-FmpTrue -Name 'limitacoes HTML: sem a frase generica de SMART indisponivel com nativo valido' -Condition ($htmlLim -notmatch 'SMART indispon&#237;vel nesta execu&#231;&#227;o|SMART unavailable in this run')
Assert-FmpTrue -Name 'limitacoes HTML: limitacao do provedor WMI/CIM localizada com cobertura' -Condition ($htmlLim -match 'previs&#227;o de falha do Windows via WMI/CIM ficou indispon&#237;vel[^<]*\(1 de 3 dispositivos\)|WMI/CIM failure prediction was unavailable[^<]*\(1 of 3 devices\)')

# Regressao (auditoria 2026-11-30): IDs de eventos como 4231/4266 nao podem
# quebrar no meio do numero quando o texto circundante permite quebra.
Assert-FmpEqual -Name 'IDs de evento entre parenteses ficam sem quebra no HTML' -Expected 'texto (<span class="nb">4231</span>) e (<span class="nb">4266</span>) fim' -Actual (ConvertTo-FmpNoBreakIds (Get-FmpEsc 'texto (4231) e (4266) fim'))
Assert-FmpEqual -Name 'texto sem ID numerico permanece intacto' -Expected 'sem ids aqui' -Actual (ConvertTo-FmpNoBreakIds (Get-FmpEsc 'sem ids aqui'))
Assert-FmpTrue -Name 'folha de estilo define .nb sem quebra' -Condition (([System.IO.File]::ReadAllText((Join-Path $root 'templates\style.css')) -match '\.nb\s*\{[^}]*white-space:\s*nowrap'))

# Regressao (auditoria 2026-11-30): a predicao de falha nativa precisa ficar
# distinta da predicao ATA/WMI, e o bloco NVMe precisa identificar os
# indicadores como Health Log do dispositivo.
$diskNat = [ordered]@{ index = 0; diskRef = 'device-0'; osDiskNumber = 0; friendlyName = 'Example NVMe'; mediaType = 'SSD'; busType = 'NVMe'; diskType = 'nvme'
    healthStatus = 'Healthy'; operationalStatus = $null
    reliability = [ordered]@{ coverage = 'available'; confidence = 'high'; sources = [ordered]@{ native = 'ok'; prediction = 'ok' }
        metrics = [ordered]@{}; metricSources = [ordered]@{}; predictFailure = $false; predictionSource = 'native' }
    smartNative = [ordered]@{ state = 'ok'; identity = 'verified'; metrics = [ordered]@{ temperatureC = 38 }; limitations = [ordered]@{} } }
$cardNat = Get-FmpDiskReliabilityHtml $diskNat
Assert-FmpTrue -Name 'cartao NVMe: bloco nativo identificado como Health Log do dispositivo' -Condition ($cardNat -match 'Health Log')
Assert-FmpTrue -Name 'cartao NVMe: predicao nativa usa rotulo proprio (nao ATA/WMI)' -Condition ($cardNat -match 'leitura nativa do dispositivo')
$diskWmi = [ordered]@{ index = 1; diskRef = 'device-1'; osDiskNumber = 1; friendlyName = 'Twin SSD'; mediaType = 'SSD'; busType = 'SATA'; diskType = 'sata_ssd'
    healthStatus = 'Healthy'; operationalStatus = $null
    reliability = [ordered]@{ coverage = 'partial'; confidence = 'medium'; sources = [ordered]@{ prediction = 'ok' }
        metrics = [ordered]@{}; metricSources = [ordered]@{}; predictFailure = $true; predictionSource = 'wmi' }
    smartNative = [ordered]@{ state = 'access_denied'; identity = 'device-number'; metrics = [ordered]@{}; limitations = [ordered]@{} } }
$cardWmi = Get-FmpDiskReliabilityHtml $diskWmi
Assert-FmpTrue -Name 'cartao SATA: predicao WMI mantem o rotulo do preditor ATA/WMI' -Condition ($cardWmi -match 'preditor ATA/WMI')


# Volume / stress test: 2000 events x 2 logs + 300 startup + 300 apps + 200 processes
$stressEventsMock = @'
function Get-Date { return [DateTime]::new(2026, 11, 20, 12, 0, 0, [DateTimeKind]::Utc) }
function Get-WinEvent {
    param([hashtable]$FilterHashtable, [int]$MaxEvents, $ErrorAction)
    if ($FilterHashtable.LogName -in @('System', 'Application')) {
        $list = New-Object System.Collections.Generic.List[object]
        $base = [DateTime]::new(2026, 11, 20, 11, 0, 0, [DateTimeKind]::Utc)
        for ($i = 1; $i -le 2000; $i++) {
            $list.Add([pscustomobject]@{
                RecordId = $i; ProviderName = ('Provider-' + ($i % 50)); Id = (1000 + ($i % 50))
                Level = $(if ($i % 20 -eq 0) { 1 } else { 2 }); TimeCreated = $base.AddMinutes(-$i)
            })
        }
        return $list.ToArray()
    }
    return @()
}
function Get-CimInstance { param([string]$ClassName, [int]$OperationTimeoutSec, $ErrorAction) return @() }
'@
$swStress = [System.Diagnostics.Stopwatch]::StartNew()
$mEvStress = (Invoke-FmpIsolatedCollector -CollectorFile 'Events.ps1' -MockScript $stressEventsMock -InvocationScript 'Get-FmpEventData -WindowDays 7 -Full:$true').Output
$swStress.Stop()
$evStressJson = ConvertTo-FmpJsonText -Data $mEvStress
$evStressBytes = ([System.Text.UTF8Encoding]::new($false, $true).GetBytes($evStressJson)).Length
Assert-FmpEqual -Name 'Stress 2000 events System truncated=true' -Expected $true -Actual $mEvStress.data.logs.System.truncated
Assert-FmpEqual -Name 'Stress 2000 events capped at 40 groups' -Expected 40 -Actual $mEvStress.data.logs.System.groups.Count
Assert-FmpTrue -Name ('Stress 4000 events JSON well under 8 MiB (' + $evStressBytes + ' bytes, ' + $swStress.ElapsedMilliseconds + ' ms)') -Condition ($evStressBytes -lt 2MB)

# Exclusive lock concurrency test on Write-FmpUtf8File
$concDir = Join-Path $root ('out\fmp-conc-' + [Guid]::NewGuid().ToString('N'))
New-FmpOutputDirectory $concDir
$lockedFile = Join-Path $concDir 'locked.txt'
$lockStream = [System.IO.File]::Open($lockedFile, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
$concurrentBlocked = $false
try { Write-FmpUtf8File $lockedFile 'concurrent' } catch { $concurrentBlocked = $true }
finally {
    $lockStream.Dispose()
    Remove-Item -LiteralPath $concDir -Recurse -Force -ErrorAction SilentlyContinue
}
Assert-FmpTrue -Name 'Concurrent write on exclusively opened file is blocked' -Condition $concurrentBlocked

# =====================================================================
Start-FmpSuite '8. Observation collector (2.0): raw-counter math, bounds, partial failures'
# =====================================================================
# Synthetic raw snapshots: each tick is 5 s. CPU 90% busy, 400 pages/s, disk 40 ms reads / 10 ms writes, queue 2,
# one process using 0.9 core. Values are cumulative, as raw perf classes report them.
$obsMock = @'
$script:Tick = @{ cpu = 0; mem = 0; disk = 0; proc = 0 }
$script:Sleeps = 0
function Start-Sleep { param([int]$Seconds, [int]$Milliseconds) $script:Sleeps++ }
function Get-CimInstance {
    param([string]$ClassName, [string]$Filter, [string[]]$Property, [int]$OperationTimeoutSec, $ErrorAction)
    $F = 10000000.0
    switch ($ClassName) {
        'Win32_Processor' { return @([pscustomobject]@{ NumberOfLogicalProcessors = 8 }) }
        'Win32_OperatingSystem' { return [pscustomobject]@{ TotalVisibleMemorySize = 8388608 } }
        'Win32_PerfRawData_PerfOS_Processor' {
            $i = $script:Tick.cpu; $script:Tick.cpu++
            if ($env:FMP_CPU_FAIL_AT -and $i -ge [int]$env:FMP_CPU_FAIL_AT) { throw 'provider error' }
            return [pscustomobject]@{ PercentProcessorTime = [uint64](1e9 + $i * 0.1 * 5e7); Timestamp_Sys100NS = [uint64](1.3e17 + $i * 5e7) }
        }
        'Win32_PerfRawData_PerfOS_Memory' {
            $i = $script:Tick.mem; $script:Tick.mem++
            return [pscustomobject]@{ AvailableBytes = [uint64](400 * 1MB); CommittedBytes = [uint64](7GB); CommitLimit = [uint64](8GB)
                PagesInputPersec = [uint64](1000 + $i * 2000); Timestamp_PerfTime = [uint64](5e12 + $i * 5 * $F); Frequency_PerfTime = [uint64]$F }
        }
        'Win32_PerfRawData_PerfDisk_PhysicalDisk' {
            if ($env:FMP_DISK_DENIED) { throw (New-Object System.UnauthorizedAccessException('Access denied')) }
            $i = $script:Tick.disk; $script:Tick.disk++
            return @(
                [pscustomobject]@{ Name = '_Total' },
                [pscustomobject]@{ Name = '0 C:'; AvgDisksecPerRead = [uint64]($i * 4 * $F); AvgDisksecPerRead_Base = [uint64]($i * 100)
                    AvgDisksecPerWrite = [uint64]($i * 0.5 * $F); AvgDisksecPerWrite_Base = [uint64]($i * 50); AvgDiskQueueLength = [uint64]($i * 2 * 5e7)
                    CurrentDiskQueueLength = 2; DiskReadBytesPersec = [uint64]($i * 25e6); DiskWriteBytesPersec = [uint64]($i * 5e6)
                    Timestamp_PerfTime = [uint64](5e12 + $i * 5 * $F); Frequency_PerfTime = [uint64]$F; Timestamp_Sys100NS = [uint64](1.3e17 + $i * 5e7) })
        }
        'Win32_PerfRawData_PerfProc_Process' {
            $i = $script:Tick.proc; $script:Tick.proc++
            return @(
                [pscustomobject]@{ Name = '_Total'; IDProcess = 0; PercentProcessorTime = [uint64]0; WorkingSetPrivate = [uint64]0; Timestamp_Sys100NS = [uint64](1.3e17 + $i * 5e7) },
                [pscustomobject]@{ Name = 'ExampleHog'; IDProcess = 10; ElapsedTime = 1000; PercentProcessorTime = [uint64]($i * 0.9 * 5e7); WorkingSetPrivate = [uint64]((500 + $i * 10) * 1MB); Timestamp_Sys100NS = [uint64](1.3e17 + $i * 5e7) },
                [pscustomobject]@{ Name = 'ExampleIdle'; IDProcess = 11; ElapsedTime = 2000; PercentProcessorTime = [uint64]1000; WorkingSetPrivate = [uint64](50MB); Timestamp_Sys100NS = [uint64](1.3e17 + $i * 5e7) })
        }
    }
    throw ('unexpected class ' + $ClassName)
}
'@
$env:FMP_CPU_FAIL_AT = ''; $env:FMP_DISK_DENIED = ''
$ob = Invoke-FmpIsolatedCollector -CollectorFile 'Observation.ps1' -MockScript $obsMock -InvocationScript 'Get-FmpObservationData -DurationSec 30 -IntervalSec 5'
Assert-FmpTrue -Name 'Observation ran in the sandbox without escape' -Condition (-not $ob.Threw -and $null -eq $ob.Escape) -Detail ([string]$ob.Error)
$od = $ob.Output.data
Assert-FmpEqual -Name 'Observation module status ok' -Expected 'ok' -Actual $ob.Output.status
Assert-FmpEqual -Name '30 s / 5 s = 6 intervals' -Expected 6 -Actual $od.intervals
Assert-FmpEqual -Name 'CPU from inverse idle timer = 90%' -Expected 90.0 -Actual ([double]$od.cpu.stats.avg)
Assert-FmpEqual -Name 'CPU highShare = 1 (sustained)' -Expected 1.0 -Actual ([double]$od.cpu.stats.highShare)
Assert-FmpEqual -Name 'Pages input = 400/s from counter delta / perf seconds' -Expected 400.0 -Actual ([double]$od.memory.pagesInputPerSec.avg)
Assert-FmpEqual -Name 'Available memory 400 MB' -Expected 400.0 -Actual ([double]$od.memory.availableMB.avg)
Assert-FmpEqual -Name 'Commit pct 87.5' -Expected 87.5 -Actual ([double]$od.memory.commitPct.max)
$odDisk = @($od.disks.items)
Assert-FmpEqual -Name '_Total disk instance excluded' -Expected 1 -Actual $odDisk.Count
Assert-FmpEqual -Name 'Read latency 40 ms (average timer / base)' -Expected 40.0 -Actual ([double]$odDisk[0].readLatencyMs.avg)
Assert-FmpEqual -Name 'Write latency 10 ms' -Expected 10.0 -Actual ([double]$odDisk[0].writeLatencyMs.avg)
Assert-FmpEqual -Name 'Average queue 2 (100ns queue-length counter)' -Expected 2.0 -Actual ([double]$odDisk[0].avgQueue.avg)
Assert-FmpEqual -Name 'Read throughput 5 MB/s' -Expected 5000000.0 -Actual ([double]$odDisk[0].readBytesPerSec.avg)
$hog = @($od.processes.topCpu)[0]
Assert-FmpEqual -Name 'Top process by CPU is the hog' -Expected 'ExampleHog' -Actual $hog.name
Assert-FmpEqual -Name 'Hog uses 0.9 core on average' -Expected 0.9 -Actual ([double]$hog.avgCores)
Assert-FmpEqual -Name 'Hog = 11.25% of an 8-thread machine (banker rounding 11.2)' -Expected 11.2 -Actual ([double]$hog.avgPctOfMachine)
Assert-FmpEqual -Name 'Hog active in every interval' -Expected 1.0 -Actual ([double]$hog.activeShare)
Assert-FmpEqual -Name 'Hog private memory growth 60 MB (no leak claim, just a number)' -Expected 60.0 -Actual ([double]$hog.privateGrowth)
Assert-FmpTrue -Name 'Process records carry names only (no path/command line fields)' -Condition ((ConvertTo-FmpJsonText -Data $od.processes) -notmatch 'commandLine|executablePath|"path"')
Assert-FmpTrue -Name 'Query cost recorded' -Condition ($null -ne $od.cost -and $od.cost.snapshots -eq 7)

$obBound = Invoke-FmpIsolatedCollector -CollectorFile 'Observation.ps1' -MockScript $obsMock -InvocationScript 'Get-FmpObservationData -DurationSec 9999 -IntervalSec 0 -MaxSamples 500'
Assert-FmpTrue -Name 'Hard bounds: at most 60 intervals even when asked for more' -Condition ($obBound.Output.data.intervals -le 60 -and $obBound.Output.data.intervalSec -ge 1 -and $obBound.Output.data.requestedSec -le 300) -Detail ('intervals=' + $obBound.Output.data.intervals)

$env:FMP_CPU_FAIL_AT = '3'; $env:FMP_DISK_DENIED = '1'
$obPart = Invoke-FmpIsolatedCollector -CollectorFile 'Observation.ps1' -MockScript $obsMock -InvocationScript 'Get-FmpObservationData -DurationSec 30 -IntervalSec 5'
$env:FMP_CPU_FAIL_AT = ''; $env:FMP_DISK_DENIED = ''
Assert-FmpEqual -Name 'Interrupted CPU provider -> state error (never pass)' -Expected 'error' -Actual $obPart.Output.data.cpu.state
Assert-FmpEqual -Name 'Interrupted CPU keeps the samples taken before the failure' -Expected 2 -Actual ([int]$obPart.Output.data.cpu.stats.count)
Assert-FmpEqual -Name 'Disk denied -> access_denied' -Expected 'access_denied' -Actual $obPart.Output.data.disks.state
Assert-FmpEqual -Name 'Memory unaffected by the other failures' -Expected 'pass' -Actual $obPart.Output.data.memory.state
Assert-FmpEqual -Name 'Module reports partial, not ok' -Expected 'partial' -Actual $obPart.Output.status

$rawEdges = Invoke-FmpIsolatedCollector -CollectorFile 'Observation.ps1' -MockScript '' -InvocationScript @'
$a = @{ Timestamp_PerfTime = 100; Frequency_PerfTime = 100; Timestamp_Sys100NS = 100; PercentProcessorTime = 20
    AvgDisksecPerRead = 10; AvgDisksecPerRead_Base = 3; AvgDiskQueueLength = 10; DiskReadBytesPersec = 800 }
$b = @{ Timestamp_PerfTime = 100; Frequency_PerfTime = 100; Timestamp_Sys100NS = 200; PercentProcessorTime = 130
    AvgDisksecPerRead = 15; AvgDisksecPerRead_Base = 4; AvgDiskQueueLength = 9; DiskReadBytesPersec = 500 }
$disk = Get-FmpDiskIntervalFromRaw $a $b
$valid = Get-FmpDiskIntervalFromRaw $a @{ Timestamp_PerfTime = 300; Frequency_PerfTime = 100; Timestamp_Sys100NS = 200
    AvgDisksecPerRead = 15; AvgDisksecPerRead_Base = 4; AvgDiskQueueLength = 210; DiskReadBytesPersec = 1800; CurrentDiskQueueLength = 7 }
[ordered]@{
    impossibleCpu = Get-FmpCpuPctFromRaw $a $b
    resetCpu = Get-FmpCpuPctFromRaw $b $a
    badLatency = $disk.readLatencyMs
    equalBase = (Get-FmpDiskIntervalFromRaw $a $a).readLatencyMs
    resetQueue = $disk.avgQueue
    resetBytes = $disk.readBytesPerSec
    valid = $valid
    changedClock = Get-FmpPerfSeconds $a @{ Timestamp_PerfTime = 300; Frequency_PerfTime = 200 }
    negativeRaw = Get-FmpRawDelta @{ value = -2 } @{ value = 2 } 'value'
    exactDelta = Get-FmpRawDelta @{ value = [uint64]130000000000000001 } @{ value = [uint64]130000000000000002 } 'value'
    series = Get-FmpSeriesStats -Values @(90, $null, 92, 10) -High 85
    p90 = (Get-FmpSeriesStats -Values @(4, 70)).p90
}
'@
Assert-FmpTrue -Name 'Raw edge cases stay offline' -Condition (-not $rawEdges.Threw -and $null -eq $rawEdges.Escape) -Detail ([string]$rawEdges.Error)
$re = $rawEdges.Output
Assert-FmpTrue -Name 'Impossible CPU and reset counters produce null rates' -Condition ($null -eq $re.impossibleCpu -and $null -eq $re.resetCpu -and $null -eq $re.resetQueue -and $null -eq $re.resetBytes)
Assert-FmpTrue -Name 'Latency needs an advancing clock and completed I/O' -Condition ($null -eq $re.badLatency -and $null -eq $re.equalBase)
Assert-FmpTrue -Name 'Independent 100 Hz reference: 50 ms, 0.5 IOPS, 500 B/s, average queue 2, instant queue 7' -Condition ($re.valid.readLatencyMs -eq 50 -and $re.valid.readsPerSec -eq 0.5 -and $re.valid.readBytesPerSec -eq 500 -and $re.valid.avgQueue -eq 2 -and $re.valid.currentQueue -eq 7)
Assert-FmpTrue -Name 'Changed frequency and negative raw values invalidate the interval' -Condition ($null -eq $re.changedClock -and $null -eq $re.negativeRaw)
Assert-FmpEqual -Name 'Raw UInt64 delta preserves ticks above Double integer precision' -Expected 1 -Actual $re.exactDelta
Assert-FmpTrue -Name 'Nearest-rank p90 and invalid sample breaks a high run' -Condition ($re.p90 -eq 70 -and $re.series.count -eq 3 -and $re.series.longestHighRun -eq 1)

$invalidMock = @'
function Start-Sleep { param([int]$Seconds) }
function Get-CimInstance {
    param([string]$ClassName, [string]$Filter, [string[]]$Property, [int]$OperationTimeoutSec, $ErrorAction)
    switch ($ClassName) {
        'Win32_PerfRawData_PerfOS_Processor' { @{ PercentProcessorTime = 'invalid' } }
        'Win32_PerfRawData_PerfOS_Memory' { @{ AvailableBytes = -1; CommittedBytes = -1; CommitLimit = 100 } }
        'Win32_PerfRawData_PerfDisk_PhysicalDisk' { @{ Name = '0 C:' } }
        'Win32_PerfRawData_PerfProc_Process' { throw (New-Object System.NotSupportedException('Not supported')) }
    }
}
'@
$obInvalid = Invoke-FmpIsolatedCollector -CollectorFile 'Observation.ps1' -MockScript $invalidMock -InvocationScript 'Get-FmpObservationData -DurationSec 15 -IntervalSec 5'
Assert-FmpTrue -Name 'Invalid raw families retain unknown; unsupported provider retains its state' -Condition (-not $obInvalid.Threw -and $obInvalid.Output.data.cpu.state -eq 'unknown' -and $obInvalid.Output.data.memory.state -eq 'unknown' -and $obInvalid.Output.data.disks.state -eq 'unknown' -and $obInvalid.Output.data.processes.state -eq 'unsupported')

$procMock = @'
$script:Tick = 0
function Start-Sleep { param([int]$Seconds) }
function Get-CimInstance {
    param([string]$ClassName, [string]$Filter, [string[]]$Property, [int]$OperationTimeoutSec, $ErrorAction)
    if ($ClassName -ne 'Win32_PerfRawData_PerfProc_Process') { return }
    $i = $script:Tick++
    $ts = [uint64](130000000000000001 + $i * 50000000)
    @{ Name = $(if ($i -eq 0) { 'SameName#1' } else { 'SameName' }); IDProcess = 20; ElapsedTime = 50; Timestamp_Sys100NS = $ts
       PercentProcessorTime = @(0, 50000000, 0, 50000000)[$i]; WorkingSetPrivate = 1MB }
    @{ Name = 'SameName'; IDProcess = 21; ElapsedTime = $(if ($i -lt 2) { 20 } else { 60 }); Timestamp_Sys100NS = $ts
       PercentProcessorTime = $i * 25000000; WorkingSetPrivate = 2MB }
    @{ Name = 'MissingPid'; ElapsedTime = 100; Timestamp_Sys100NS = $ts; PercentProcessorTime = $i * 50000000; WorkingSetPrivate = 1MB }
}
'@
$procEdges = Invoke-FmpIsolatedCollector -CollectorFile 'Observation.ps1' -MockScript $procMock -InvocationScript 'Get-FmpObservationData -DurationSec 15'
$ranked = @($procEdges.Output.data.processes.topCpu)
Assert-FmpTrue -Name 'PID reuse separates lifetimes, a changing suffix preserves identity and a reset drops only its interval' -Condition (-not $procEdges.Threw -and $ranked.Count -eq 3 -and $ranked[0].avgCores -eq 1 -and $ranked[0].intervals -eq 2 -and $ranked[1].intervals -eq 1 -and $ranked[2].intervals -eq 1)

# =====================================================================
Start-FmpSuite '9. Events 2.0: boot history (by field name), Kernel-Power 41 context, access denied'
# =====================================================================
$bootMock = @'
$script:BootCase = ''
function Get-Date { return [DateTime]::new(2026, 11, 20, 12, 0, 0, [DateTimeKind]::Utc) }
function New-FmpMockEvent([int]$Id, [datetime]$At, [string]$Xml, [int]$Level = 4) {
    $o = [pscustomobject]@{ Id = $Id; Level = $Level; TimeCreated = $At; RecordId = [Guid]::NewGuid().ToString() }
    $o | Add-Member -MemberType ScriptMethod -Name ToXml -Value ([scriptblock]::Create("return '" + $Xml.Replace("'", "''") + "'"))
    return $o
}
function Get-WinEvent {
    param([hashtable]$FilterHashtable, [string]$ListLog, [int]$MaxEvents, $ErrorAction)
    if ($ListLog) {
        if ($script:BootCase -eq 'missing') { return }
        return @{ IsEnabled = ($script:BootCase -ne 'disabled') }
    }
    if ($FilterHashtable.LogName -eq 'Microsoft-Windows-Diagnostics-Performance/Operational') {
        if ($env:FMP_BOOT_DENIED) { throw (New-Object System.UnauthorizedAccessException('Access is denied')) }
        if ($script:BootCase -eq 'error') { throw 'example query failure' }
        if ($script:BootCase -eq 'empty') { return }
        $b = "<Event><EventData><Data Name='BootTsVersion'>2</Data><Data Name='BootTime'>95000</Data><Data Name='MainPathBootTime'>70000</Data><Data Name='BootPostBootTime'>25000</Data><Data Name='BootIsDegradation'>true</Data><Data Name='BootIsRebootAfterInstall'>false</Data><Data Name='BootNumStartupApps'>12</Data></EventData></Event>"
        $a = "<Event><EventData><Data Name='Name'>C:\Program Files\Example\updater.exe</Data><Data Name='FriendlyName'>Example Updater</Data><Data Name='TotalTime'>21000</Data><Data Name='DegradationTime'>18000</Data></EventData></Event>"
        return @((New-FmpMockEvent 100 ([DateTime]::new(2026, 11, 18, 7, 0, 0)) $b 3), (New-FmpMockEvent 101 ([DateTime]::new(2026, 11, 18, 7, 0, 1)) $a), (New-FmpMockEvent 101 ([DateTime]::new(2026, 11, 10, 7, 0, 1)) $a))
    }
    if ($FilterHashtable.ContainsKey('Id') -and $FilterHashtable.Id -eq 41) {
        $k = "<Event><EventData><Data Name='BugcheckCode'>0</Data><Data Name='PowerButtonTimestamp'>133500000000000000</Data><Data Name='SleepInProgress'>0</Data></EventData></Event>"
        return @(New-FmpMockEvent 41 ([DateTime]::new(2026, 11, 19, 1, 0, 0)) $k 1)
    }
    throw (New-Object System.Exception('No events were found that match the specified selection criteria.'))
}
function Get-CimInstance { param([string]$ClassName, [int]$OperationTimeoutSec, $ErrorAction) return @() }
'@
$env:FMP_BOOT_DENIED = ''
$bt = Invoke-FmpIsolatedCollector -CollectorFile 'Events.ps1' -MockScript $bootMock -InvocationScript 'Get-FmpEventData -WindowDays 30 -Full:$true -BootHistory:$true'
Assert-FmpTrue -Name 'Boot history collector ran without escape' -Condition (-not $bt.Threw -and $null -eq $bt.Escape) -Detail ([string]$bt.Error)
$bp = $bt.Output.data.bootPerformance
Assert-FmpEqual -Name 'Boot history status ok' -Expected 'ok' -Actual $bp.status
Assert-FmpEqual -Name 'One timed boot cannot establish a pattern' -Expected 'insufficient' -Actual $bp.detail
Assert-FmpEqual -Name 'BootTime parsed by field name (95 s)' -Expected 95000.0 -Actual ([double]@($bp.boots)[0].bootMs)
Assert-FmpEqual -Name 'MainPath parsed (70 s)' -Expected 70000.0 -Actual ([double]@($bp.boots)[0].mainPathMs)
Assert-FmpTrue -Name 'Degradation flag parsed' -Condition (@($bp.boots)[0].degraded -eq $true)
$ct = @($bp.contributors)[0]
Assert-FmpTrue -Name 'Contributor grouped (2x) with friendly name, no path' -Condition ($ct.count -eq 2 -and $ct.name -eq 'Example Updater' -and $ct.kind -eq 'app')
Assert-FmpTrue -Name 'No program path leaves the collector' -Condition ((ConvertTo-FmpJsonText -Data $bp) -notmatch 'Program Files')
$rc = @($bt.Output.data.restartContext.items)
Assert-FmpTrue -Name 'Kernel-Power 41 context: power button, no bugcheck' -Condition ($rc.Count -eq 1 -and $rc[0].powerButton -eq $true -and $rc[0].bugcheck -eq $false)
$env:FMP_BOOT_DENIED = '1'
$btDen = Invoke-FmpIsolatedCollector -CollectorFile 'Events.ps1' -MockScript $bootMock -InvocationScript 'Get-FmpEventData -WindowDays 7 -Full:$true -BootHistory:$true'
$env:FMP_BOOT_DENIED = ''
Assert-FmpEqual -Name 'Boot log without admin -> access_denied (no elevation attempted)' -Expected 'access_denied' -Actual $btDen.Output.data.bootPerformance.status
Assert-FmpTrue -Name 'Boot log access_denied recorded as limitation' -Condition (@($btDen.Output.limits | Where-Object { $_.key -eq 'boot_log_needs_admin' }).Count -eq 1)
foreach ($case in @{ missing = 'channel_missing'; disabled = 'channel_disabled'; empty = 'no_events'; error = 'query_error' }.GetEnumerator()) {
    $invocation = '$script:BootCase = ''' + $case.Key + '''; Get-FmpEventData -Full:$true -BootHistory:$true'
    $bootState = Invoke-FmpIsolatedCollector -CollectorFile 'Events.ps1' -MockScript $bootMock -InvocationScript $invocation
    Assert-FmpEqual -Name ('Boot channel: ' + $case.Key) -Expected $case.Value -Actual $bootState.Output.data.bootPerformance.detail
}
$btSimple = Invoke-FmpIsolatedCollector -CollectorFile 'Events.ps1' -MockScript $bootMock -InvocationScript 'Get-FmpEventData -WindowDays 7'
Assert-FmpTrue -Name 'Quick audit does not read the boot log' -Condition (-not $btSimple.Output.data.Contains('bootPerformance'))

# =====================================================================
Write-Host ''
Write-Host ('==== COLLECTOR HARNESS RESUMO: ' + $script:PassCount + ' passaram, ' + $script:FailCount + ' falharam ====')
if ($script:FailCount -gt 0) {
    foreach ($f in $script:Failures) { Write-Host ('  FAIL: ' + $f) -ForegroundColor Red }
    exit 1
}
exit 0
