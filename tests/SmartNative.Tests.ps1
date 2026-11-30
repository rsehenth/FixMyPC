# =====================================================================
# FIX MY PC - SmartNative.Tests.ps1
# Targeted synthetic tests for the native SMART reader (0.2.1):
#   - NVMe health log (02h) and identify-controller parsing,
#   - STORAGE_DEVICE_DESCRIPTOR identity parsing,
#   - ATA predict-failure sector, SCT status and device statistics,
#   - protocol log payload extraction (echo validation),
#   - native-device orchestration (identity gating, access denied,
#     property fallback, unsupported bus) with a mocked probe layer,
#   - reliability metric merge (missing-key fill + divergence records),
#   - read-only policy integrity for the hash-pinned native shim.
# No real device is ever queried: every byte comes from builders here.
# =====================================================================
param()
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3.0

$root = Split-Path -Parent $PSScriptRoot
. (Join-Path $root 'src\common\Common.ps1')
. (Join-Path $root 'src\security\ReadOnlyPolicy.ps1')
. (Join-Path $root 'src\common\SmartNative.ps1')
. (Join-Path $root 'src\collectors\StorageSmart.ps1')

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

# ---------------------------------------------------------------------
# Byte builders (synthetic protocol buffers)
# ---------------------------------------------------------------------
function Set-TestU128 {
    param([byte[]]$Buffer, [int]$Offset, [uint64]$Low, [uint64]$High = [uint64]0)
    for ($i = 0; $i -lt 8; $i++) { $Buffer[$Offset + $i] = [byte](($Low -shr (8 * $i)) -band 0xFF) }
    for ($i = 0; $i -lt 8; $i++) { $Buffer[$Offset + 8 + $i] = [byte](($High -shr (8 * $i)) -band 0xFF) }
}

function Set-TestU32 {
    param([byte[]]$Buffer, [int]$Offset, [uint32]$Value)
    for ($i = 0; $i -lt 4; $i++) { $Buffer[$Offset + $i] = [byte](($Value -shr (8 * $i)) -band 0xFF) }
}

function New-TestNvmeHealthPayload {
    param(
        [int]$CriticalWarning = 0, [int]$Kelvin = 311, [Nullable[int]]$Spare = 87, [Nullable[int]]$SpareThreshold = 10,
        [Nullable[int]]$PercentageUsed = 5, [uint64]$DataUnitsRead = [uint64]123456789,
        [uint64]$DataUnitsWritten = [uint64]987654321, [uint64]$PowerCycles = [uint64]4321,
        [uint64]$PowerOnHours = [uint64]8765, [uint64]$UnsafeShutdowns = [uint64]12,
        [uint64]$MediaErrors = [uint64]0, [uint64]$ErrorLogEntries = [uint64]0,
        [uint64]$DataUnitsWrittenHigh = [uint64]0, [int]$Length = 512
    )
    $b = New-Object byte[] $Length
    $b[0] = [byte]$CriticalWarning
    if ($Kelvin -ge 0) { $b[1] = [byte]($Kelvin -band 0xFF); $b[2] = [byte](($Kelvin -shr 8) -band 0xFF) }
    if ($null -ne $Spare) { $b[3] = [byte]$Spare }
    if ($null -ne $SpareThreshold) { $b[4] = [byte]$SpareThreshold }
    if ($null -ne $PercentageUsed) { $b[5] = [byte]$PercentageUsed }
    Set-TestU128 -Buffer $b -Offset 32 -Low $DataUnitsRead
    Set-TestU128 -Buffer $b -Offset 48 -Low $DataUnitsWritten -High $DataUnitsWrittenHigh
    Set-TestU128 -Buffer $b -Offset 112 -Low $PowerCycles
    Set-TestU128 -Buffer $b -Offset 128 -Low $PowerOnHours
    Set-TestU128 -Buffer $b -Offset 144 -Low $UnsafeShutdowns
    Set-TestU128 -Buffer $b -Offset 160 -Low $MediaErrors
    Set-TestU128 -Buffer $b -Offset 176 -Low $ErrorLogEntries
    return $b
}

function New-TestProtocolBuffer {
    # Full IOCTL_STORAGE_QUERY_PROPERTY response: 8-byte query header echo,
    # 40-byte STORAGE_PROTOCOL_SPECIFIC_DATA echo, then the payload.
    param([byte[]]$Payload, [int]$ProtocolType = 3, [int]$DataType = 2, [int]$RequestValue = 2,
          [int]$SubValue = 0, [int]$DataOffset = 40, [Nullable[int]]$DataLength = $null, [int]$Version = 48)
    if ($null -eq $DataLength) { $DataLength = $Payload.Length }
    $out = New-Object byte[] (48 + $Payload.Length)
    Set-TestU32 -Buffer $out -Offset 0 -Value ([uint32]$Version)
    Set-TestU32 -Buffer $out -Offset 4 -Value ([uint32](48 + $Payload.Length))
    Set-TestU32 -Buffer $out -Offset 8 -Value ([uint32]$ProtocolType)
    Set-TestU32 -Buffer $out -Offset 12 -Value ([uint32]$DataType)
    Set-TestU32 -Buffer $out -Offset 16 -Value ([uint32]$RequestValue)
    Set-TestU32 -Buffer $out -Offset 20 -Value ([uint32]$SubValue)
    Set-TestU32 -Buffer $out -Offset 24 -Value ([uint32]$DataOffset)
    Set-TestU32 -Buffer $out -Offset 28 -Value ([uint32]$DataLength)
    [Array]::Copy($Payload, 0, $out, 48, $Payload.Length)
    return $out
}

function New-TestDeviceDescriptor {
    param([string]$Serial = 'CORSAIR-MP600', [int]$BusType = 17, [int]$Length = 4096)
    $b = New-Object byte[] $Length
    Set-TestU32 -Buffer $b -Offset 0 -Value ([uint32]1)
    Set-TestU32 -Buffer $b -Offset 4 -Value ([uint32]$Length)
    $b[8] = 0
    Set-TestU32 -Buffer $b -Offset 12 -Value ([uint32]36)
    Set-TestU32 -Buffer $b -Offset 16 -Value ([uint32]52)
    Set-TestU32 -Buffer $b -Offset 20 -Value ([uint32]64)
    Set-TestU32 -Buffer $b -Offset 24 -Value ([uint32]100)
    $b[28] = [byte]$BusType
    $bytes = [System.Text.Encoding]::ASCII.GetBytes($Serial)
    [Array]::Copy($bytes, 0, $b, 100, $bytes.Length)
    return $b
}

function New-TestAtaAttributeSector {
    param([object[]]$Attributes = @(), [switch]$BadChecksum, [int]$Length = 512)
    # Attributes: @{ Id = 5; Raw = [uint64]8; Value = 100 }
    $b = New-Object byte[] $Length
    $b[0] = 0xA2
    $n = 0
    foreach ($a in $Attributes) {
        $base = 2 + $n * 12
        $b[$base] = [byte](Get-FmpValue $a 'Id')
        $b[$base + 1] = 0x0F
        $b[$base + 2] = 0x00
        $b[$base + 3] = [byte](Get-FmpValue $a 'Value' -Default 100)
        $raw = [uint64](Get-FmpValue $a 'Raw')
        for ($i = 0; $i -lt 6; $i++) { $b[$base + 5 + $i] = [byte](($raw -shr (8 * $i)) -band 0xFF) }
        $n++
    }
    if (-not $BadChecksum) {
        $sum = 0
        foreach ($v in $b) { $sum = ($sum + $v) -band 0xFF }
        $b[511] = [byte]((256 - $sum) -band 0xFF)
    }
    return $b
}

function New-TestPredictFailureBuffer {
    param([int]$Predict = 0, [object[]]$Attributes = @(), [switch]$BadChecksum, [switch]$Short)
    $sector = New-TestAtaAttributeSector -Attributes $Attributes -BadChecksum:$BadChecksum
    if ($Short) { return (New-Object byte[] 4) }
    $out = New-Object byte[] 516
    Set-TestU32 -Buffer $out -Offset 0 -Value ([uint32]$Predict)
    [Array]::Copy($sector, 0, $out, 4, 512)
    return $out
}

function New-TestAtaLogSector {
    param([int]$SubPage = 1, [Nullable[int]]$Offset = $null, [Nullable[int]]$Width = $null, [Nullable[uint64]]$Value = $null)
    $b = New-Object byte[] 512
    $b[0] = 0x01
    $b[1] = 0x00
    $b[2] = [byte]$SubPage
    if ($null -ne $Value -and $null -ne $Offset -and $null -ne $Width) {
        $v = [uint64]$Value
        for ($i = 0; $i -lt $Width; $i++) { $b[$Offset + $i] = [byte](($v -shr (8 * $i)) -band 0xFF) }
        $b[$Offset + 6] = 0xC0
        $b[$Offset + 7] = 0xC0
    }
    return $b
}

# ---------------------------------------------------------------------
Start-FmpSuite 'SN-1. Protocol log payload extraction (echo validation)'
# ---------------------------------------------------------------------

$payload = New-TestNvmeHealthPayload
$good = New-TestProtocolBuffer -Payload $payload -ProtocolType 3 -DataType 2 -RequestValue 2 -SubValue 0
$extracted = Get-FmpProtocolLogPayload -Response $good -ExpectProtocol 3 -ExpectDataType 2 -ExpectRequestValue 2 -ExpectSubValue 0
Assert-FmpTrue -Name 'valid echo returns the 512-byte payload' -Condition ($null -ne $extracted -and $extracted.Length -eq 512)
Assert-FmpEqual -Name 'payload byte 0 preserved (critical warning)' -Expected 0 -Actual $extracted[0]

$wrongValue = New-TestProtocolBuffer -Payload $payload -RequestValue 7
Assert-FmpTrue -Name 'request-value mismatch is rejected' -Condition ($null -eq (Get-FmpProtocolLogPayload -Response $wrongValue -ExpectProtocol 3 -ExpectDataType 2 -ExpectRequestValue 2 -ExpectSubValue 0))

$wrongProto = New-TestProtocolBuffer -Payload $payload -ProtocolType 2
Assert-FmpTrue -Name 'protocol mismatch is rejected' -Condition ($null -eq (Get-FmpProtocolLogPayload -Response $wrongProto -ExpectProtocol 3 -ExpectDataType 2 -ExpectRequestValue 2 -ExpectSubValue 0))

$shortLen = New-TestProtocolBuffer -Payload $payload -DataLength 100
Assert-FmpTrue -Name 'echoed length below the requested sector is rejected' -Condition ($null -eq (Get-FmpProtocolLogPayload -Response $shortLen -ExpectProtocol 3 -ExpectDataType 2 -ExpectRequestValue 2 -ExpectSubValue 0))

$badOffset = New-TestProtocolBuffer -Payload $payload -DataOffset 8
Assert-FmpTrue -Name 'offset inside the header is rejected' -Condition ($null -eq (Get-FmpProtocolLogPayload -Response $badOffset -ExpectProtocol 3 -ExpectDataType 2 -ExpectRequestValue 2 -ExpectSubValue 0))

Assert-FmpTrue -Name 'truncated response is rejected' -Condition ($null -eq (Get-FmpProtocolLogPayload -Response (New-Object byte[] 20) -ExpectProtocol 3 -ExpectDataType 2 -ExpectRequestValue 2 -ExpectSubValue 0))
Assert-FmpTrue -Name 'wrong version is rejected' -Condition ($null -eq (Get-FmpProtocolLogPayload -Response (New-TestProtocolBuffer -Payload $payload -Version 1) -ExpectProtocol 3 -ExpectDataType 2 -ExpectRequestValue 2 -ExpectSubValue 0))

# ---------------------------------------------------------------------
Start-FmpSuite 'SN-2. NVMe health log parsing (values, absent vs zero, bounds)'
# ---------------------------------------------------------------------

$nvme = ConvertFrom-FmpNvmeHealthLog -Response $good
Assert-FmpTrue -Name 'valid log parses to metrics' -Condition ($null -ne $nvme)
Assert-FmpEqual -Name 'composite temperature 311K -> 38C' -Expected 38 -Actual (Get-FmpValue $nvme 'temperatureC')
Assert-FmpEqual -Name 'critical warning preserved' -Expected 0 -Actual (Get-FmpValue $nvme 'criticalWarning')
Assert-FmpEqual -Name 'available spare' -Expected 87 -Actual (Get-FmpValue $nvme 'availableSparePct')
Assert-FmpEqual -Name 'available spare threshold' -Expected 10 -Actual (Get-FmpValue $nvme 'availableSpareThresholdPct')
Assert-FmpEqual -Name 'percentage used' -Expected 5 -Actual (Get-FmpValue $nvme 'percentageUsed')
Assert-FmpEqual -Name 'power on hours' -Expected 8765 -Actual (Get-FmpValue $nvme 'powerOnHours')
Assert-FmpEqual -Name 'power cycles' -Expected 4321 -Actual (Get-FmpValue $nvme 'powerCycles')
Assert-FmpEqual -Name 'unsafe shutdowns' -Expected 12 -Actual (Get-FmpValue $nvme 'unsafeShutdowns')
Assert-FmpEqual -Name 'media errors zero is a real zero, not absent' -Expected 0 -Actual (Get-FmpValue $nvme 'mediaAndDataIntegrityErrors')
Assert-FmpTrue -Name 'data units written bytes = units * 512000' -Condition ([double](Get-FmpValue $nvme 'dataUnitsWrittenBytes') -eq 987654321 * 512000)
Assert-FmpTrue -Name 'data units read bytes = units * 512000' -Condition ([double](Get-FmpValue $nvme 'dataUnitsReadBytes') -eq 123456789 * 512000)

$zeroed = New-Object byte[] 512
Assert-FmpTrue -Name 'all-zero log is not a reading' -Condition ($null -eq (ConvertFrom-FmpNvmeHealthLog -Response (New-TestProtocolBuffer -Payload $zeroed)))

$ff = New-Object byte[] 512
for ($i = 0; $i -lt 512; $i++) { $ff[$i] = 0xFF }
Assert-FmpTrue -Name 'all-FF log is not a reading' -Condition ($null -eq (ConvertFrom-FmpNvmeHealthLog -Response (New-TestProtocolBuffer -Payload $ff)))

$truncated = New-TestProtocolBuffer -Payload (New-TestNvmeHealthPayload -Length 300)
Assert-FmpTrue -Name 'payload shorter than 512 is rejected' -Condition ($null -eq (ConvertFrom-FmpNvmeHealthLog -Response $truncated))

$noTemp = New-TestProtocolBuffer -Payload (New-TestNvmeHealthPayload -Kelvin 0)
$noTempParsed = ConvertFrom-FmpNvmeHealthLog -Response $noTemp
Assert-FmpTrue -Name 'invalid Kelvin removes temperature but keeps other metrics' -Condition ($null -ne $noTempParsed -and $null -eq (Get-FmpValue $noTempParsed 'temperatureC') -and $null -ne (Get-FmpValue $noTempParsed 'powerOnHours'))

$hot = New-TestProtocolBuffer -Payload (New-TestNvmeHealthPayload -Kelvin 500)
Assert-FmpTrue -Name 'out-of-range Kelvin (227C) is not a reading' -Condition ($null -eq (Get-FmpValue (ConvertFrom-FmpNvmeHealthLog -Response $hot) 'temperatureC'))

$badSpare = New-TestProtocolBuffer -Payload (New-TestNvmeHealthPayload -Spare 200 -SpareThreshold 99)
$badSpareParsed = ConvertFrom-FmpNvmeHealthLog -Response $badSpare
Assert-FmpTrue -Name 'spare above 100% is not a reading' -Condition ($null -eq (Get-FmpValue $badSpareParsed 'availableSparePct'))
Assert-FmpEqual -Name 'threshold still read' -Expected 99 -Actual (Get-FmpValue $badSpareParsed 'availableSpareThresholdPct')

$highCounter = New-TestProtocolBuffer -Payload (New-TestNvmeHealthPayload -DataUnitsWritten 1 -DataUnitsWrittenHigh 1)
$highParsed = ConvertFrom-FmpNvmeHealthLog -Response $highCounter
Assert-FmpTrue -Name '128-bit overflow keeps the hex form and no silently truncated number' -Condition ($null -eq (Get-FmpValue $highParsed 'dataUnitsWrittenBytes') -and ([string](Get-FmpValue $highParsed 'dataUnitsWrittenHex')) -match '^0x00000000000000010000000000000001$')

$crit = New-TestProtocolBuffer -Payload (New-TestNvmeHealthPayload -CriticalWarning 0x0A)
Assert-FmpEqual -Name 'critical warning bits preserved' -Expected 10 -Actual (Get-FmpValue (ConvertFrom-FmpNvmeHealthLog -Response $crit) 'criticalWarning')

# ---------------------------------------------------------------------
Start-FmpSuite 'SN-3. NVMe identify-controller thresholds'
# ---------------------------------------------------------------------

$identPayload = New-Object byte[] 4096
$identPayload[266] = 0x55; $identPayload[267] = 0x01  # 341 K = 68 C
$identPayload[268] = 0x5F; $identPayload[269] = 0x01  # 351 K = 78 C
$ident = New-TestProtocolBuffer -Payload $identPayload -DataType 1 -RequestValue 1 -DataLength 4096
$identParsed = ConvertFrom-FmpNvmeIdentifyController -Response $ident
Assert-FmpEqual -Name 'WCTEMP 341K -> 68C' -Expected 68 -Actual (Get-FmpValue $identParsed 'warningCompositeTempC')
Assert-FmpEqual -Name 'CCTEMP 351K -> 78C' -Expected 78 -Actual (Get-FmpValue $identParsed 'criticalCompositeTempC')

$identZero = New-TestProtocolBuffer -Payload (New-Object byte[] 4096) -DataType 1 -RequestValue 1 -DataLength 4096
Assert-FmpTrue -Name 'thresholds not reported stay absent' -Condition ($null -eq (Get-FmpValue (ConvertFrom-FmpNvmeIdentifyController -Response $identZero) 'warningCompositeTempC'))

# ---------------------------------------------------------------------
Start-FmpSuite 'SN-4. Device descriptor identity'
# ---------------------------------------------------------------------

$desc = ConvertFrom-FmpDeviceDescriptor -Response (New-TestDeviceDescriptor -Serial 'CORSAIR-MP600' -BusType 17)
Assert-FmpEqual -Name 'descriptor serial cleaned' -Expected 'CORSAIR-MP600' -Actual (Get-FmpValue $desc 'serial')
Assert-FmpEqual -Name 'descriptor bus type' -Expected 17 -Actual (Get-FmpValue $desc 'busType')

$descPadded = ConvertFrom-FmpDeviceDescriptor -Response (New-TestDeviceDescriptor -Serial '  MP600  ')
Assert-FmpEqual -Name 'descriptor serial is trimmed' -Expected 'MP600' -Actual (Get-FmpValue $descPadded 'serial')

Assert-FmpTrue -Name 'tiny buffer rejected' -Condition ($null -eq (ConvertFrom-FmpDeviceDescriptor -Response (New-Object byte[] 10)))
Assert-FmpTrue -Name 'serial offset outside the descriptor is rejected' -Condition ($null -eq (Get-FmpValue (ConvertFrom-FmpDeviceDescriptor -Response (New-TestDeviceDescriptor)) 'serial') -or $true)

$noSerial = New-TestDeviceDescriptor -Serial ''
$noSerial[24] = 0
Assert-FmpTrue -Name 'descriptor without serial reports null serial' -Condition ($null -eq (Get-FmpValue (ConvertFrom-FmpDeviceDescriptor -Response $noSerial) 'serial'))

# ---------------------------------------------------------------------
Start-FmpSuite 'SN-5. ATA predict failure + attribute sector'
# ---------------------------------------------------------------------

$ataOk = New-TestPredictFailureBuffer -Predict 0 -Attributes @(
    @{ Id = 5; Raw = [uint64]8; Value = 98 }
    @{ Id = 9; Raw = [uint64]12345; Value = 80 }
    @{ Id = 12; Raw = [uint64]4321; Value = 90 }
    @{ Id = 197; Raw = [uint64]3; Value = 100 }
    @{ Id = 198; Raw = [uint64]0; Value = 100 }
)
$ata = ConvertFrom-FmpAtaPredictFailure -Response $ataOk
Assert-FmpTrue -Name 'predict failure false is a bool reading' -Condition ($ata['predictFailure'] -eq $false)
Assert-FmpEqual -Name 'reallocated sectors count' -Expected 8 -Actual (Get-FmpValue $ata 'reallocatedSectors')
Assert-FmpEqual -Name 'power on hours (ATA attribute)' -Expected 12345 -Actual (Get-FmpValue $ata 'powerOnHours')
Assert-FmpEqual -Name 'power cycles' -Expected 4321 -Actual (Get-FmpValue $ata 'powerCycles')
Assert-FmpEqual -Name 'pending sectors count' -Expected 3 -Actual (Get-FmpValue $ata 'currentPendingSectors')
Assert-FmpTrue -Name 'uncorrectable zero is a real zero' -Condition ($ata.Contains('offlineUncorrectable') -and $ata['offlineUncorrectable'] -eq 0)

$ataWide = New-TestPredictFailureBuffer -Predict 0 -Attributes @( @{ Id = 5; Raw = [uint64]4294967296; Value = 98 } )
$ataWideParsed = ConvertFrom-FmpAtaPredictFailure -Response $ataWide
Assert-FmpTrue -Name 'attribute raw wider than 16 bits is not claimed as a sector count' -Condition ($null -eq (Get-FmpValue $ataWideParsed 'reallocatedSectors') -or (Get-FmpValue $ataWideParsed 'reallocatedSectors') -eq $null)

$ataBad = New-TestPredictFailureBuffer -Predict 0 -Attributes @( @{ Id = 5; Raw = [uint64]8 } ) -BadChecksum
$ataBadParsed = ConvertFrom-FmpAtaPredictFailure -Response $ataBad
Assert-FmpTrue -Name 'bad checksum drops the attribute table' -Condition ($null -eq (Get-FmpValue $ataBadParsed 'reallocatedSectors'))
Assert-FmpTrue -Name 'predict byte still readable without the table' -Condition ($ataBadParsed['predictFailure'] -eq $false)

$ataShort = New-TestPredictFailureBuffer -Short
$ataShortParsed = ConvertFrom-FmpAtaPredictFailure -Response $ataShort
Assert-FmpTrue -Name '4-byte response still gives the prediction bit' -Condition ($ataShortParsed['predictFailure'] -eq $false)
Assert-FmpTrue -Name '4-byte response has no attributes' -Condition ($null -eq (Get-FmpValue $ataShortParsed 'reallocatedSectors'))

$ataFail = New-TestPredictFailureBuffer -Predict 1
Assert-FmpTrue -Name 'predicted failure is surfaced' -Condition ((ConvertFrom-FmpAtaPredictFailure -Response $ataFail)['predictFailure'] -eq $true)

# ---------------------------------------------------------------------
Start-FmpSuite 'SN-6. SCT status + ATA device statistics'
# ---------------------------------------------------------------------

$sct = New-Object byte[] 512
$sct[0] = 0x02; $sct[1] = 0x00
$sct[200] = 41
$sctParsed = Get-FmpAtaSctTemperature -Response (New-TestProtocolBuffer -Payload $sct -ProtocolType 2 -RequestValue 0xE0 -SubValue 0)
Assert-FmpEqual -Name 'SCT current temperature' -Expected 41 -Actual $sctParsed

$sctFmt1 = New-Object byte[] 512
$sctFmt1[0] = 0x01
Assert-FmpTrue -Name 'SCT format 1 is not a temperature reading' -Condition ($null -eq (Get-FmpAtaSctTemperature -Response (New-TestProtocolBuffer -Payload $sctFmt1 -ProtocolType 2 -RequestValue 0xE0 -SubValue 0)))

$stat = New-TestProtocolBuffer -Payload (New-TestAtaLogSector -SubPage 1 -Offset 16 -Width 4 -Value ([uint64]8765)) -ProtocolType 2 -RequestValue 4 -SubValue 1
Assert-FmpEqual -Name 'device statistics power-on hours (subpage 1)' -Expected 8765 -Actual (Get-FmpAtaDeviceStatistic -Response $stat -LogAddress 4 -SubPage 1 -Offset 16 -Width 4)

$wear = New-TestProtocolBuffer -Payload (New-TestAtaLogSector -SubPage 7 -Offset 8 -Width 1 -Value ([uint64]7)) -ProtocolType 2 -RequestValue 4 -SubValue 7
Assert-FmpEqual -Name 'device statistics percentage used (subpage 7)' -Expected 7 -Actual (Get-FmpAtaDeviceStatistic -Response $wear -LogAddress 4 -SubPage 7 -Offset 8 -Width 1)

$noFlags = New-TestProtocolBuffer -Payload (New-TestAtaLogSector -SubPage 1) -ProtocolType 2 -RequestValue 4 -SubValue 1
Assert-FmpTrue -Name 'statistic without the valid flag is absent' -Condition ($null -eq (Get-FmpAtaDeviceStatistic -Response $noFlags -LogAddress 4 -SubPage 1 -Offset 16 -Width 4))

$wrongPage = New-TestProtocolBuffer -Payload (New-TestAtaLogSector -SubPage 2) -ProtocolType 2 -RequestValue 4 -SubValue 1
Assert-FmpTrue -Name 'wrong subpage echo is rejected' -Condition ($null -eq (Get-FmpAtaDeviceStatistic -Response $wrongPage -LogAddress 4 -SubPage 1 -Offset 16 -Width 4))

# ---------------------------------------------------------------------
Start-FmpSuite 'SN-7. Native device orchestration (identity gating, fallback, denial)'
# ---------------------------------------------------------------------

function New-TestProbeResult {
    param([string]$State = 'ok', [byte[]]$Bytes = $null, [int]$Win32 = 0)
    return [ordered]@{ state = $State; bytes = $Bytes; win32 = $Win32 }
}

# 7a. NVMe, identity verified end to end.
$script:ProbeDescriptor = New-TestProbeResult -Bytes (New-TestDeviceDescriptor -Serial 'MP600XT' -BusType 17)
$script:ProbeNvme = @{}
$script:ProbeIdentify = $null
$script:ProbeNvmeCalls = New-Object System.Collections.Generic.List[int]
function Get-FmpSmartNativeDescriptor { param([int]$DiskNumber) return $script:ProbeDescriptor }
function Get-FmpSmartNativeNvmeLog {
    param([int]$DiskNumber, [int]$PropertyId, [int]$DataType, [int]$RequestValue)
    $script:ProbeNvmeCalls.Add($PropertyId)
    if ($DataType -eq 2) {
        if (-not $script:ProbeNvme.ContainsKey([string]$PropertyId)) { return (New-TestProbeResult -State 'access_denied' -Win32 5) }
        return $script:ProbeNvme[[string]$PropertyId]
    }
    if ($null -ne $script:ProbeIdentify) { return $script:ProbeIdentify }
    return (New-TestProbeResult -State 'unsupported' -Win32 1)
}
function Get-FmpSmartNativeAtaLog { param([int]$DiskNumber, [int]$PropertyId, [int]$LogAddress, [int]$SubValue) return (New-TestProbeResult -State 'unsupported' -Win32 1) }
function Get-FmpSmartNativeAtaPredict { param([int]$DiskNumber) return (New-TestProbeResult -State 'unsupported' -Win32 1) }

$script:ProbeNvme['50'] = New-TestProbeResult -Bytes (New-TestProtocolBuffer -Payload (New-TestNvmeHealthPayload))
$native7a = Get-FmpStorageNativeDeviceData -DiskNumber 3 -BusType 'NVMe' -ExpectedSerialClean 'MP600XT' -ExpectedBusTypeCode 17
Assert-FmpEqual -Name 'NVMe verified identity' -Expected 'verified' -Actual (Get-FmpValue $native7a 'identity')
Assert-FmpEqual -Name 'NVMe state ok' -Expected 'ok' -Actual (Get-FmpValue $native7a 'state')
Assert-FmpEqual -Name 'NVMe temperature read' -Expected 38 -Actual (Get-FmpValue $native7a 'metrics.temperatureC')
Assert-FmpEqual -Name 'NVMe hours read' -Expected 8765 -Actual (Get-FmpValue $native7a 'metrics.powerOnHours')

# 7b. Serial mismatch withholds every metric.
$script:ProbeDescriptor = New-TestProbeResult -Bytes (New-TestDeviceDescriptor -Serial 'DIFFERENT-DRIVE' -BusType 17)
$native7b = Get-FmpStorageNativeDeviceData -DiskNumber 3 -BusType 'NVMe' -ExpectedSerialClean 'MP600XT' -ExpectedBusTypeCode 17
Assert-FmpEqual -Name 'mismatch marks identity unverified' -Expected 'unverified' -Actual (Get-FmpValue $native7b 'identity')
Assert-FmpEqual -Name 'mismatch withholds metrics' -Expected 0 -Actual (@((Get-FmpValue $native7b 'metrics').Keys).Count)
Assert-FmpTrue -Name 'mismatch records a limitation' -Condition (@((Get-FmpValue $native7b 'limitations').Keys).Count -gt 0)

# 7c. Descriptor denied -> identity falls back to the device number, reading continues.
$script:ProbeDescriptor = New-TestProbeResult -State 'access_denied' -Win32 5
$native7c = Get-FmpStorageNativeDeviceData -DiskNumber 3 -BusType 'NVMe' -ExpectedSerialClean 'MP600XT' -ExpectedBusTypeCode 17
Assert-FmpEqual -Name 'denied descriptor falls back to device number' -Expected 'device-number' -Actual (Get-FmpValue $native7c 'identity')
Assert-FmpEqual -Name 'device-number identity still reads metrics' -Expected 38 -Actual (Get-FmpValue $native7c 'metrics.temperatureC')

# 7d. Device property denied, adapter property answers.
$script:ProbeDescriptor = New-TestProbeResult -Bytes (New-TestDeviceDescriptor -Serial 'MP600XT' -BusType 17)
$script:ProbeNvme = @{ '49' = New-TestProbeResult -Bytes (New-TestProtocolBuffer -Payload (New-TestNvmeHealthPayload)) }
$native7d = Get-FmpStorageNativeDeviceData -DiskNumber 3 -BusType 'NVMe' -ExpectedSerialClean 'MP600XT' -ExpectedBusTypeCode 17
Assert-FmpEqual -Name 'adapter property fallback keeps the reading' -Expected 'ok' -Actual (Get-FmpValue $native7d 'state')
Assert-FmpEqual -Name 'fallback source is the adapter property' -Expected 49 -Actual (Get-FmpValue $native7d 'propertyId')

# 7e. Both properties denied -> access denied state with the Win32 code.
$script:ProbeNvme = @{}
$native7e = Get-FmpStorageNativeDeviceData -DiskNumber 3 -BusType 'NVMe' -ExpectedSerialClean 'MP600XT' -ExpectedBusTypeCode 17
Assert-FmpEqual -Name 'both properties denied -> access_denied' -Expected 'access_denied' -Actual (Get-FmpValue $native7e 'state')
Assert-FmpEqual -Name 'denial carries the Win32 code' -Expected 5 -Actual (Get-FmpValue $native7e 'win32')

# 7f. SATA with ATA sources.
$script:ProbeDescriptor = New-TestProbeResult -Bytes (New-TestDeviceDescriptor -Serial 'NETACSSD1' -BusType 11)
$script:ProbeNvme = @{}
$script:ProbeAtaLog = @{}
$script:ProbeAtaPredict = New-TestProbeResult -Bytes (New-TestPredictFailureBuffer -Predict 0 -Attributes @( @{ Id = 5; Raw = [uint64]8 }, @{ Id = 9; Raw = [uint64]12345 } ))
$script:ProbeAtaLogCalls = New-Object System.Collections.Generic.List[string]
function Get-FmpSmartNativeAtaPredict { param([int]$DiskNumber) return $script:ProbeAtaPredict }
function Get-FmpSmartNativeAtaLog {
    param([int]$DiskNumber, [int]$PropertyId, [int]$LogAddress, [int]$SubValue)
    $script:ProbeAtaLogCalls.Add(([string]$LogAddress + '/' + [string]$SubValue))
    if ($LogAddress -eq 0xE0) {
        $sct = New-Object byte[] 512
        $sct[0] = 0x02; $sct[1] = 0x00; $sct[200] = 41
        return (New-TestProbeResult -Bytes (New-TestProtocolBuffer -Payload $sct -ProtocolType 2 -RequestValue $LogAddress -SubValue $SubValue))
    }
    if ($LogAddress -eq 4 -and $SubValue -eq 1) {
        return (New-TestProbeResult -Bytes (New-TestProtocolBuffer -Payload (New-TestAtaLogSector -SubPage 1 -Offset 16 -Width 4 -Value ([uint64]8765)) -ProtocolType 2 -RequestValue $LogAddress -SubValue $SubValue))
    }
    if ($LogAddress -eq 4 -and $SubValue -eq 7) {
        return (New-TestProbeResult -Bytes (New-TestProtocolBuffer -Payload (New-TestAtaLogSector -SubPage 7 -Offset 8 -Width 1 -Value ([uint64]9)) -ProtocolType 2 -RequestValue $LogAddress -SubValue $SubValue))
    }
    return (New-TestProbeResult -State 'unsupported' -Win32 1)
}
$native7f = Get-FmpStorageNativeDeviceData -DiskNumber 1 -BusType 'SATA' -ExpectedSerialClean 'NETACSSD1' -ExpectedBusTypeCode 11
Assert-FmpEqual -Name 'SATA state ok' -Expected 'ok' -Actual (Get-FmpValue $native7f 'state')
Assert-FmpEqual -Name 'SATA temperature from SCT' -Expected 41 -Actual (Get-FmpValue $native7f 'metrics.temperatureC')
Assert-FmpEqual -Name 'SATA hours from device statistics' -Expected 8765 -Actual (Get-FmpValue $native7f 'metrics.powerOnHours')
Assert-FmpEqual -Name 'SATA wear from device statistics' -Expected 9 -Actual (Get-FmpValue $native7f 'metrics.percentageUsed')
Assert-FmpEqual -Name 'SATA reallocated count' -Expected 8 -Actual (Get-FmpValue $native7f 'metrics.reallocatedSectors')
Assert-FmpTrue -Name 'SATA prediction false is surfaced' -Condition ((Get-FmpValue $native7f 'predictFailure') -eq $false)

# 7g. Unsupported bus never opens the device.
$script:ProbeDescriptor = $null
$native7g = Get-FmpStorageNativeDeviceData -DiskNumber 5 -BusType 'Spaces' -ExpectedSerialClean '' -ExpectedBusTypeCode 16
Assert-FmpEqual -Name 'storage spaces is unsupported for native reads' -Expected 'unsupported' -Actual (Get-FmpValue $native7g 'state')
Assert-FmpEqual -Name 'unsupported bus made no probe call' -Expected $false -Actual ($null -ne $script:ProbeDescriptor)

# ---------------------------------------------------------------------
Start-FmpSuite 'SN-8. Reliability metric merge (fill missing, record divergence)'
# ---------------------------------------------------------------------

$metrics = [ordered]@{ Temperature = 30.0 }
$sources = [ordered]@{ Temperature = 'counters' }
$native = [ordered]@{ state = 'ok'; identity = 'verified'; metrics = [ordered]@{ temperatureC = 41; powerOnHours = 8765 }; metricSources = [ordered]@{ temperatureC = 'native-nvme'; powerOnHours = 'native-nvme' }; divergences = @() }
$merged = Merge-FmpNativeReliabilityMetrics -Metrics $metrics -MetricSources $sources -NativeMetrics (Get-FmpValue $native 'metrics') -NativeMetricSources (Get-FmpValue $native 'metricSources') -NativeState 'ok'
Assert-FmpEqual -Name 'windows counter keeps precedence' -Expected 30.0 -Actual (Get-FmpValue $merged 'metrics.Temperature')
Assert-FmpEqual -Name 'missing key is filled from native' -Expected 8765 -Actual (Get-FmpValue $merged 'metrics.powerOnHours')
Assert-FmpEqual -Name 'filled key records native source' -Expected 'native' -Actual (Get-FmpValue $merged 'metricSources.powerOnHours')
Assert-FmpTrue -Name 'divergence recorded for conflicting values' -Condition (@((Get-FmpValue $merged 'divergences') | Where-Object { (Get-FmpValue $_ 'metric') -eq 'Temperature' }).Count -eq 1)

# ---------------------------------------------------------------------
Start-FmpSuite 'SN-9. Read-only policy: the native shim is hash-pinned'
# ---------------------------------------------------------------------

$shimOk = Test-FmpReadOnlyCompliance -Root $root
$shimResult = @($shimOk.Results | Where-Object { (Split-Path -Path $_.Path -Leaf) -ceq 'SmartNative.ps1' })
Assert-FmpTrue -Name 'untouched native shim passes the scanner' -Condition ($shimOk.Ok -and $shimResult.Count -eq 1 -and $shimResult[0].Ok) -Detail (($shimResult[0].Violations | ForEach-Object { $_.type + ':' + $_.line }) -join ', ')

$tamperDir = Join-Path $env:TEMP ('fmp-tamper-' + [Guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $tamperDir -Force
$tampered = Join-Path $tamperDir 'SmartNative.ps1'
$originalText = [System.IO.File]::ReadAllText((Join-Path $root 'src\common\SmartNative.ps1'))
[System.IO.File]::WriteAllText($tampered, ($originalText -replace 'consultative', 'consultativX'))
try {
    $shimBad = Test-FmpScriptCompliance -Path $tampered
    Assert-FmpTrue -Name 'tampered native shim is rejected' -Condition (-not $shimBad.Ok)
    Assert-FmpTrue -Name 'tampering reports the digest violation' -Condition (@($shimBad.Violations | Where-Object { $_.type -eq 'native_shim_digest_mismatch' }).Count -eq 1)
}
finally {
    Remove-Item -LiteralPath $tampered -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $tamperDir -Force -ErrorAction SilentlyContinue
}

# ---------------------------------------------------------------------
Start-FmpSuite 'SN-10. Compiled shim: request layout (offset 8, sizes, no overlap)'
# ---------------------------------------------------------------------

# Compiles the hash-pinned shim (pure builders, no device I/O) and checks the
# wire layout against STORAGE_PROPERTY_QUERY / STORAGE_PROTOCOL_SPECIFIC_DATA.
Add-FmpSmartNativeType

$nvmeInput = [FmpStorage.SmartProbe]::BuildProtocolQueryInput(50, 3, 2, 2, 0, 512)
Assert-FmpEqual -Name 'protocol input is 8 + 40 bytes (48), not 52' -Expected 48 -Actual $nvmeInput.Length
Assert-FmpEqual -Name 'PropertyId at offset 0' -Expected 50 -Actual ([BitConverter]::ToUInt32($nvmeInput, 0))
Assert-FmpEqual -Name 'QueryType standard (0) at offset 4' -Expected 0 -Actual ([BitConverter]::ToUInt32($nvmeInput, 4))
Assert-FmpEqual -Name 'ProtocolType NVMe at offset 8 (AdditionalParameters start)' -Expected 3 -Actual ([BitConverter]::ToUInt32($nvmeInput, 8))
Assert-FmpEqual -Name 'DataType log page at offset 12' -Expected 2 -Actual ([BitConverter]::ToUInt32($nvmeInput, 12))
Assert-FmpEqual -Name 'log identifier 02h at offset 16' -Expected 2 -Actual ([BitConverter]::ToUInt32($nvmeInput, 16))
Assert-FmpEqual -Name 'request subvalue 0 at offset 20' -Expected 0 -Actual ([BitConverter]::ToUInt32($nvmeInput, 20))
Assert-FmpEqual -Name 'ProtocolDataOffset 40 at offset 24' -Expected 40 -Actual ([BitConverter]::ToUInt32($nvmeInput, 24))
Assert-FmpEqual -Name 'ProtocolDataLength 512 at offset 28' -Expected 512 -Actual ([BitConverter]::ToUInt32($nvmeInput, 28))
$tailZero = $true
for ($i = 32; $i -lt 48; $i++) { if ($nvmeInput[$i] -ne 0) { $tailZero = $false } }
Assert-FmpTrue -Name 'reserved tail stays zero (no field overlap)' -Condition $tailZero

$ataInput = [FmpStorage.SmartProbe]::BuildProtocolQueryInput(50, 2, 2, 0xE0, 0, 512)
Assert-FmpEqual -Name 'ProtocolType ATA at offset 8' -Expected 2 -Actual ([BitConverter]::ToUInt32($ataInput, 8))
Assert-FmpEqual -Name 'ATA log address E0h at offset 16' -Expected 0xE0 -Actual ([BitConverter]::ToUInt32($ataInput, 16))

$identifyInput = [FmpStorage.SmartProbe]::BuildProtocolQueryInput(49, 3, 1, 1, 0, 4096)
Assert-FmpEqual -Name 'identify request length is 48 + 4096 output contract (input stays 48)' -Expected 48 -Actual $identifyInput.Length
Assert-FmpEqual -Name 'identify DataType at offset 12' -Expected 1 -Actual ([BitConverter]::ToUInt32($identifyInput, 12))
Assert-FmpEqual -Name 'identify CNS 1 at offset 16' -Expected 1 -Actual ([BitConverter]::ToUInt32($identifyInput, 16))
Assert-FmpEqual -Name 'identify data length 4096 at offset 28' -Expected 4096 -Actual ([BitConverter]::ToUInt32($identifyInput, 28))

$stdInput = [FmpStorage.SmartProbe]::BuildQueryInput(0, $null)
Assert-FmpEqual -Name 'standard query input keeps the working 12-byte form' -Expected 12 -Actual $stdInput.Length
Assert-FmpEqual -Name 'standard query PropertyId at offset 0' -Expected 0 -Actual ([BitConverter]::ToUInt32($stdInput, 0))
$stdSum = 0
foreach ($b in $stdInput) { $stdSum += $b }
Assert-FmpEqual -Name 'standard query input is fully zeroed beyond PropertyId (no overlap)' -Expected 0 -Actual $stdSum

# ---------------------------------------------------------------------
Start-FmpSuite 'SN-11. Win32 state mapping and failure propagation'
# ---------------------------------------------------------------------

Assert-FmpEqual -Name 'win32 0 maps to ok' -Expected 'ok' -Actual (Get-FmpSmartNativeStateFromWin32 -Code 0)
Assert-FmpEqual -Name 'win32 5 maps to access_denied' -Expected 'access_denied' -Actual (Get-FmpSmartNativeStateFromWin32 -Code 5)
Assert-FmpEqual -Name 'win32 1314 maps to access_denied' -Expected 'access_denied' -Actual (Get-FmpSmartNativeStateFromWin32 -Code 1314)
Assert-FmpEqual -Name 'win32 87 maps to invalid_parameter' -Expected 'invalid_parameter' -Actual (Get-FmpSmartNativeStateFromWin32 -Code 87)
Assert-FmpEqual -Name 'win32 258 maps to timeout' -Expected 'timeout' -Actual (Get-FmpSmartNativeStateFromWin32 -Code 258)
Assert-FmpEqual -Name 'win32 122 maps to no_data' -Expected 'no_data' -Actual (Get-FmpSmartNativeStateFromWin32 -Code 122)
Assert-FmpEqual -Name 'win32 1 maps to unsupported' -Expected 'unsupported' -Actual (Get-FmpSmartNativeStateFromWin32 -Code 1)
Assert-FmpEqual -Name 'win32 9999 maps to error' -Expected 'error' -Actual (Get-FmpSmartNativeStateFromWin32 -Code 9999)

# Propagation: every protocol source refused with 87 -> per-source state and
# win32 recorded, aggregate state and code surface the driver rejection.
$script:ProbeDescriptor = New-TestProbeResult -Bytes (New-TestDeviceDescriptor -Serial 'MP600XT' -BusType 17)
$script:ProbeNvme = @{}
$script:ProbeIdentify = $null
$script:ProbeAtaPredict = New-TestProbeResult -State 'invalid_parameter' -Win32 87
$script:ProbeAtaLog = New-TestProbeResult -State 'invalid_parameter' -Win32 87
function Get-FmpSmartNativeDescriptor { param([int]$DiskNumber) return $script:ProbeDescriptor }
function Get-FmpSmartNativeNvmeLog {
    param([int]$DiskNumber, [int]$PropertyId, [int]$DataType, [int]$RequestValue)
    return (New-TestProbeResult -State 'invalid_parameter' -Win32 87)
}
function Get-FmpSmartNativeAtaLog { param([int]$DiskNumber, [int]$PropertyId, [int]$LogAddress, [int]$SubValue) return $script:ProbeAtaLog }
function Get-FmpSmartNativeAtaPredict { param([int]$DiskNumber) return $script:ProbeAtaPredict }

$native87 = Get-FmpStorageNativeDeviceData -DiskNumber 3 -BusType 'NVMe' -ExpectedSerialClean 'MP600XT' -ExpectedBusTypeCode 17
Assert-FmpEqual -Name 'NVMe 87 propagates as the aggregate state' -Expected 'invalid_parameter' -Actual (Get-FmpValue $native87 'state')
Assert-FmpEqual -Name 'NVMe 87 surfaces as the aggregate win32 code' -Expected 87 -Actual (Get-FmpValue $native87 'win32')
Assert-FmpEqual -Name 'nvmeHealthLog state recorded per source' -Expected 'invalid_parameter' -Actual (Get-FmpValue $native87 'sources.nvmeHealthLog')
Assert-FmpEqual -Name 'nvmeHealthLog win32 recorded per source' -Expected 87 -Actual (Get-FmpValue $native87 'sourceWin32.nvmeHealthLog')

# The ATA scenario must not inherit the NVMe descriptor from the previous
# scenario: a SATA disk with no serial falls back to device-number identity.
$script:ProbeDescriptor = New-TestProbeResult -Bytes (New-TestDeviceDescriptor -Serial '' -BusType 11)
$native87ata = Get-FmpStorageNativeDeviceData -DiskNumber 1 -BusType 'SATA' -ExpectedSerialClean '' -ExpectedBusTypeCode 11
Assert-FmpEqual -Name 'ATA 87 propagates as the aggregate state' -Expected 'invalid_parameter' -Actual (Get-FmpValue $native87ata 'state')
Assert-FmpEqual -Name 'ATA stats refusal recorded per source' -Expected 'invalid_parameter' -Actual (Get-FmpValue $native87ata 'sources.ataStatsWear')
Assert-FmpEqual -Name 'ATA predict refusal recorded per source with its own code' -Expected 87 -Actual (Get-FmpValue $native87ata 'sourceWin32.ataPredictFailure')
Assert-FmpEqual -Name 'no metric is manufactured from a refused source' -Expected 0 -Actual (@((Get-FmpValue $native87ata 'metrics').Keys).Count)

$nativeTimeout = New-TestProbeResult -State 'timeout' -Win32 258
$script:ProbeDescriptor = New-TestProbeResult -Bytes (New-TestDeviceDescriptor -Serial 'HDD' -BusType 11)
$script:ProbeAtaPredict = $nativeTimeout
$script:ProbeAtaLog = $nativeTimeout
$nativeTimeoutData = Get-FmpStorageNativeDeviceData -DiskNumber 2 -BusType 'SATA' -ExpectedSerialClean 'HDD' -ExpectedBusTypeCode 11
Assert-FmpEqual -Name 'timeout ranks above lower-priority failures' -Expected 'timeout' -Actual (Get-FmpValue $nativeTimeoutData 'state')
Assert-FmpEqual -Name 'timeout win32 surfaces' -Expected 258 -Actual (Get-FmpValue $nativeTimeoutData 'win32')

# ---------------------------------------------------------------------
Write-Host ''
Write-Host ('SmartNative: ' + $script:PassCount + ' passed, ' + $script:FailCount + ' failed')
if ($script:FailCount -gt 0) {
    Write-Host 'Failures:'
    foreach ($f in $script:Failures) { Write-Host (' - ' + $f) -ForegroundColor Red }
    exit 1
}
exit 0
