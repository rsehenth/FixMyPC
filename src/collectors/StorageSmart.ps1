# =====================================================================
# FIX MY PC - StorageSmart.ps1 (collector helper)
# Native SMART reading over the hash-pinned probe in
# src\common\SmartNative.ps1. Pure parsing + per-device orchestration:
# no cmdlet, no cmd, no network. Every byte processed here comes from
# the probe layer, and every layer validates what it receives.
#
# Sources implemented (all read-only device queries):
#   - NVMe SMART / Health Information log (identifier 02h) and Identify
#     Controller data, via IOCTL_STORAGE_QUERY_PROPERTY with
#     StorageDeviceProtocolSpecificProperty (50) and its adapter
#     equivalent (49) as fallback.
#   - ATA SMART READ DATA + status via IOCTL_STORAGE_PREDICT_FAILURE.
#   - ATA log pages via the same protocol-specific property: SCT status
#     (E0h) and Device Statistics (04h, subpages 1/5/7).
# Absent values stay absent: a zero is reported only when the device
# actually returned zero in a valid reading.
# =====================================================================

function Get-FmpProtocolLogPayload {
    # Validates the STORAGE_PROTOCOL_DATA_DESCRIPTOR echo and returns the
    # log page payload (512 bytes, or ExpectLength bytes), or $null.
    param(
        [AllowNull()][byte[]]$Response,
        [Parameter(Mandatory)][int]$ExpectProtocol,
        [Parameter(Mandatory)][int]$ExpectDataType,
        [Parameter(Mandatory)][int]$ExpectRequestValue,
        [Parameter(Mandatory)][int]$ExpectSubValue,
        [int]$ExpectLength = 512
    )
    if ($null -eq $Response -or $Response.Length -lt 48) { return $null }
    $version = [BitConverter]::ToUInt32($Response, 0)
    $size = [BitConverter]::ToUInt32($Response, 4)
    if ($version -ne 48 -or $size -lt 48) { return $null }
    if ([int][BitConverter]::ToUInt32($Response, 8) -ne $ExpectProtocol) { return $null }
    if ([int][BitConverter]::ToUInt32($Response, 12) -ne $ExpectDataType) { return $null }
    if ([int][BitConverter]::ToUInt32($Response, 16) -ne $ExpectRequestValue) { return $null }
    if ([int][BitConverter]::ToUInt32($Response, 20) -ne $ExpectSubValue) { return $null }
    $offset = [BitConverter]::ToUInt32($Response, 24)
    $dataLength = [BitConverter]::ToUInt32($Response, 28)
    if ($offset -lt 40) { return $null }
    if ($dataLength -lt [uint32]$ExpectLength) { return $null }
    if ((8 + $offset + $ExpectLength) -gt $Response.Length) { return $null }
    $start = 8 + $offset
    return [byte[]]$Response[$start..($start + $ExpectLength - 1)]
}

function Test-FmpBytePattern {
    # $true when every byte is 0 (a never-populated page) or every byte is
    # 0xFF (a rejected/erased response); neither is a reading.
    param([byte[]]$Bytes, [byte]$Value)
    foreach ($b in $Bytes) { if ($b -ne $Value) { return $false } }
    return $true
}

function Get-FmpNvmeCounter128 {
    # 128-bit little-endian NVMe counter: exact number (as decimal) when the
    # value fits in 64 bits, otherwise only the hex form. No silent truncation.
    param([Parameter(Mandatory)][byte[]]$Bytes, [Parameter(Mandatory)][int]$Offset)
    $low = [BitConverter]::ToUInt64($Bytes, $Offset)
    $high = [BitConverter]::ToUInt64($Bytes, $Offset + 8)
    $hex = ('0x{0:X16}{1:X16}' -f $high, $low)
    if ($high -eq 0) {
        return [ordered]@{ hex = $hex; value = [decimal]$low }
    }
    return [ordered]@{ hex = $hex; value = $null }
}

function ConvertFrom-FmpNvmeHealthLog {
    # NVMe SMART / Health Information log (02h) -> metric dictionary.
    param([AllowNull()][byte[]]$Response)
    $log = Get-FmpProtocolLogPayload -Response $Response -ExpectProtocol 3 -ExpectDataType 2 -ExpectRequestValue 2 -ExpectSubValue 0
    if ($null -eq $log) { return $null }
    if (Test-FmpBytePattern -Bytes $log -Value 0) { return $null }
    if (Test-FmpBytePattern -Bytes $log -Value 255) { return $null }
    $out = [ordered]@{}
    $out['criticalWarning'] = [int]$log[0]
    $kelvin = [int][BitConverter]::ToUInt16($log, 1)
    if ($kelvin -ge 273 -and $kelvin -le 423) { $out['temperatureC'] = $kelvin - 273 }
    if ($log[3] -le 100) { $out['availableSparePct'] = [int]$log[3] }
    if ($log[4] -le 100) { $out['availableSpareThresholdPct'] = [int]$log[4] }
    $out['percentageUsed'] = [int]$log[5]
    $read = Get-FmpNvmeCounter128 -Bytes $log -Offset 32
    if ($null -ne $read['value']) { $out['dataUnitsReadBytes'] = ($read['value'] * [decimal]512000) } else { $out['dataUnitsReadHex'] = $read['hex'] }
    $written = Get-FmpNvmeCounter128 -Bytes $log -Offset 48
    if ($null -ne $written['value']) { $out['dataUnitsWrittenBytes'] = ($written['value'] * [decimal]512000) } else { $out['dataUnitsWrittenHex'] = $written['hex'] }
    $cycles = Get-FmpNvmeCounter128 -Bytes $log -Offset 112
    if ($null -ne $cycles['value']) { $out['powerCycles'] = $cycles['value'] }
    $hours = Get-FmpNvmeCounter128 -Bytes $log -Offset 128
    if ($null -ne $hours['value']) { $out['powerOnHours'] = $hours['value'] }
    $unsafe = Get-FmpNvmeCounter128 -Bytes $log -Offset 144
    if ($null -ne $unsafe['value']) { $out['unsafeShutdowns'] = $unsafe['value'] }
    $media = Get-FmpNvmeCounter128 -Bytes $log -Offset 160
    if ($null -ne $media['value']) { $out['mediaAndDataIntegrityErrors'] = $media['value'] }
    $errLog = Get-FmpNvmeCounter128 -Bytes $log -Offset 176
    if ($null -ne $errLog['value']) { $out['errorLogEntries'] = $errLog['value'] }
    return $out
}

function ConvertFrom-FmpNvmeIdentifyController {
    # Identify Controller (CNS 1) -> warning/critical composite temperature
    # thresholds (WCTEMP/CCTEMP), in degrees Celsius. Absent when not reported.
    param([AllowNull()][byte[]]$Response)
    $data = Get-FmpProtocolLogPayload -Response $Response -ExpectProtocol 3 -ExpectDataType 1 -ExpectRequestValue 1 -ExpectSubValue 0 -ExpectLength 4096
    if ($null -eq $data) { return $null }
    $out = [ordered]@{}
    foreach ($spec in @(@{ key = 'warningCompositeTempC'; offset = 266 }, @{ key = 'criticalCompositeTempC'; offset = 268 })) {
        $kelvin = [int][BitConverter]::ToUInt16($data, $spec['offset'])
        if ($kelvin -gt 273 -and $kelvin -le 423) { $out[$spec['key']] = $kelvin - 273 }
    }
    if ($out.Keys.Count -eq 0) { return $null }
    return $out
}

function ConvertFrom-FmpDeviceDescriptor {
    # STORAGE_DEVICE_DESCRIPTOR -> cleaned serial number and bus type code.
    # The serial is used only for local identity matching and never enters
    # any artifact.
    param([AllowNull()][byte[]]$Response)
    if ($null -eq $Response -or $Response.Length -lt 36) { return $null }
    $size = [BitConverter]::ToUInt32($Response, 4)
    if ($size -lt 36 -or $size -gt [uint32]$Response.Length) { return $null }
    $out = [ordered]@{ serial = $null; busType = [int]$Response[28] }
    $serialOffset = [BitConverter]::ToUInt32($Response, 24)
    if ($serialOffset -ge 36 -and $serialOffset -lt $size) {
        $chars = New-Object System.Text.StringBuilder
        $i = [int]$serialOffset
        while ($i -lt $size -and $Response[$i] -ge 0x20 -and $Response[$i] -le 0x7E) {
            $null = $chars.Append([char]$Response[$i])
            $i++
        }
        $text = $chars.ToString().Trim()
        if ($text -ne '') { $out['serial'] = $text }
    }
    return $out
}

function ConvertFrom-FmpAtaPredictFailure {
    # IOCTL_STORAGE_PREDICT_FAILURE response: 4-byte status + the 512-byte
    # SMART READ DATA sector. Attributes are parsed only with a valid
    # checksum, and sector-count semantics are claimed only when the raw
    # value fits 16 bits (vendor high bytes may hold other fields).
    param([AllowNull()][byte[]]$Response)
    if ($null -eq $Response -or $Response.Length -lt 4) { return $null }
    $out = [ordered]@{ predictFailure = ([BitConverter]::ToUInt32($Response, 0) -ne 0) }
    if ($Response.Length -lt 516) { return $out }
    $sector = [byte[]]$Response[4..515]
    $idWord = [BitConverter]::ToUInt16($sector, 0)
    if ($idWord -eq 0 -or $idWord -eq 65535) { return $out }
    $sum = 0
    foreach ($b in $sector) { $sum = ($sum + $b) -band 0xFF }
    if ($sum -ne 0) { return $out }
    $seen = @{}
    for ($n = 0; $n -lt 30; $n++) {
        $base = 2 + $n * 12
        $id = [int]$sector[$base]
        if ($id -eq 0 -or $seen.ContainsKey($id)) { continue }
        $valueByte = [int]$sector[$base + 3]
        if ($valueByte -lt 1 -or $valueByte -gt 253) { continue }
        $seen[$id] = $true
        $raw = [uint64]0
        for ($i = 10; $i -ge 5; $i--) { $raw = ($raw * 256) + [uint64]$sector[$base + $i] }
        $sectorCount = $null
        if ($raw -le 65535) { $sectorCount = [long]$raw }
        switch ($id) {
            5 { if ($null -ne $sectorCount) { $out['reallocatedSectors'] = $sectorCount } }
            9 { if ($raw -le 4294967295) { $out['powerOnHours'] = [long]$raw } }
            12 { if ($raw -le 4294967295) { $out['powerCycles'] = [long]$raw } }
            197 { if ($null -ne $sectorCount) { $out['currentPendingSectors'] = $sectorCount } }
            198 { if ($null -ne $sectorCount) { $out['offlineUncorrectable'] = $sectorCount } }
            199 { if ($null -ne $sectorCount) { $out['udmaCrcErrors'] = $sectorCount } }
        }
    }
    return $out
}

function Get-FmpAtaSctTemperature {
    # SCT status return (log E0h): current temperature as a signed byte at
    # offset 200, for status formats 2 and 3.
    param([AllowNull()][byte[]]$Response)
    $log = Get-FmpProtocolLogPayload -Response $Response -ExpectProtocol 2 -ExpectDataType 2 -ExpectRequestValue 0xE0 -ExpectSubValue 0
    if ($null -eq $log) { return $null }
    $format = [BitConverter]::ToUInt16($log, 0)
    if ($format -ne 2 -and $format -ne 3) { return $null }
    $byte = [int]$log[200]
    if ($byte -gt 127) { $byte = $byte - 256 }
    if ($byte -ge -40 -and $byte -le 125) { return $byte }
    return $null
}

function Get-FmpAtaDeviceStatistic {
    # One ATA Device Statistics (log 04h) field. The 8-byte structure is
    # valid when its top flag bits (bits 62-63, the top two bits of the last
    # byte) are both set; the value is the low Width bytes.
    param(
        [AllowNull()][byte[]]$Response,
        [Parameter(Mandatory)][int]$LogAddress,
        [Parameter(Mandatory)][int]$SubPage,
        [Parameter(Mandatory)][int]$Offset,
        [int]$Width = 4
    )
    if ($Width -lt 1 -or $Width -gt 4) { return $null }
    $log = Get-FmpProtocolLogPayload -Response $Response -ExpectProtocol 2 -ExpectDataType 2 -ExpectRequestValue $LogAddress -ExpectSubValue $SubPage
    if ($null -eq $log) { return $null }
    if ([BitConverter]::ToUInt16($log, 0) -ne 1) { return $null }
    if ([int]$log[2] -ne $SubPage) { return $null }
    if (($log[$Offset + 7] -band 0xC0) -ne 0xC0) { return $null }
    $value = [long]0
    for ($i = ($Width - 1); $i -ge 0; $i--) { $value = ($value * 256) + [long]$log[$Offset + $i] }
    return $value
}

function Get-FmpNativeBusTypeCode {
    # Windows BusType string -> STORAGE_BUS_TYPE code used for routing and
    # for the descriptor cross-check. $null when not recognizable.
    param([AllowEmptyString()][string]$BusType)
    $map = @{
        'NVMe'                 = 17
        'SATA'                 = 11
        'ATA'                  = 3
        'ATAPI'                = 2
        'SAS'                  = 10
        'SCSI'                 = 1
        'USB'                  = 7
        'Storage Spaces'       = 16
        'Spaces'               = 16
        'Virtual'              = 14
        'File Backed Virtual'  = 15
        'iSCSI'                = 9
        'RAID'                 = 8
    }
    $clean = ([string]$BusType).Trim()
    if (-not $map.ContainsKey($clean)) { return $null }
    return [int]$map[$clean]
}

function Set-FmpNativeSourceState {
    # Records one probe source's state and (when the probe reported a code)
    # its Win32 error, so every failure is attributable and distinguishable.
    param(
        [Parameter(Mandatory)][System.Collections.IDictionary]$Out,
        [Parameter(Mandatory)][string]$Name,
        [AllowEmptyString()][string]$State,
        [Nullable[int]]$Win32Code = $null
    )
    if ([string]::IsNullOrEmpty($State) -and $null -eq $Win32Code) { return }
    if (-not $Out.Contains('sources') -or $null -eq $Out['sources']) { return }
    if (-not [string]::IsNullOrEmpty($State)) { $Out['sources'][$Name] = $State }
    if ($null -ne $Win32Code) {
        if (-not $Out.Contains('sourceWin32') -or $null -eq $Out['sourceWin32']) { $Out['sourceWin32'] = [ordered]@{} }
        $Out['sourceWin32'][$Name] = $Win32Code
    }
}

function Get-FmpNativeFailureRank {
    # Report priority of a failure state (lower = reported first). no_data is
    # the least alarming: the device answered but exposed no usable value.
    param([AllowEmptyString()][string]$State)
    switch ($State) {
        'access_denied' { return 0 }
        'timeout' { return 1 }
        'invalid_parameter' { return 2 }
        'error' { return 3 }
        'unsupported' { return 4 }
        'no_data' { return 5 }
    }
    return -1
}

function Get-FmpStorageNativeDeviceData {
    # One physical disk's native SMART attempt: identity verification from
    # the device descriptor, then the consultative reads for the bus.
    # Returns an ordered record; no identifier leaves this function.
    param(
        [Parameter(Mandatory)][int]$DiskNumber,
        [AllowEmptyString()][string]$BusType,
        [AllowEmptyString()][string]$ExpectedSerialClean,
        [int]$ExpectedBusTypeCode = -1
    )
    $out = [ordered]@{
        state = 'not_attempted'; identity = ''; propertyId = $null; win32 = $null
        sources = [ordered]@{}; sourceWin32 = [ordered]@{}; metrics = [ordered]@{}; metricSources = [ordered]@{}
        predictFailure = $null; attention = ''; limitations = [ordered]@{}
    }
    $busCode = Get-FmpNativeBusTypeCode -BusType $BusType
    if ($busCode -in @(8, 9, 14, 15, 16)) {
        $out['state'] = 'unsupported'
        $out['identity'] = 'not-applicable'
        $out['limitations']['native_unsupported_bus'] = 'virtual, spaces, RAID and iSCSI devices are not read natively'
        return $out
    }
    if ($null -eq $busCode -and $ExpectedBusTypeCode -notin @(17, 11, 3, 2, 10, 1, 7)) {
        $out['state'] = 'unsupported'
        $out['identity'] = 'not-applicable'
        $out['limitations']['native_unknown_bus'] = 'device bus not recognized for native reads'
        return $out
    }

    # ---- Identity: who is on the other side of this device number? ----
    $routeBus = $busCode
    $descriptorState = 'not_collected'
    $descResult = Get-FmpSmartNativeDescriptor -DiskNumber $DiskNumber
    $descriptor = $null
    if ((Get-FmpValue $descResult 'state') -eq 'ok') {
        $descriptor = ConvertFrom-FmpDeviceDescriptor -Response (Get-FmpValue $descResult 'bytes')
        $descriptorState = 'ok'
    }
    else {
        $descriptorState = Get-FmpValue $descResult 'state'
        $out['win32'] = Get-FmpValue $descResult 'win32'
    }
    $out['sources']['descriptor'] = $descriptorState
    if ($null -ne $descriptor) {
        if ($null -eq $routeBus) { $routeBus = [int](Get-FmpValue $descriptor 'busType') }
        $identity = 'device-number'
        $descSerial = Get-FmpCleanString (Get-FmpValue $descriptor 'serial')
        if (-not [string]::IsNullOrWhiteSpace($ExpectedSerialClean) -and -not [string]::IsNullOrWhiteSpace($descSerial)) {
            $expectedNorm = ([string]$ExpectedSerialClean) -replace '[\s\-_]', ''
            $descriptorNorm = ([string]$descSerial) -replace '[\s\-_]', ''
            if ($expectedNorm -ieq $descriptorNorm) { $identity = 'verified' }
            else { $identity = 'unverified' }
        }
        $descBus = [int](Get-FmpValue $descriptor 'busType')
        if ($ExpectedBusTypeCode -gt 0 -and $descBus -ne $ExpectedBusTypeCode) {
            $identity = 'unverified'
            $out['limitations']['native_bus_conflict'] = 'descriptor bus type did not match the storage provider entry'
        }
        $out['identity'] = $identity
        if ($identity -eq 'unverified') {
            # Ambiguity: do not attribute any device metric.
            $out['state'] = 'error'
            $out['limitations']['native_identity_mismatch'] = 'device descriptor identity did not match the inventory; native metrics withheld'
            return $out
        }
    }
    else {
        $out['identity'] = 'device-number'
    }

    # ---- Consultative reads for the bus ----
    if ($routeBus -eq 17) {
        $healthState = 'unsupported'
        $healthWin32 = 0
        foreach ($property in @(50, 49)) {
            $probe = Get-FmpSmartNativeNvmeLog -DiskNumber $DiskNumber -PropertyId $property -DataType 2 -RequestValue 2
            $healthState = Get-FmpValue $probe 'state'
            $healthWin32 = Get-FmpValue $probe 'win32'
            if ($healthState -ne 'ok') { continue }
            $health = ConvertFrom-FmpNvmeHealthLog -Response (Get-FmpValue $probe 'bytes')
            if ($null -eq $health) {
                $healthState = 'unsupported'
                $healthWin32 = 0
                continue
            }
            $out['propertyId'] = $property
            foreach ($entry in (Get-FmpEntries $health)) {
                $out['metrics'][$entry.Key] = $entry.Value
                $out['metricSources'][$entry.Key] = 'native-nvme'
            }
            break
        }
        Set-FmpNativeSourceState -Out $out -Name 'nvmeHealthLog' -State $healthState -Win32Code $healthWin32
        if ($healthState -eq 'ok') {
            $identifyProbe = Get-FmpSmartNativeNvmeLog -DiskNumber $DiskNumber -PropertyId ([int](Get-FmpValue $out 'propertyId')) -DataType 1 -RequestValue 1
            $identifyState = Get-FmpValue $identifyProbe 'state'
            if ($identifyState -eq 'ok') {
                $identify = ConvertFrom-FmpNvmeIdentifyController -Response (Get-FmpValue $identifyProbe 'bytes')
                if ($null -eq $identify) { $identifyState = 'no_data' }
                else {
                    foreach ($entry in (Get-FmpEntries $identify)) {
                        $out['metrics'][$entry.Key] = $entry.Value
                        $out['metricSources'][$entry.Key] = 'native-nvme'
                    }
                }
            }
            Set-FmpNativeSourceState -Out $out -Name 'nvmeIdentify' -State $identifyState -Win32Code (Get-FmpValue $identifyProbe 'win32')
        }
    }
    elseif ($routeBus -in @(1, 2, 3, 7, 10, 11)) {
        $predictProbe = Get-FmpSmartNativeAtaPredict -DiskNumber $DiskNumber
        $predictState = Get-FmpValue $predictProbe 'state'
        if ($predictState -eq 'ok') {
            $predict = ConvertFrom-FmpAtaPredictFailure -Response (Get-FmpValue $predictProbe 'bytes')
            if ($null -ne $predict) {
                $out['predictFailure'] = [bool](Get-FmpValue $predict 'predictFailure')
                foreach ($entry in (Get-FmpEntries $predict)) {
                    if ($entry.Key -eq 'predictFailure') { continue }
                    $out['metrics'][$entry.Key] = $entry.Value
                    $out['metricSources'][$entry.Key] = 'native-ata-predict'
                }
            }
            else { $predictState = 'no_data' }
        }
        Set-FmpNativeSourceState -Out $out -Name 'ataPredictFailure' -State $predictState -Win32Code (Get-FmpValue $predictProbe 'win32')
        $sctProbe = Get-FmpSmartNativeAtaLog -DiskNumber $DiskNumber -PropertyId 50 -LogAddress 0xE0 -SubValue 0
        $sctState = Get-FmpValue $sctProbe 'state'
        $sctTemp = $null
        if ($sctState -eq 'ok') {
            $sctTemp = Get-FmpAtaSctTemperature -Response (Get-FmpValue $sctProbe 'bytes')
            if ($null -ne $sctTemp) {
                $out['metrics']['temperatureC'] = $sctTemp
                $out['metricSources']['temperatureC'] = 'native-ata-sct'
            }
            else { $sctState = 'no_data' }
        }
        Set-FmpNativeSourceState -Out $out -Name 'ataSctStatus' -State $sctState -Win32Code (Get-FmpValue $sctProbe 'win32')
        $hoursProbe = Get-FmpSmartNativeAtaLog -DiskNumber $DiskNumber -PropertyId 50 -LogAddress 4 -SubValue 1
        $hoursState = Get-FmpValue $hoursProbe 'state'
        if ($hoursState -eq 'ok') {
            $hours = Get-FmpAtaDeviceStatistic -Response (Get-FmpValue $hoursProbe 'bytes') -LogAddress 4 -SubPage 1 -Offset 16 -Width 4
            if ($null -ne $hours) {
                $out['metrics']['powerOnHours'] = $hours
                $out['metricSources']['powerOnHours'] = 'native-ata-stats'
            }
            else { $hoursState = 'no_data' }
        }
        Set-FmpNativeSourceState -Out $out -Name 'ataStatsHours' -State $hoursState -Win32Code (Get-FmpValue $hoursProbe 'win32')
        $tempStat = $sctTemp
        $tempStatProbe = Get-FmpSmartNativeAtaLog -DiskNumber $DiskNumber -PropertyId 50 -LogAddress 4 -SubValue 5
        if ($null -eq $tempStat) {
            $tempStatProbeState = Get-FmpValue $tempStatProbe 'state'
            if ($tempStatProbeState -eq 'ok') {
                $tempStat = Get-FmpAtaDeviceStatistic -Response (Get-FmpValue $tempStatProbe 'bytes') -LogAddress 4 -SubPage 5 -Offset 8 -Width 1
                if ($null -ne $tempStat -and $tempStat -ge -40 -and $tempStat -le 125) {
                    $out['metrics']['temperatureC'] = $tempStat
                    $out['metricSources']['temperatureC'] = 'native-ata-stats'
                }
                else { $tempStatProbeState = 'no_data' }
            }
            Set-FmpNativeSourceState -Out $out -Name 'ataStatsTemperature' -State $tempStatProbeState -Win32Code (Get-FmpValue $tempStatProbe 'win32')
        }
        else { Set-FmpNativeSourceState -Out $out -Name 'ataStatsTemperature' -State 'not_collected' }
        $wearProbe = Get-FmpSmartNativeAtaLog -DiskNumber $DiskNumber -PropertyId 50 -LogAddress 4 -SubValue 7
        $wearState = Get-FmpValue $wearProbe 'state'
        if ($wearState -eq 'ok') {
            $wear = Get-FmpAtaDeviceStatistic -Response (Get-FmpValue $wearProbe 'bytes') -LogAddress 4 -SubPage 7 -Offset 8 -Width 1
            if ($null -ne $wear -and $wear -ge 0 -and $wear -le 100) {
                $out['metrics']['percentageUsed'] = $wear
                $out['metricSources']['percentageUsed'] = 'native-ata-stats'
            }
            else { $wearState = 'no_data' }
        }
        Set-FmpNativeSourceState -Out $out -Name 'ataStatsWear' -State $wearState -Win32Code (Get-FmpValue $wearProbe 'win32')
    }
    else {
        $out['state'] = 'unsupported'
        $out['identity'] = 'not-applicable'
        $out['limitations']['native_unknown_bus'] = 'device bus not recognized for native reads'
        return $out
    }

    # ---- Aggregate state + conservative attention signal ----
    $okCount = 0
    $worst = ''
    $worstRank = 99
    $worstKey = ''
    foreach ($entry in (Get-FmpEntries (Get-FmpValue $out 'sources'))) {
        if ([string](Get-FmpValue $entry 'Key') -ceq 'descriptor') { continue }
        $state = [string](Get-FmpValue $entry 'Value')
        if ($state -eq 'ok') { $okCount++ ; continue }
        if ($state -in @('not_collected', '')) { continue }
        $rank = Get-FmpNativeFailureRank -State $state
        if ($rank -ge 0 -and $rank -lt $worstRank) { $worstRank = $rank; $worst = $state; $worstKey = [string](Get-FmpValue $entry 'Key') }
    }
    if ($okCount -gt 0) {
        if (@((Get-FmpValue $out 'metrics').Keys).Count -gt 0) { $out['state'] = 'ok' } else { $out['state'] = 'partial' }
    }
    elseif ($worst -ne '') {
        $out['state'] = $worst
        $worstWin32 = Get-FmpValue (Get-FmpValue $out 'sourceWin32') $worstKey
        if ($null -ne $worstWin32) { $out['win32'] = $worstWin32 }
    }
    else { $out['state'] = 'unsupported' }

    $attention = ''
    $m = Get-FmpValue $out 'metrics'
    $critical = ConvertTo-FmpNullableDouble (Get-FmpValue $m 'criticalWarning')
    $spare = ConvertTo-FmpNullableDouble (Get-FmpValue $m 'availableSparePct')
    $spareThreshold = ConvertTo-FmpNullableDouble (Get-FmpValue $m 'availableSpareThresholdPct')
    $media = ConvertTo-FmpNullableDouble (Get-FmpValue $m 'mediaAndDataIntegrityErrors')
    $used = ConvertTo-FmpNullableDouble (Get-FmpValue $m 'percentageUsed')
    $realloc = ConvertTo-FmpNullableDouble (Get-FmpValue $m 'reallocatedSectors')
    $pending = ConvertTo-FmpNullableDouble (Get-FmpValue $m 'currentPendingSectors')
    $uncorrectable = ConvertTo-FmpNullableDouble (Get-FmpValue $m 'offlineUncorrectable')
    if ($null -ne $critical -and $critical -ne 0) { $attention = 'critical' }
    elseif (($null -ne $spare -and $null -ne $spareThreshold -and $spare -lt $spareThreshold) -or
            ($null -ne $media -and $media -gt 0) -or ($null -ne $used -and $used -ge 100) -or
            ($null -ne $realloc -and $realloc -gt 0) -or ($null -ne $pending -and $pending -gt 0) -or
            ($null -ne $uncorrectable -and $uncorrectable -gt 0)) { $attention = 'warning' }
    $out['attention'] = $attention
    return $out
}

function Merge-FmpNativeReliabilityMetrics {
    # Fills the Windows reliability metric model from native readings without
    # ever overwriting a Windows provider value: missing keys are added with
    # the native source; conflicting keys become divergence records.
    param(
        [Parameter(Mandatory)][System.Collections.IDictionary]$Metrics,
        [Parameter(Mandatory)][System.Collections.IDictionary]$MetricSources,
        [AllowNull()][System.Collections.IDictionary]$NativeMetrics,
        [AllowNull()][System.Collections.IDictionary]$NativeMetricSources,
        [Parameter(Mandatory)][string]$NativeState
    )
    $out = [ordered]@{ metrics = $Metrics; metricSources = $MetricSources; divergences = @() }
    if ($null -eq $NativeMetrics -or $NativeState -notin @('ok', 'partial')) { return $out }
    $divergences = New-Object System.Collections.Generic.List[object]
    $mapping = @{ temperatureC = 'Temperature'; powerOnHours = 'PowerOnHours'; percentageUsed = 'Wear' }
    foreach ($entry in (Get-FmpEntries $NativeMetrics)) {
        if (-not $mapping.ContainsKey([string]$entry.Key)) { continue }
        $reliabilityKey = $mapping[[string]$entry.Key]
        $nativeValue = ConvertTo-FmpNullableDouble $entry.Value
        if ($null -eq $nativeValue) { continue }
        if (-not $Metrics.Contains($reliabilityKey)) {
            $Metrics[$reliabilityKey] = $nativeValue
            $MetricSources[$reliabilityKey] = 'native'
            continue
        }
        $providerValue = ConvertTo-FmpNullableDouble (Get-FmpValue $Metrics $reliabilityKey)
        if ($null -eq $providerValue) { continue }
        if ([Math]::Abs($providerValue - $nativeValue) -gt 0.001) {
            $divergences.Add([ordered]@{
                metric = $reliabilityKey
                provider = $providerValue
                native = $nativeValue
                nativeSource = [string](Get-FmpValue $NativeMetricSources ([string]$entry.Key))
            })
        }
    }
    $out['divergences'] = $divergences.ToArray()
    return $out
}
