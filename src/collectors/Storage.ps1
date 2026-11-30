# =====================================================================
# FIX MY PC - Storage.ps1 (collector)
# Read-only: volume space and health, physical disk state, device
# reliability counters, failure prediction and passive volume-to-disk
# correspondence. Absence of SMART data is recorded as
# unknown/access_denied/unsupported - NEVER as "disk is healthy".
# Storage event errors are cross-referenced by the rules engine from
# the events module (no duplicate collection).
# =====================================================================

function ConvertTo-FmpReliabilityMetrics {
    param([object]$Counter, [bool]$SolidState)
    $metrics = [ordered]@{}
    foreach ($key in @('Temperature', 'PowerOnHours', 'Wear', 'ReadErrorsTotal', 'WriteErrorsTotal', 'ReadErrorsUncorrected', 'WriteErrorsUncorrected')) {
        $value = ConvertTo-FmpNullableDouble (Get-FmpValue $Counter $key)
        if ($null -eq $value -or $value -lt 0) { continue }
        if ($key -eq 'Temperature' -and $value -gt 125) { continue }
        if ($key -eq 'Wear' -and -not $SolidState) { continue }
        $metrics[$key] = $value
    }
    return $metrics
}

function Get-FmpStoragePredictors {
    param([bool]$HasPhysicalDisks)
    $result = [ordered]@{ state = 'empty'; items = @(); drives = @(); identityState = 'empty' }
    try {
        $result['items'] = @(Get-CimInstance -Namespace 'root\wmi' -ClassName 'MSStorageDriver_FailurePredictStatus' -Property InstanceName, Active, PredictFailure, Reason -OperationTimeoutSec 15 -ErrorAction Stop | Where-Object { $null -ne $_ })
    }
    catch {
        $result['state'] = Resolve-FmpCollectorErrorState -ErrorRecord $_
    }
    if (@($result['items']).Count -gt 0) { $result['state'] = 'ok' }
    if (-not $HasPhysicalDisks) { return $result }
    try {
        # Private identifiers are used only for matching. They never enter a collector payload.
        $result['drives'] = @(Get-CimInstance -ClassName Win32_DiskDrive -Property Index, PNPDeviceID, SerialNumber -OperationTimeoutSec 15 -ErrorAction Stop | Where-Object { $null -ne $_ })
        if (@($result['drives']).Count -gt 0) { $result['identityState'] = 'ok' }
    }
    catch { $result['identityState'] = Resolve-FmpCollectorErrorState -ErrorRecord $_ }
    return $result
}

function Get-FmpStorageMatchedDrive {
    param([object]$Disk, [object[]]$Physical, [object[]]$Drives)
    $serial = Get-FmpCleanString (Get-FmpValue $Disk 'SerialNumber')
    if ([string]::IsNullOrWhiteSpace($serial) -or $serial -match '^(?:0+|unknown|none|n/a)$') { return $null }
    if (@($Physical | Where-Object { (Get-FmpCleanString (Get-FmpValue $_ 'SerialNumber')) -eq $serial }).Count -ne 1) { return $null }
    $drive = @($Drives | Where-Object { (Get-FmpCleanString (Get-FmpValue $_ 'SerialNumber')) -eq $serial })
    if ($drive.Count -eq 1) { return $drive[0] }
    return $null
}

function Get-FmpStorageDiskPrediction {
    param([object]$MatchedDrive, [object]$Predictors)
    $state = [string](Get-FmpValue $Predictors 'state')
    $out = [ordered]@{ state = $state; value = $null; reason = $null }
    if ($state -ne 'ok') { return $out }
    $out['state'] = 'unmatched'
    $identityState = [string](Get-FmpValue $Predictors 'identityState')
    if ($identityState -in @('access_denied', 'unsupported', 'error')) { $out['state'] = $identityState; return $out }
    $pnp = Get-FmpCleanString (Get-FmpValue $MatchedDrive 'PNPDeviceID')
    if ([string]::IsNullOrWhiteSpace($pnp)) { return $out }
    if (@(Get-FmpValue $Predictors 'drives' | Where-Object { (Get-FmpCleanString (Get-FmpValue $_ 'PNPDeviceID')) -eq $pnp }).Count -ne 1) { return $out }
    $instances = @(Get-FmpValue $Predictors 'items' | Where-Object {
        $instance = [string](Get-FmpValue $_ 'InstanceName')
        $instance -eq $pnp -or ($instance -replace '_[0-9]+$', '') -eq $pnp
    })
    if ($instances.Count -ne 1) { return $out }
    $prediction = Get-FmpValue $instances[0] 'PredictFailure'
    if ((Get-FmpValue $instances[0] 'Active') -ne $true -or $prediction -isnot [bool]) {
        $out['state'] = 'unknown'
        return $out
    }
    $out['state'] = 'ok'
    $out['value'] = $prediction
    if ($prediction) { $out['reason'] = ConvertTo-FmpNullableInt (Get-FmpValue $instances[0] 'Reason') }
    return $out
}

function Get-FmpStorageData {
    return Invoke-FmpCollector -Name 'storage' -Body {
        param([System.Collections.IDictionary]$ctx)

        $ctx.data['volumes'] = @()
        $ctx.data['physicalDisks'] = @()
        $ctx.data['smart'] = [ordered]@{ status = 'unknown'; checked = 0; items = @() }

        # ---- Volumes: space + health when Get-Volume is available ----
        $healthByLetter = @{}
        $unletteredFixed = New-Object System.Collections.Generic.List[object]
        try {
            $vols = @(Get-Volume -ErrorAction Stop | Where-Object { $null -ne $_ })
            foreach ($v in $vols) {
                $rawLetter = Get-FmpValue $v 'DriveLetter'
                $letterChar = ''
                if ($null -ne $rawLetter) { $letterChar = ([string]$rawLetter).Replace([string][char]0, '').Trim() }
                $hStatus = Get-FmpCleanString (Get-FmpValue $v 'HealthStatus')
                $opRaw = @(@(Get-FmpValue $v 'OperationalStatus') | Where-Object { $null -ne $_ -and [string]$_ -ne '' })
                $opStatus = if ($opRaw.Count -gt 0) { ($opRaw -join ',') } else { $null }
                if ($letterChar -match '^[A-Za-z]$') {
                    $healthByLetter[$letterChar + ':'] = [ordered]@{
                        healthStatus      = $hStatus
                        operationalStatus = $opStatus
                    }
                }
                else {
                    $dType = Get-FmpCleanString (Get-FmpValue $v 'DriveType')
                    if ($dType -eq 'Fixed') {
                        $vSize = ConvertTo-FmpNullableDouble (Get-FmpValue $v 'Size')
                        $vFree = ConvertTo-FmpNullableDouble (Get-FmpValue $v 'SizeRemaining')
                        if ($null -ne $vSize -and $vSize -lt 0) { $vSize = $null }
                        if ($null -ne $vFree -and $vFree -lt 0) { $vFree = $null }
                        $vPct = $null
                        if ($null -ne $vSize -and $vSize -gt 0 -and $null -ne $vFree -and $vFree -le $vSize) {
                            $vPct = [Math]::Round(($vFree / $vSize) * 100, 1)
                        }
                        $unletteredFixed.Add([ordered]@{
                            driveLetter         = $null
                            label               = Get-FmpCleanString (Get-FmpValue $v 'FileSystemLabel')
                            sizeBytes           = $vSize
                            freeBytes           = $vFree
                            freePct             = $vPct
                            isSystem            = $false
                            healthStatus        = $hStatus
                            operationalStatus   = $opStatus
                            physicalDiskIndices = @()
                        })
                    }
                }
            }
            Add-FmpSubCheck -Ctx $ctx -Id 'storage.volumeHealth' -State 'pass'
        }
        catch {
            $st = Resolve-FmpCollectorErrorState -ErrorRecord $_
            Add-FmpSubCheck -Ctx $ctx -Id 'storage.volumeHealth' -State $st -Detail @{ reason = $_.Exception.Message }
            if ($st -ne 'unsupported') { Add-FmpCollectorError -Ctx $ctx -Where 'storage.volumeHealth' -Message $_.Exception.Message }
        }

        # ---- Volume to physical disk correspondence (passive CIM associations) ----
        $diskIndicesByLetter = @{}
        try {
            $partToDisk = @{}
            $d2p = @(Get-CimInstance -ClassName Win32_DiskDriveToDiskPartition -OperationTimeoutSec 15 -ErrorAction Stop | Where-Object { $null -ne $_ })
            foreach ($link in $d2p) {
                $ant = Get-FmpValue $link 'Antecedent'
                $dep = Get-FmpValue $link 'Dependent'
                $antId = if ($ant -is [string]) { $ant } else { [string](Get-FmpValue $ant 'DeviceID') }
                $depId = if ($dep -is [string]) { $dep } else { [string](Get-FmpValue $dep 'DeviceID') }
                if ($antId -match 'PHYSICALDRIVE(\d+)') {
                    $diskIdx = [int]$Matches[1]
                    if ($depId -match '(Disk #\d+,\s*Partition #\d+)') {
                        $partKey = $Matches[1]
                        if (-not $partToDisk.ContainsKey($partKey)) {
                            $partToDisk[$partKey] = New-Object System.Collections.Generic.List[object]
                        }
                        if (-not $partToDisk[$partKey].Contains($diskIdx)) { $partToDisk[$partKey].Add($diskIdx) }
                    }
                }
            }
            if ($partToDisk.Count -gt 0) {
                $l2p = @(Get-CimInstance -ClassName Win32_LogicalDiskToPartition -OperationTimeoutSec 15 -ErrorAction Stop | Where-Object { $null -ne $_ })
                foreach ($link in $l2p) {
                    $ant = Get-FmpValue $link 'Antecedent'
                    $dep = Get-FmpValue $link 'Dependent'
                    $antId = if ($ant -is [string]) { $ant } else { [string](Get-FmpValue $ant 'DeviceID') }
                    $depId = if ($dep -is [string]) { $dep } else { [string](Get-FmpValue $dep 'DeviceID') }
                    if ($antId -match '(Disk #\d+,\s*Partition #\d+)') {
                        $partKey = $Matches[1]
                        if ($depId -match '([A-Za-z]:)') {
                            $dl = $Matches[1]
                            if ($partToDisk.ContainsKey($partKey)) {
                                if (-not $diskIndicesByLetter.ContainsKey($dl)) {
                                    $diskIndicesByLetter[$dl] = New-Object System.Collections.Generic.List[object]
                                }
                                foreach ($idx in $partToDisk[$partKey]) {
                                    if (-not $diskIndicesByLetter[$dl].Contains($idx)) { $diskIndicesByLetter[$dl].Add($idx) }
                                }
                            }
                        }
                    }
                }
            }
        }
        catch {
            # Correspondence unavailable; degrade gracefully without failing volumes.
        }

        $vList = New-Object System.Collections.Generic.List[object]
        try {
            $ld = @(Get-CimInstance -ClassName Win32_LogicalDisk -Filter 'DriveType=3' -OperationTimeoutSec 15 -ErrorAction Stop | Where-Object { $null -ne $_ })
            $sysDrive = Get-FmpSystemDrive
            foreach ($v in $ld) {
                $size = ConvertTo-FmpNullableDouble (Get-FmpValue $v 'Size')
                $free = ConvertTo-FmpNullableDouble (Get-FmpValue $v 'FreeSpace')
                if ($null -ne $size -and $size -lt 0) { $size = $null }
                if ($null -ne $free -and $free -lt 0) { $free = $null }
                $pct = $null
                if ($null -ne $size -and $size -gt 0 -and $null -ne $free -and $free -le $size) {
                    $pct = [Math]::Round(($free / $size) * 100, 1)
                }
                $letter = Get-FmpCleanString (Get-FmpValue $v 'DeviceID')
                $health = $null
                $opStatus = $null
                if (-not [string]::IsNullOrEmpty($letter) -and $healthByLetter.ContainsKey($letter)) {
                    $health = $healthByLetter[$letter].healthStatus
                    $opStatus = $healthByLetter[$letter].operationalStatus
                }
                $mappedDisks = @()
                if (-not [string]::IsNullOrEmpty($letter) -and $diskIndicesByLetter.ContainsKey($letter)) {
                    $mappedDisks = $diskIndicesByLetter[$letter].ToArray()
                }
                $isSys = (-not [string]::IsNullOrEmpty($letter) -and -not [string]::IsNullOrEmpty($sysDrive) -and $letter -eq $sysDrive)
                $vList.Add([ordered]@{
                    driveLetter         = $letter
                    label               = Get-FmpCleanString (Get-FmpValue $v 'VolumeName')
                    sizeBytes           = $size
                    freeBytes           = $free
                    freePct             = $pct
                    isSystem            = $isSys
                    healthStatus        = $health
                    operationalStatus   = $opStatus
                    physicalDiskIndices = $mappedDisks
                })
            }
            foreach ($uv in $unletteredFixed) { $vList.Add($uv) }
            Add-FmpSubCheck -Ctx $ctx -Id 'storage.volumes' -State $(if ($vList.Count -gt 0) { 'pass' } else { 'unknown' }) -Detail @{ count = $vList.Count }
        }
        catch {
            $st = Resolve-FmpCollectorErrorState -ErrorRecord $_
            Add-FmpSubCheck -Ctx $ctx -Id 'storage.volumes' -State $st -Detail @{ reason = $_.Exception.Message }
            Add-FmpCollectorError -Ctx $ctx -Where 'storage.volumes' -Message $_.Exception.Message
        }
        $ctx.data['volumes'] = $vList.ToArray()

        # ---- Physical disk status and device-reported reliability ----
        $pds = @()
        $pdState = 'unknown'
        try {
            $pds = @(Get-PhysicalDisk -ErrorAction Stop | Where-Object { $null -ne $_ })
            if ($pds.Count -gt 0) { $pdState = 'pass' }
        }
        catch {
            $pdState = Resolve-FmpCollectorErrorState -ErrorRecord $_
            if ($pdState -ne 'unsupported') { Add-FmpCollectorError -Ctx $ctx -Where 'storage.physicalDisks' -Message $_.Exception.Message }
        }
        Add-FmpSubCheck -Ctx $ctx -Id 'storage.physicalDisks' -State $pdState -Detail @{ count = $pds.Count }

        $predictors = Get-FmpStoragePredictors -HasPhysicalDisks ($pds.Count -gt 0)
        $pdList = New-Object System.Collections.Generic.List[object]
        $predictions = New-Object System.Collections.Generic.List[object]
        $wmiChecked = 0
        $idCounts = @{}
        foreach ($d in $pds) {
            $number = ConvertTo-FmpNullableInt (Get-FmpValue $d 'DeviceId')
            if ($null -eq $number -or $number -lt 0) { continue }
            $key = [string]$number
            if (-not $idCounts.ContainsKey($key)) { $idCounts[$key] = 0 }
            $idCounts[$key]++
        }
        $i = 0
        foreach ($d in $pds) {
            $i++
            $sizeBytes = ConvertTo-FmpNullableDouble (Get-FmpValue $d 'Size')
            if ($null -ne $sizeBytes -and $sizeBytes -lt 0) { $sizeBytes = $null }
            $devNum = ConvertTo-FmpNullableInt (Get-FmpValue $d 'DeviceId')
            $diskRef = 'row-' + $i
            if ($null -ne $devNum -and $devNum -ge 0 -and $idCounts[[string]$devNum] -eq 1) { $diskRef = 'device-' + $devNum }
            $media = Get-FmpCleanString (Get-FmpValue $d 'MediaType')
            $bus = Get-FmpCleanString (Get-FmpValue $d 'BusType')
            $solid = $media -eq 'SSD' -or $bus -eq 'NVMe'
            $type = 'unknown'
            if ($media -eq 'HDD') { $type = 'hdd' }
            elseif ($bus -eq 'NVMe') { $type = 'nvme' }
            elseif ($solid -and $bus -eq 'SATA') { $type = 'sata_ssd' }
            elseif ($solid) { $type = 'ssd' }
            $opRaw = @(@(Get-FmpValue $d 'OperationalStatus') | Where-Object { $null -ne $_ -and [string]$_ -ne '' })
            $drive = Get-FmpStorageMatchedDrive -Disk $d -Physical $pds -Drives @(Get-FmpValue $predictors 'drives')
            $osDiskNumber = ConvertTo-FmpNullableInt (Get-FmpValue $drive 'Index')
            $prediction = Get-FmpStorageDiskPrediction -MatchedDrive $drive -Predictors $predictors
            $predictionSource = 'wmi'
            $states = [ordered]@{ counters = 'not_collected'; association = 'not_collected'; prediction = $prediction['state'] }
            $metrics = [ordered]@{}
            $metricSources = [ordered]@{}
            $expected = @('Temperature', 'PowerOnHours', 'ReadErrorsUncorrected', 'WriteErrorsUncorrected')
            if ($solid) { $expected += 'Wear' }
            if ($bus -in @('Virtual', 'File Backed Virtual', 'Spaces', 'iSCSI')) {
                $states['counters'] = 'unsupported'
                $states['prediction'] = 'unsupported'
                $prediction = @{ value = $null; reason = $null }
                $osDiskNumber = $null
            }
            elseif ($i -le 16) {
                try {
                    $rows = @(Get-StorageReliabilityCounter -PhysicalDisk $d -ErrorAction Stop | Where-Object { $null -ne $_ })
                    if ($rows.Count -eq 1) { $metrics = ConvertTo-FmpReliabilityMetrics $rows[0] $solid }
                    $states['counters'] = if ($metrics.Count -gt 0) { 'ok' } elseif ($rows.Count -gt 1) { 'unknown' } else { 'empty' }
                    foreach ($key in $metrics.Keys) { $metricSources[$key] = 'counters' }
                }
                catch { $states['counters'] = Resolve-FmpCollectorErrorState -ErrorRecord $_ }
                $missing = @($expected | Where-Object { -not $metrics.Contains($_) })
                if ($missing.Count -gt 0) {
                    try {
                        $rows = @(Get-CimAssociatedInstance -InputObject $d -Association 'MSFT_PhysicalDiskToStorageReliabilityCounter' -ResultClassName 'MSFT_StorageReliabilityCounter' -OperationTimeoutSec 15 -ErrorAction Stop | Where-Object { $null -ne $_ })
                        $extra = [ordered]@{}
                        if ($rows.Count -eq 1) { $extra = ConvertTo-FmpReliabilityMetrics $rows[0] $solid }
                        $states['association'] = if ($extra.Count -gt 0) { 'ok' } elseif ($rows.Count -gt 1) { 'unknown' } else { 'empty' }
                        foreach ($key in $extra.Keys) {
                            if ($metrics.Contains($key)) { continue }
                            $metrics[$key] = $extra[$key]
                            $metricSources[$key] = 'association'
                        }
                    }
                    catch { $states['association'] = Resolve-FmpCollectorErrorState -ErrorRecord $_ }
                }
            }
            $missing = @($expected | Where-Object { -not $metrics.Contains($_) })

            if ($null -ne $prediction['value']) { $wmiChecked++ }
            # ---- Native consultative SMART reads (no elevation) ----
            # The device is opened with zero desired access and only read-only
            # IOCTLs are issued (src\common\SmartNative.ps1). Identity is
            # verified against the inventory before any counter is attributed.
            $native = $null
            $nativeAttempt = ($null -ne $devNum -and $devNum -ge 0 -and $idCounts[[string]$devNum] -eq 1 -and $i -le 16)
            if ($nativeAttempt -and $null -ne $osDiskNumber -and $osDiskNumber -ne $devNum) { $nativeAttempt = $false }
            if ($nativeAttempt) {
                $serialForNative = Get-FmpCleanString (Get-FmpValue $d 'SerialNumber')
                if ($serialForNative -match '^(?:0+|unknown|none|n/a)$') { $serialForNative = '' }
                $native = Get-FmpStorageNativeDeviceData -DiskNumber $devNum -BusType $bus -ExpectedSerialClean $serialForNative
                if ((Get-FmpValue $native 'identity') -ne 'unverified') {
                    # The merge mutates the metric dictionaries in place (Windows
                    # provider values keep precedence; conflicts become records).
                    $merge = Merge-FmpNativeReliabilityMetrics -Metrics $metrics -MetricSources $metricSources `
                        -NativeMetrics (Get-FmpValue $native 'metrics') -NativeMetricSources (Get-FmpValue $native 'metricSources') `
                        -NativeState (Get-FmpValue $native 'state')
                    $native['divergences'] = @(Get-FmpValue $merge 'divergences')
                    if ($null -eq $prediction['value'] -and $null -ne (Get-FmpValue $native 'predictFailure')) {
                        $prediction = @{ value = [bool](Get-FmpValue $native 'predictFailure'); reason = $null }
                        $states['prediction'] = 'ok'
                        $predictionSource = 'native'
                    }
                }
            }
            if ($null -ne $native) {
                $states['native'] = [string](Get-FmpValue $native 'state')
            }
            else { $states['native'] = 'not_collected' }

            # Legacy WMI failure prediction is not a substitute for an NVMe Health Log.
            $coverage = 'unavailable'
            if ($metrics.Count -gt 0 -or $null -ne $prediction['value']) { $coverage = 'partial' }
            if ($missing.Count -eq 0 -and ($bus -eq 'NVMe' -or $null -ne $prediction['value'])) { $coverage = 'available' }
            $nativeOk = ($null -ne $native -and (Get-FmpValue $native 'state') -eq 'ok' -and
                (Get-FmpValue $native 'identity') -in @('verified', 'device-number'))
            $confidence = if ($coverage -eq 'available' -or $prediction['value'] -eq $true -or $nativeOk) { 'high' } elseif ($coverage -eq 'partial') { 'medium' } else { 'low' }
            if ($null -ne $prediction['value']) {
                $predictions.Add([ordered]@{ index = $i; diskRef = $diskRef; predictFailure = $prediction['value']; reason = $prediction['reason']; active = $true; source = $predictionSource })
            }
            $model = Get-FmpCleanString (Get-FmpValue $d 'Model')
            if ($null -eq $model) { $model = Get-FmpCleanString (Get-FmpValue $d 'FriendlyName') }
            $pdList.Add([ordered]@{
                index = $i; deviceId = $devNum; diskRef = $diskRef; osDiskNumber = $osDiskNumber; friendlyName = $model
                mediaType = $media; busType = $bus; diskType = $type; sizeBytes = $sizeBytes
                healthStatus = Get-FmpCleanString (Get-FmpValue $d 'HealthStatus')
                operationalStatus = if ($opRaw.Count -gt 0) { ($opRaw -join ',') } else { $null }
                reliability = [ordered]@{ coverage = $coverage; confidence = $confidence; sources = $states
                    metrics = $metrics; metricSources = $metricSources; predictFailure = $prediction['value']
                    predictionSource = $(if ($null -ne $prediction['value']) { $predictionSource } else { $null }) }
                smartNative = $native
            })
        }
        $ctx.data['physicalDisks'] = $pdList.ToArray()

        # Keep the scored failure-prediction check distinct from the reliability counters.
        $smart = [ordered]@{ status = $predictors['state']; checked = $predictions.Count; items = $predictions.ToArray()
            source = 'MSStorageDriver_FailurePredictStatus'; identityState = $predictors['identityState']; wmiChecked = $wmiChecked
            inventoryCount = $pdList.Count; truncatedReliability = ($pds.Count -gt 16) }
        if ($smart.status -eq 'ok' -and $smart.checked -eq 0) { $smart.status = 'unknown' }
        $smartState = if ($smart.status -in @('empty', 'unknown') -or ($smart.status -eq 'ok' -and $smart.checked -lt $pdList.Count)) { 'unknown' } elseif ($smart.status -eq 'ok') { 'pass' } else { $smart.status }
        Add-FmpSubCheck -Ctx $ctx -Id 'storage.smart' -State $smartState -Detail @{ checked = $smart.checked }

        # Native consultative reads aggregated BEFORE the limitation decision:
        # a valid native reading is a SMART source, so the generic "SMART
        # unavailable" text must not claim that no source answered.
        $nativeOkCount = 0
        $nativeStates = New-Object System.Collections.Generic.List[string]
        foreach ($disk in $pdList) {
            $sn = Get-FmpValue $disk 'smartNative'
            if ($null -eq $sn) { continue }
            $nativeStates.Add([string](Get-FmpValue $sn 'state'))
            if ((Get-FmpValue $sn 'state') -in @('ok', 'partial') -and
                (Get-FmpValue $sn 'identity') -in @('verified', 'device-number') -and
                (Get-FmpEntries (Get-FmpValue $sn 'metrics')).Count -gt 0) { $nativeOkCount++ }
        }
        if ($predictors['state'] -ne 'ok' -or $wmiChecked -lt $pdList.Count) {
            if ($nativeOkCount -gt 0 -or $wmiChecked -gt 0) {
                Add-FmpLimitation -Ctx $ctx -Key 'smart_prediction_provider_unavailable' -Values @($nativeOkCount, $pdList.Count) `
                    -DetailText 'Windows WMI/CIM failure prediction was unavailable or incomplete; native metric and inventory counts are recorded separately.'
            }
            elseif ($smartState -ne 'pass') {
                Add-FmpLimitation -Ctx $ctx -Key 'smart_unavailable' -DetailText 'Per-device failure prediction was unavailable or incomplete.'
            }
        }
        if ($nativeOkCount -gt 0 -and $nativeOkCount -lt $pdList.Count -and $predictors['state'] -eq 'ok' -and $wmiChecked -eq $pdList.Count) {
            Add-FmpLimitation -Ctx $ctx -Key 'native_smart_partial' -Values @($nativeOkCount, $pdList.Count) -DetailText 'Native SMART data is available for only part of the inventory.'
        }
        $ctx.data['smart'] = $smart

        # Native consultative reads (device-opened, read-only IOCTLs): reported
        # separately from the legacy WMI prediction, never as its substitute.
        $nativeSubState = 'not_collected'
        if ($nativeStates.Count -gt 0) {
            if ($nativeOkCount -gt 0) { $nativeSubState = 'pass' }
            elseif ($nativeStates -contains 'access_denied') { $nativeSubState = 'access_denied' }
            elseif ($nativeStates -ccontains 'timeout' -or $nativeStates -ccontains 'invalid_parameter' -or $nativeStates -ccontains 'error') { $nativeSubState = 'error' }
            elseif ($nativeStates -ccontains 'unsupported' -or $nativeStates -ccontains 'no_data') { $nativeSubState = 'unsupported' }
            else { $nativeSubState = 'unknown' }
        }
        Add-FmpSubCheck -Ctx $ctx -Id 'storage.smartNative' -State $nativeSubState -Detail @{ devicesRead = $nativeOkCount }
        if ($nativeSubState -notin @('pass', 'not_collected')) {
            Add-FmpLimitation -Ctx $ctx -Key 'native_smart_unavailable' -DetailText 'Native device SMART reading was unavailable or inconclusive for every disk.'
        }
        $ctx.data['nativeSmart'] = [ordered]@{ state = $nativeSubState; devicesRead = $nativeOkCount; devices = $nativeStates.ToArray() }

        $null = New-FmpEvidence -Ctx $ctx -CheckId 'storage.volumes' -Summary 'Win32_LogicalDisk + Get-Volume + Get-PhysicalDisk + Storage reliability counters + native consultative SMART reads + WMI failure prediction' -Data $null
    }
}
