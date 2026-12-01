# Synthetic coverage tests, reusing the collector harness's fail-closed runspace.
$ErrorActionPreference = 'Stop'
$harness = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'Collector.Tests.ps1'))
$setup = $harness.Substring(0, $harness.IndexOf("Start-FmpSuite '0."))
$setup = $setup.Replace('$root = Split-Path -Parent $PSScriptRoot', ('$root = ' + "'" + (Split-Path -Parent $PSScriptRoot).Replace("'", "''") + "'"))
Invoke-Expression $setup
$mock = @'
function Get-FmpSystemDrive { return 'C:' }
function Get-Volume { param($ErrorAction) return @() }
function Get-CimInstance { param($ClassName,$Namespace,$Filter,$Property,$OperationTimeoutSec,$ErrorAction) return @() }
function Get-StorageReliabilityCounter { param($PhysicalDisk,$ErrorAction) if ($script:WmiState -eq 'ok') { return [pscustomobject]@{ Temperature=30 } }; throw [System.UnauthorizedAccessException]::new('denied') }
function Get-CimAssociatedInstance { param($InputObject,$Association,$ResultClassName,$OperationTimeoutSec,$ErrorAction) throw [System.UnauthorizedAccessException]::new('denied') }
function Get-PhysicalDisk { param($ErrorAction)
    for ($n=0; $n -lt $script:Total; $n++) { [pscustomobject]@{ DeviceId=$n; FriendlyName="Disk $n"; MediaType='SSD'; BusType='NVMe'; Size=1TB; HealthStatus='Healthy' } }
}
function Get-FmpStoragePredictors { param($HasPhysicalDisks) return @{ state=$script:WmiState; drives=@(); identityState='unknown' } }
function Get-FmpStorageMatchedDrive { param($Disk,$Physical,$Drives) return $Disk }
function Get-FmpStorageDiskPrediction { param($MatchedDrive,$Predictors)
    if ($script:WmiState -eq 'ok' -and $MatchedDrive.DeviceId -eq 0) { return @{ state='ok'; value=$true; reason=1 } }
    return @{ state=$script:WmiState; value=$null; reason=$null }
}
function Get-FmpStorageNativeDeviceData { param($DiskNumber,$BusType,$ExpectedSerialClean)
    $metrics = [ordered]@{}
    if ($DiskNumber -lt $script:Native) { $metrics['temperatureC'] = 38 }
    $prediction = $null
    if ($script:WmiState -eq 'ok' -and $DiskNumber -lt $script:Native) { $prediction = $false }
    return [ordered]@{ state='partial'; identity='device-number'; metrics=$metrics; metricSources=[ordered]@{ temperatureC='native-nvme' }; predictFailure=$prediction; attention=''; sources=[ordered]@{ nvmeHealthLog='ok' }; limitations=[ordered]@{} }
}
'@
foreach ($case in @(@(3,1,'access_denied'), @(4,3,'access_denied'), @(4,4,'access_denied'), @(3,0,'access_denied'), @(3,2,'ok'), @(3,0,'ok'))) {
    $invoke = '$script:Total=' + $case[0] + '; $script:Native=' + $case[1] + '; $script:WmiState=''' + $case[2] + '''; Get-FmpStorageData'
    $result = Invoke-FmpIsolatedCollector -CollectorFile 'Storage.ps1' -MockScript $mock -InvocationScript $invoke
    Assert-FmpTrue -Name ('collector isolated ' + ($case -join '/')) -Condition (-not $result.Threw -and $null -eq $result.Escape) -Detail ([string]$result.Error)
    if ($result.Threw) { continue }
    $data = $result.Output.data
    Assert-FmpEqual -Name ('native usable metrics ' + ($case -join '/')) -Expected $case[1] -Actual $data.nativeSmart.devicesRead
    $expectedWmi = if ($case[2] -eq 'ok') { 1 } else { 0 }
    Assert-FmpEqual -Name ('WMI coverage ' + ($case -join '/')) -Expected $expectedWmi -Actual $data.smart.wmiChecked
    $expectedHybrid = if ($case[2] -eq 'ok') { [Math]::Max(1, $case[1]) } else { 0 }
    Assert-FmpEqual -Name ('hybrid count preserved ' + ($case -join '/')) -Expected $expectedHybrid -Actual $data.smart.checked
    if ($case[2] -eq 'ok') {
        $disk = @($data.physicalDisks)[0]
        Assert-FmpEqual -Name 'WMI prediction takes precedence' -Expected 'wmi' -Actual $disk.reliability.predictionSource
        if ($case[1] -gt 1) {
            Assert-FmpTrue -Name 'native prediction and metric divergence retained' -Condition ($disk.smartNative.predictFailure -eq $false -and @($disk.smartNative.divergences).Count -eq 1)
            Assert-FmpEqual -Name 'second prediction is native without duplicating the first disk' -Expected 'native' -Actual @($data.physicalDisks)[1].reliability.predictionSource
        }
        $rule = Test-FmpRule_storage_smart_predict_failure -D @{ storage=$data } -Rule @{} -Config @{}
        Assert-FmpEqual -Name 'existing SMART rule still detects WMI failure' -Expected 'finding' -Actual $rule.State
        $sanitized = ConvertTo-FmpSanitizedDiagnostic -Diagnostic ([ordered]@{ storage=$data })
        Assert-FmpEqual -Name 'sanitized JSON preserves WMI count' -Expected 1 -Actual (Get-FmpValue $sanitized 'storage.smart.wmiChecked')
    } elseif ($case[1] -gt 0) {
        Assert-FmpTrue -Name 'NVMe health metrics require no ATA boolean' -Condition ($null -eq @($data.physicalDisks)[0].smartNative.predictFailure)
    }
    if ($case[1] -gt 0 -or $case[2] -eq 'ok') {
        $lim = @($result.Output.limits | Where-Object { $_.key -eq 'smart_prediction_provider_unavailable' })
        Assert-FmpEqual -Name ('limitation native coverage ' + ($case -join '/')) -Expected ($case[1].ToString() + '/' + $case[0]) -Actual ('{0}/{1}' -f $lim[0].values[0],$lim[0].values[1])
        foreach ($lang in @('pt-BR','en')) {
            $locale = Get-Content -LiteralPath (Join-Path $root ('locales/' + $lang + '.json')) -Raw -Encoding UTF8 | ConvertFrom-Json
            Set-FmpRenderLocale -Primary $locale -Language $lang
            $msg = Get-FmpLocalizedLimitation -Key ('limit.' + $lim[0].key) -Canonical $lim[0].detail -Vals $lim[0].values
            Assert-FmpTrue -Name ("$lang localized coverage $($case[1])/$($case[0])") -Condition ($msg -match ("$($case[1]).{1,8}$($case[0])") -and $msg -match 'WMI/CIM' -and $msg -notmatch '\{\d+\}') -Detail $msg
            $summary = Get-FmpSmartNativeSummaryHtml -D @{ storage=$data }
            Assert-FmpTrue -Name ("$lang HTML summary matches native coverage") -Condition (($case[1] -eq 0 -and $summary -match '(Nenhum disco|No disk) ') -or ($case[1] -gt 0 -and $summary -match 'SMART' -and $summary -notmatch '(Nenhum disco|No disk) '))
            $storageHtml = [System.Net.WebUtility]::HtmlDecode((Get-FmpStorageSectionHtml -D @{ storage=$data }))
            Assert-FmpTrue -Name ("$lang storage section does not claim all SMART unavailable") -Condition ($storageHtml -notmatch 'SMART unavailable:' -and ($case[2] -eq 'ok' -or $storageHtml -match 'WMI'))
        }
    } else {
        Assert-FmpTrue -Name 'no native data retains general limitation' -Condition (@($result.Output.limits | Where-Object { $_.key -eq 'smart_unavailable' }).Count -eq 1)
    }
}
$badMock = $mock.Replace("identity='device-number'", "identity='unverified'")
$bad = Invoke-FmpIsolatedCollector -CollectorFile 'Storage.ps1' -MockScript $badMock -InvocationScript '$script:Total=3; $script:Native=3; $script:WmiState="access_denied"; Get-FmpStorageData'
Assert-FmpTrue -Name 'identity mismatch is not counted as native evidence' -Condition (-not $bad.Threw -and $bad.Output.data.nativeSmart.devicesRead -eq 0)
# Reuse the established offline storage regression suite, without running the
# unrelated collector suites or allowing the real query commands to escape.
$storageStart = $harness.IndexOf("Start-FmpSuite '2. Storage collector")
$storageEnd = $harness.IndexOf("Start-FmpSuite '3. Startup collector")
Invoke-Expression $harness.Substring($storageStart, $storageEnd - $storageStart)
Write-Host "Storage coverage: $script:PassCount passed, $script:FailCount failed"
if ($script:FailCount -gt 0) { exit 1 }
