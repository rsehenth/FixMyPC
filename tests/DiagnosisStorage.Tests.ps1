# Run only the synthetic storage diagnosis and report regressions.
$source = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'Diagnosis.Tests.ps1'))
$setup = $source.Substring(0, $source.IndexOf("Start-FmpSuite 'A."))
$setup = $setup.Replace('$root = Split-Path -Parent $PSScriptRoot', ('$root = ' + "'" + (Split-Path -Parent $PSScriptRoot).Replace("'", "''") + "'"))
$setup = $setup.Replace('New-FmpOutputDirectory $scratch', '')
Invoke-Expression $setup
$start = $source.IndexOf("Start-FmpSuite 'L. SMART")
$end = $source.IndexOf("Write-Host '-- Metricas --'", $start)
Invoke-Expression $source.Substring($start, $end - $start)
Write-Host "Storage diagnosis: $script:PassCount passed, $script:FailCount failed"
if ($script:FailCount -gt 0) { exit 1 }
