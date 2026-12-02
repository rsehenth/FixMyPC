# =====================================================================
# FIX MY PC - QualityUpgrade.Tests.ps1
# Regressions for the defects shown by the 0.2.2-preview physical audits
# (score reading, native SMART wording, stability history, latency sample,
# pluralization, print layout). Synthetic documents ONLY: every disk,
# event and timestamp below is invented and built from the public fixture
# diag-healthy-full.json. Nothing here touches the host. Run:
#   powershell -NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File tests\QualityUpgrade.Tests.ps1
# -RenderDir <folder> also writes the synthetic Quick/Full reports (pt-BR, en) for visual review.
# =====================================================================
param([string]$RenderDir = '')
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3.0

$root = Split-Path -Parent $PSScriptRoot
. (Join-Path $root 'src\common\Common.ps1')
. (Join-Path $root 'src\security\ReadOnlyPolicy.ps1')
. (Join-Path $root 'src\security\Privacy.ps1')
. (Join-Path $root 'src\analysis\Evidence.ps1')
. (Join-Path $root 'src\analysis\Rules.ps1')
. (Join-Path $root 'src\analysis\HealthScore.ps1')
. (Join-Path $root 'src\analysis\Diagnosis.ps1')
. (Join-Path $root 'src\reports\HtmlRenderer.ps1')

$script:PassCount = 0
$script:FailCount = 0
$script:Failures = New-Object System.Collections.Generic.List[string]
$script:CurrentSuite = ''
function Assert-FmpTrue {
    param([Parameter(Mandatory)][string]$Name, [bool]$Condition, [string]$Detail = '')
    if ($Condition) { $script:PassCount++; Write-Host ('  [PASS] ' + $Name) }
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
    Assert-FmpTrue -Name $Name -Condition ($Expected -eq $Actual) -Detail ('expected=' + $Expected + ' actual=' + $Actual)
}
function Start-FmpSuite { param([string]$Name) $script:CurrentSuite = $Name; Write-Host ('== ' + $Name + ' ==') }

$ruleConfig = Get-FmpRuleConfig -Root $root
$locPt = (Read-FmpJsonFile -Path (Join-Path $root 'locales\pt-BR.json')).Data
$locEn = (Read-FmpJsonFile -Path (Join-Path $root 'locales\en.json')).Data

# ---------------------------------------------------------------------
# Synthetic documents
# ---------------------------------------------------------------------
function New-SynDisk {
    param([int]$N, [string]$Kind, [bool]$Native)
    $bus = 'SATA'; $media = 'SSD'
    if ($Kind -eq 'nvme') { $bus = 'NVMe' }
    if ($Kind -eq 'hdd') { $media = 'HDD' }
    $metrics = [ordered]@{ temperatureC = 35 + $N; powerOnHours = 1000 + $N; powerCycles = 200 + $N }
    $src = [ordered]@{ temperatureC = 'native-ata-stats' }
    if ($Kind -eq 'nvme') {
        $metrics = [ordered]@{ criticalWarning = 0; temperatureC = 44; availableSparePct = 100; availableSpareThresholdPct = 5; percentageUsed = 4
            powerOnHours = 2000; powerCycles = 300; unsafeShutdowns = 25; mediaAndDataIntegrityErrors = 0; errorLogEntries = 120 }
        $src = [ordered]@{ temperatureC = 'native-nvme' }
    }
    else { $metrics['reallocatedSectors'] = 0; $metrics['currentPendingSectors'] = 0; $metrics['offlineUncorrectable'] = 0; $metrics['udmaCrcErrors'] = $(if ($Kind -eq 'hdd') { 1 } else { 0 }) }
    $sn = [ordered]@{ state = 'ok'; identity = 'verified'; attention = ''; metrics = $metrics; metricSources = $src; limitations = [ordered]@{}; divergences = @() }
    $pred = $false; $predSrc = 'native'; $predState = 'ok'
    if ($Kind -eq 'nvme') { $pred = $null; $predSrc = $null; $predState = 'access_denied' }
    if (-not $Native) { $sn = [ordered]@{ state = 'access_denied'; identity = 'device-number'; attention = ''; metrics = [ordered]@{}; limitations = [ordered]@{} }; $pred = $null; $predSrc = $null }
    $relMetrics = [ordered]@{}
    $relSources = [ordered]@{}
    if ($Native) { $relMetrics['Temperature'] = $metrics['temperatureC']; $relMetrics['PowerOnHours'] = $metrics['powerOnHours']; $relSources['Temperature'] = 'native'; $relSources['PowerOnHours'] = 'native' }
    return [ordered]@{ index = $N; diskRef = ('device-' + $N); osDiskNumber = $N; friendlyName = ('Synthetic ' + $Kind.ToUpperInvariant() + ' Disk ' + $N); mediaType = $media; busType = $bus
        diskType = $(if ($Kind -eq 'sata') { 'sata_ssd' } else { $Kind }); healthStatus = 'Healthy'; operationalStatus = 'Online'; sizeBytes = 1000204886016
        reliability = [ordered]@{ coverage = 'partial'; confidence = 'high'; predictFailure = $pred; predictionSource = $predSrc
            sources = [ordered]@{ counters = 'access_denied'; association = 'empty'; native = $(if ($Native) { 'ok' } else { 'access_denied' }); prediction = $predState }
            metrics = $relMetrics; metricSources = $relSources }
        smartNative = $sn }
}

function New-SynGroup {
    param([string]$Provider, [int]$Id, [datetime[]]$Times, [int]$Level = 2)
    $sorted = @($Times | Sort-Object -Descending)
    return [ordered]@{ provider = $Provider; eventId = $Id; count = $sorted.Count; maxLevel = $Level; msgMissing = $true
        firstSeen = $sorted[$sorted.Count - 1].ToString('yyyy-MM-ddTHH:mm:ssZ'); lastSeen = $sorted[0].ToString('yyyy-MM-ddTHH:mm:ssZ')
        occurrences = @($sorted | ForEach-Object { [ordered]@{ at = $_.ToString('yyyy-MM-ddTHH:mm:ssZ'); level = $Level } }) }
}

function New-SynDoc {
    # Quick ('simple') or Full document with 4 disks, $NativeCount of them read natively, and a 7-day history of
    # application/service failures without restarts. AppCrashes/DotNet/Services drive the stability cases.
    param([string]$Mode = 'simple', [int]$NativeCount = 4, [int]$AppCrashes = 15, [int]$DotNet = 12, [int]$Services = 7, [int]$Hangs = 1, [int]$Restarts = 0, [int]$PowerButton = 0, [int]$BugChecks = 0)
    $fx = Read-FmpJsonFile -Path (Join-Path $root 'tests\fixtures\diag-healthy-full.json')
    $doc = ConvertTo-FmpSerializable -Value $fx.Data
    $end = [datetime]::new(2026, 11, 19, 12, 1, 12, [DateTimeKind]::Utc)
    $doc['run']['mode'] = $Mode
    $doc['run']['symptom'] = 'general'
    $doc['run']['id'] = 'fmp-synthetic-quality'
    $kinds = @('nvme', 'sata', 'hdd', 'sata')
    $doc['storage']['physicalDisks'] = @(for ($i = 0; $i -lt 4; $i++) { New-SynDisk -N $i -Kind $kinds[$i] -Native ($i -lt $NativeCount) })
    $doc['storage']['smart'] = [ordered]@{ status = 'access_denied'; checked = 0; wmiChecked = 0; items = @() }
    $app = @(for ($i = 0; $i -lt $AppCrashes; $i++) { $end.AddHours(-3 - 10 * $i) })
    $net = @(for ($i = 0; $i -lt [Math]::Min($DotNet, $AppCrashes); $i++) { $app[$i].AddSeconds(-1) })
    $svc = @(for ($i = 0; $i -lt $Services; $i++) { $end.AddHours(-5 - 20 * $i) })
    if ($Services -gt 0 -and $AppCrashes -gt 0) { $svc[0] = $app[0].AddSeconds(30) }
    $appGroups = @()
    if ($AppCrashes -gt 0) { $appGroups += (New-SynGroup 'Application Error' 1000 $app) }
    if ($net.Count -gt 0) { $appGroups += (New-SynGroup '.NET Runtime' 1026 $net) }
    if ($Hangs -gt 0) { $appGroups += (New-SynGroup 'Application Hang' 1002 @(for ($i = 0; $i -lt $Hangs; $i++) { $end.AddHours(-50 - $i) })) }
    $sysGroups = @()
    if ($Services -gt 0) { $sysGroups += (New-SynGroup 'Service Control Manager' 7031 $svc) }
    if ($Restarts -gt 0) { $sysGroups += (New-SynGroup 'Microsoft-Windows-Kernel-Power' 41 @(for ($i = 0; $i -lt $Restarts; $i++) { $end.AddDays(-1 - $i) }) 1) }
    if ($BugChecks -gt 0) { $sysGroups += (New-SynGroup 'BugCheck' 1001 @(for ($i = 0; $i -lt $BugChecks; $i++) { $end.AddDays(-1 - $i).AddMinutes(1) })) }
    $doc['events']['restartContext'] = [ordered]@{ items = @(for ($i = 0; $i -lt $Restarts; $i++) { [ordered]@{ at = $end.AddDays(-1 - $i).ToString('yyyy-MM-ddTHH:mm:ssZ'); powerButton = ($i -lt $PowerButton); bugcheck = ($i -lt $BugChecks) } }) }
    $doc['events']['logs']['Application'] = [ordered]@{ status = 'ok'; totalEvents = (@($appGroups | ForEach-Object { $_['count'] }) | Measure-Object -Sum).Sum; truncated = $false; groups = $appGroups }
    $doc['events']['logs']['System'] = [ordered]@{ status = 'ok'; totalEvents = (@($sysGroups | ForEach-Object { $_['count'] }) | Measure-Object -Sum).Sum; truncated = $false; groups = $sysGroups }
    $doc['performance']['topProcessesByCpu'] = @([ordered]@{ name = 'synthetic-build'; idProcess = 4100; percentProcessorTime = 189 }, [ordered]@{ name = 'System'; idProcess = 4; percentProcessorTime = 28 })
    $doc['system']['cpu']['logicalProcessors'] = 20
    # The storage module limitation the collector records when the WMI/CIM predictor stays unavailable.
    foreach ($m in @($doc['modules'])) {
        if ($m['id'] -eq 'storage') { $m['limits'] = @([ordered]@{ key = 'smart_prediction_provider_unavailable'; detail = 'Native SMART coverage.'; values = @($NativeCount, 4) }) }
    }
    if ($Mode -eq 'simple') {
        $null = $doc.Remove('observation')
        $doc['modules'] = @(@($doc['modules']) | Where-Object { $_['id'] -ne 'observation' })
    }
    else {
        # HDD (disk 2) with a short latency sample: three active intervals, average above the warning level.
        $item = [ordered]@{ name = '2 D:'; intervals = 12; activeIntervals = 3
            readLatencyMs = [ordered]@{ count = 3; avg = 24.0; min = 11; max = 41; p90 = 38 }; writeLatencyMs = [ordered]@{ count = 2; avg = 9.0; min = 8; max = 10; p90 = 10 }
            avgQueue = [ordered]@{ count = 12; avg = 0.05; min = 0; max = 0.4; p90 = 0.2 }
            readBytesPerSec = [ordered]@{ count = 12; avg = 52000.0 }; writeBytesPerSec = [ordered]@{ count = 12; avg = 20000.0 } }
        $doc['observation']['disks']['items'] = @(@($doc['observation']['disks']['items']) + @($item))
    }
    return $doc
}

function Invoke-SynPipeline {
    # Same order as fixmypc.ps1 after collection: rules -> score -> diagnosis -> text -> sanitize -> HTML.
    param([System.Collections.IDictionary]$Doc, [string]$Lang = 'pt-BR')
    $mode = [string]$Doc['run']['mode']
    $analysis = Invoke-FmpRules -Diagnostic $Doc -RuleConfig $ruleConfig -Mode $mode
    $score = Get-FmpHealthScore -Analysis $analysis -RuleConfig $ruleConfig -Modules (Get-FmpValue $Doc 'modules')
    $dx = Get-FmpDiagnosis -Diagnostic $Doc -Analysis $analysis -RuleConfig $ruleConfig -Symptom 'general'
    $locs = @($locPt, $locEn); if ($Lang -eq 'en') { $locs = @($locEn, $locPt) }
    Add-FmpDiagnosisText -Diagnosis $dx -Locales $locs -Language $Lang
    $Doc['run']['language'] = $Lang
    $Doc['analysis'] = $analysis; $Doc['healthScore'] = $score; $Doc['diagnosis'] = $dx
    $san = ConvertTo-FmpSanitizedDiagnostic -Diagnostic $Doc
    if ($Lang -eq 'en') { Set-FmpRenderLocale -Primary $locEn -Fallback $locPt -Language 'en' } else { Set-FmpRenderLocale -Primary $locPt -Fallback $locEn -Language 'pt-BR' }
    Reset-FmpMissingLocaleKeys
    $html = Get-FmpHtmlReportText -Diagnostic $san -Synthetic:$true
    return @{ Dx = $dx; Score = $score; Analysis = $analysis; San = $san; Html = $html; Missing = [string[]](Get-FmpMissingLocaleKeys) }
}
function Get-Q { param($Dx, [string]$Id) foreach ($q in @($Dx['questions'])) { if ($q['id'] -eq $Id) { return $q } } return $null }
function Get-Text { param([string]$Html) return [System.Net.WebUtility]::HtmlDecode(($Html -replace '<[^>]+>', ' ')) -replace '\s+', ' ' }

# =====================================================================
Start-FmpSuite '1. Pluralizacao compartilhada (PT-BR e EN)'
Assert-FmpEqual -Name 'indice: singular' -Expected '1 falha' -Actual (Format-FmpTemplate -Template '{0} {0?falha|falhas}' -Values @(1))
Assert-FmpEqual -Name 'indice: plural' -Expected '15 falhas' -Actual (Format-FmpTemplate -Template '{0} {0?falha|falhas}' -Values @(15))
Assert-FmpEqual -Name 'indice: zero usa plural' -Expected '0 falhas' -Actual (Format-FmpTemplate -Template '{0} {0?falha|falhas}' -Values @(0))
Assert-FmpEqual -Name 'forma com placeholder interno' -Expected 'Todos os 4 discos' -Actual (Format-FmpTemplate -Template '{0?O unico disco|Todos os {0} discos}' -Values @(4))
Assert-FmpEqual -Name 'nomeado: singular e plural independentes' -Expected '1 de 4 dispositivos forneceu' -Actual (Format-FmpNamedTemplate -Template '{a} de {b} {b?dispositivo|dispositivos} {a?forneceu|forneceram}' -Values ([ordered]@{ a = 1; b = 4 }) -Language 'pt-BR')
Assert-FmpEqual -Name 'numero localizado 1,0 conta como singular' -Expected 'item' -Actual (Format-FmpTemplate -Template '{0?item|itens}' -Values @('1,0'))
foreach ($pair in @(@('pt-BR', $locPt), @('en', $locEn))) {
    $bad = @($pair[1].PSObject.Properties | Where-Object { @($_.Value | ForEach-Object { [string]$_ }) -match ('\w\((s|es|is|ns|' + [char]0xF5 + 'es)\)') } | ForEach-Object { $_.Name })
    Assert-FmpEqual -Name ('nenhum "(s)" restante em ' + $pair[0]) -Expected '' -Actual ($bad -join ',')
}

# =====================================================================
Start-FmpSuite '2. SMART 4/4 com fontes complementares indisponiveis'
$q4 = Invoke-SynPipeline -Doc (New-SynDoc -NativeCount 4)
$sh = Get-Q $q4.Dx 'storage_health'
Assert-FmpEqual -Name 'storage_health = no com 4/4 nativos' -Expected 'no' -Actual $sh['answer']
Assert-FmpTrue -Name 'texto 4/4 sem "(s)" e com plural correto' -Condition ($sh['text'] -match '4 de 4 dispositivos forneceram' -and $sh['text'] -notmatch '\(s\)') -Detail $sh['text']
$t4 = Get-Text $q4.Html
Assert-FmpTrue -Name 'resumo nao diz que a leitura falhou em 4 discos' -Condition ($t4 -notmatch 'parcial ou indispon\S+ em 4') -Detail 'storageLimited wording present'
Assert-FmpTrue -Name 'resumo: todos os 4 discos forneceram dados SMART nativos' -Condition ($t4 -match 'Todos os 4 discos forneceram dados SMART nativos')
Assert-FmpTrue -Name 'fontes complementares nomeadas separadamente' -Condition ($t4 -match 'fontes complementares do Windows')
Assert-FmpTrue -Name 'sem mensagem de discos sem metricas quando nao ha nenhum' -Condition ($t4 -notmatch 'discos restantes' -and $t4 -notmatch 'disco restante')
Assert-FmpTrue -Name 'cartao nativo sem alerta nao diz "condicao fisica sem confirmacao"' -Condition ($t4 -notmatch 'A condi\S+ f\S+ permanece sem confirma' -and $t4 -match 'A leitura nativa do dispositivo n\S+ apontou alertas')
Assert-FmpTrue -Name 'NVMe sem preditor ATA conta como lido (4/4)' -Condition ((Get-FmpNativeSmartCoverage $q4.San['storage']).read -eq 4)
Assert-FmpTrue -Name 'contador historico (UDMA CRC=1) aparece com nota de acumulado' -Condition ($t4 -match 'Contadores acumulados')
Assert-FmpEqual -Name 'nenhuma chave de locale ausente (pt-BR)' -Expected '' -Actual ($q4.Missing -join ',')

Start-FmpSuite '3. SMART parcial 2/4 e indisponivel 0/4'
$q2 = Invoke-SynPipeline -Doc (New-SynDoc -NativeCount 2)
$t2 = Get-Text $q2.Html
Assert-FmpEqual -Name 'storage_health = partial_unknown com 2/4' -Expected 'partial_unknown' -Actual (Get-Q $q2.Dx 'storage_health')['answer']
Assert-FmpTrue -Name 'mensagem 2/4 diferente de 4/4' -Condition ($t2 -match '2 de 4 discos forneceram dados SMART nativos' -and $t2 -match 'Nos 2 discos restantes')
$q0 = Invoke-SynPipeline -Doc (New-SynDoc -NativeCount 0)
$t0 = Get-Text $q0.Html
Assert-FmpTrue -Name 'mensagem 0/4 explicita a falta de verificacao' -Condition ($t0 -match 'Nenhum disco forneceu dados SMART nativos')
Assert-FmpTrue -Name '0/4 nao afirma ausencia de alertas' -Condition ($t0 -notmatch 'n\S+ apontaram falha cr')
$e2 = Invoke-SynPipeline -Doc (New-SynDoc -NativeCount 2) -Lang 'en'
Assert-FmpTrue -Name 'EN 2/4: remaining disks unverified' -Condition ((Get-Text $e2.Html) -match '2 of 4 disks provided native SMART data' -and (Get-Text $e2.Html) -match 'remaining 2 disks')
Assert-FmpEqual -Name 'nenhuma chave de locale ausente (en)' -Expected '' -Actual ($e2.Missing -join ',')

# =====================================================================
Start-FmpSuite '4. Falhas de aplicativos e servicos sem reinicializacoes'
$ch = Get-Q $q4.Dx 'crash_history'
Assert-FmpEqual -Name 'resposta partial (falhas de app sem reinicios)' -Expected 'partial' -Actual $ch['answer']
Assert-FmpTrue -Name 'texto lista apenas sinais registrados (sem "0 telas azuis")' -Condition ($ch['text'] -notmatch '\b0 ' -and $ch['text'] -match '15 falhas de aplicativo' -and $ch['text'] -match '1 travamento de aplicativo' -and $ch['text'] -match '7 falhas de servi') -Detail $ch['text']
Assert-FmpTrue -Name 'texto informa ausencia de reinicios e telas azuis' -Condition ($ch['text'] -match 'Nenhuma reinicializa\S+ inesperada ou tela azul')
$sup = @($ch['supporting']) -join ' | '
Assert-FmpTrue -Name 'ultima ocorrencia por categoria' -Condition ($sup -match 'ltima falha de aplicativo: 2026-11-19 09:01 UTC' -and $sup -match 'ltima falha de servi') -Detail $sup
Assert-FmpTrue -Name '.NET Runtime pareado como mesmo incidente, sem somar' -Condition ($sup -match '12 das 15 falhas de aplicativo' -and $sup -match 'n\S+o falhas adicionais') -Detail $sup
Assert-FmpTrue -Name 'proximidade com servico sem afirmar causa' -Condition ($sup -match '1 falha de aplicativo ocorreu a at\S+ 60 s' -and $sup -match 'n\S+o demonstra causa')
$sanCh = @($q4.San['diagnosis']['questions'] | Where-Object { $_['id'] -eq 'crash_history' })[0]
Assert-FmpTrue -Name 'sanitizacao nao corta texto nem detalhes (limite 400)' -Condition ($sanCh['text'] -eq $ch['text'] -and (@($sanCh['supporting']) -join '|') -eq (@($ch['supporting']) -join '|') -and $ch['text'].Length -lt 400)
Assert-FmpTrue -Name 'detalhes aparecem no achado do relatorio' -Condition ($t4 -match 'n\S+o falhas adicionais')
Assert-FmpEqual -Name 'contagem de falhas de app preserva os 15 registros' -Expected 15 -Actual ([int]$ch['values']['appCrashes'])
$kf = @($q4.Dx['keyFindings'] | Where-Object { $_['id'] -eq 'crash_history' })[0]
Assert-FmpTrue -Name 'titulo dinamico: falhas de aplicativos e servicos' -Condition ($kf['title'] -match '^Falhas de aplicativos e servi\S+os registradas$') -Detail $kf['title']
Assert-FmpTrue -Name 'hipotese nao afirma falha geral do Windows' -Condition ($kf['hypothesis'] -match 'n\S+o indicam falha geral do Windows')
Assert-FmpTrue -Name 'titulo antigo amplo nao aparece no relatorio' -Condition ($t4 -notmatch 'Rein\S+cios inesperados ou falhas registradas')
$qr = Invoke-SynPipeline -Doc (New-SynDoc -Restarts 2)
$kr = @($qr.Dx['keyFindings'] | Where-Object { $_['id'] -eq 'crash_history' })[0]
Assert-FmpTrue -Name 'com reinicios sem tela azul: titulo nao cita telas azuis' -Condition ($kr['title'] -match '^Reinicializa\S+ inesperadas registradas$') -Detail $kr['title']
Assert-FmpTrue -Name 'com reinicios sem botao: hipotese neutra (sem "instabilidade do sistema")' -Condition ($kr['hypothesis'] -notmatch 'instabilidade do sistema' -and $kr['hypothesis'] -match 'n\S+o distinguem') -Detail $kr['hypothesis']
Assert-FmpTrue -Name 'com reinicios: texto diz que nao houve tela azul' -Condition ((Get-Q $qr.Dx 'crash_history')['text'] -match 'Nenhuma tela azul foi registrada')
Assert-FmpTrue -Name 'com reinicios: sem frase de ausencia de reinicios' -Condition ((Get-Q $qr.Dx 'crash_history')['text'] -notmatch 'Nenhuma reinicializa')
$qs1 = Invoke-SynPipeline -Doc (New-SynDoc -AppCrashes 0 -DotNet 0 -Hangs 0 -Services 3)
Assert-FmpTrue -Name 'falhas de servico recorrentes isoladas, plural correto' -Condition ((Get-Q $qs1.Dx 'crash_history')['text'] -match 'registrou 3 falhas de servi')
$en4 = Invoke-SynPipeline -Doc (New-SynDoc) -Lang 'en'
$che = Get-Q $en4.Dx 'crash_history'
Assert-FmpTrue -Name 'EN: 15 application crashes and 1 application hang' -Condition ($che['text'] -match '15 application crashes' -and $che['text'] -match '1 application hang\b' -and $che['text'] -match '7 service failures') -Detail $che['text']

# =====================================================================
Start-FmpSuite '5. Pontuacao 100 com cobertura parcial e contagens separadas'
Assert-FmpTrue -Name 'nota-base 100 com cobertura < 100%' -Condition ($q4.Score['score'] -eq 100 -and $q4.Score['coveragePct'] -lt 100) -Detail ('score=' + $q4.Score['score'] + ' cov=' + $q4.Score['coveragePct'])
Assert-FmpTrue -Name 'leitura da nota explica falhas historicas fora da nota' -Condition ($t4 -match 'n\S+o acionaram nenhuma regra pontuada')
Assert-FmpTrue -Name 'leitura da nota: nota alta nao significa computador perfeito' -Condition ($t4 -match 'n\S+o significa computador perfeito')
Assert-FmpTrue -Name 'cobertura da investigacao mostra perguntas prioritarias' -Condition ($t4 -match '\(\d+ de \d+ perguntas priorit')
Assert-FmpTrue -Name 'contagens separadas: nota-base, investigacao, nao coletadas' -Condition ($t4 -match '0 achados na nota-base' -and $t4 -match '1 achado da investiga' -and $q4.Html -match '<span class="n">2</span> verifica\S+ n\S+o coletadas neste modo') -Detail 'count strip'
Assert-FmpTrue -Name 'quadro de visao geral na abertura' -Condition ($q4.Html.IndexOf('class="glance"') -gt 0 -and $q4.Html.IndexOf('class="glance"') -lt $q4.Html.IndexOf('id="diagnosis"'))
Assert-FmpTrue -Name 'proxima acao derivada do achado principal' -Condition ($q4.Html -match 'glance-next' -and $t4 -match 'Pr\S+xima a\S+o .{0,40}Monitor de Confiabilidade')

# =====================================================================
Start-FmpSuite '6. Latencia de HDD com amostra curta (Completa)'
$f4 = Invoke-SynPipeline -Doc (New-SynDoc -Mode 'full')
$slow = Get-Q $f4.Dx 'storage_slow'
Assert-FmpTrue -Name 'sinal no maximo parcial' -Condition ($slow['answer'] -in @('partial', 'unknown', 'no')) -Detail $slow['answer']
Assert-FmpEqual -Name 'confianca baixa com poucos intervalos ativos' -Expected 'low' -Actual $slow['confidence']
Assert-FmpTrue -Name 'limitacoes: amostra curta e HDD mecanico' -Condition (@($slow['limitationKeys']) -contains 'diag.lim.latency_small_sample' -and @($slow['limitationKeys']) -contains 'diag.lim.latency_hdd')
Assert-FmpTrue -Name 'amostra curta de latencia nao vira achado principal' -Condition (@($f4.Dx['keyFindings'] | Where-Object { $_['id'] -eq 'storage_slow' }).Count -eq 0)
$one = New-SynDoc -Mode 'full'
$it = @($one['observation']['disks']['items'])[-1]
$it['readLatencyMs']['count'] = 1; $it['writeLatencyMs']['count'] = 1; $it['activeIntervals'] = 1
$o1 = Invoke-SynPipeline -Doc $one
Assert-FmpTrue -Name 'um unico intervalo lento nao vira sinal parcial' -Condition ((Get-Q $o1.Dx 'storage_slow')['answer'] -ne 'partial')
Assert-FmpTrue -Name 'Completa: modo nao gera "nao coletadas" para disco' -Condition ((Get-Text $f4.Html) -notmatch 'Disco ocupado: n\S+o verificado neste modo')

# =====================================================================
Start-FmpSuite '7. CPU por nucleo, memoria comprometida e interface WMI'
Assert-FmpTrue -Name 'CPU por processo explicada em escala por nucleo' -Condition ($t4 -match '100% equivale a um processador l\S+gico, e este PC tem 20' -and $t4 -match '189% corresponde a cerca de 9,[45]%')
Assert-FmpTrue -Name 'memoria comprometida nao confundida com RAM fisica' -Condition ($t4 -match 'n\S+o equivale \S+ RAM f\S+sica')

# =====================================================================
Start-FmpSuite '8. Estrutura do achado, recomendacoes e impressao'
foreach ($label in @('O que encontramos', 'O que isso pode significar', 'O que verificar', 'Por que ainda n')) {
    Assert-FmpTrue -Name ('achado tem a secao "' + $label + '"') -Condition ($t4 -match [regex]::Escape($label))
}
$recIdx = $q4.Html.IndexOf('id="privacy"')
$recPart = $q4.Html.Substring($recIdx)
Assert-FmpTrue -Name 'recomendacoes nao repetem o texto da acao do achado' -Condition ($recPart -notmatch 'verifique quais aplicativos falharam ou travaram')
Assert-FmpTrue -Name 'limitacoes vem logo apos os achados (antes do hardware)' -Condition ($q4.Html.IndexOf('id="limitations"') -lt $q4.Html.IndexOf('id="hardware"') -and $q4.Html.IndexOf('id="limitations"') -gt $q4.Html.IndexOf('id="findings"'))
Assert-FmpTrue -Name 'tabela de perguntas com duas colunas (nao seis)' -Condition ($q4.Html -match 'class="data stack qtable"><thead><tr><th scope="col">[^<]+</th><th scope="col">[^<]+</th></tr>')
Assert-FmpEqual -Name 'estado curto (Running) recebe nowrap' -Expected ' class="nw"' -Actual (Get-FmpCellClass -Html 'Running')
Assert-FmpEqual -Name 'data UTC recebe nowrap' -Expected ' class="nw"' -Actual (Get-FmpCellClass -Html '2026-11-24 16:20 UTC')
Assert-FmpEqual -Name 'tamanho com unidade recebe nowrap' -Expected ' class="nw"' -Actual (Get-FmpCellClass -Html '2,7 GB')
Assert-FmpEqual -Name 'nome longo continua quebravel' -Expected '' -Actual (Get-FmpCellClass -Html 'FoxitPhantomPDFUpdateService')
Assert-FmpEqual -Name 'texto com espacos continua quebravel' -Expected '' -Actual (Get-FmpCellClass -Html 'NT AUTHORITY\LocalService')
$css = [System.IO.File]::ReadAllText((Join-Path $root 'templates\style.css'))
Assert-FmpTrue -Name 'CSS: td.nw sem quebra' -Condition ($css -match 'td\.nw\s*\{[^}]*white-space:\s*nowrap')
Assert-FmpTrue -Name 'CSS impressao: cartoes de disco sem multi-colunas' -Condition ($css -notmatch '\.disk-grid\s*\{[^}]*columns:\s*2')
Assert-FmpTrue -Name 'CSS impressao: cartao em pares rotulo/valor' -Condition ($css -match '\.disk-card \.kv\s*\{\s*grid-template-columns:\s*34mm')
Assert-FmpTrue -Name 'HTML sem script extra alem do de impressao' -Condition (([regex]::Matches($q4.Html, '<script')).Count -eq 1)
Assert-FmpTrue -Name 'HTML sem placeholders nao resolvidos' -Condition ($q4.Html -notmatch '\{[a-zA-Z0-9]+(\?[^}]*)?\}' -and $e2.Html -notmatch '\{[a-zA-Z0-9]+(\?[^}]*)?\}')
Assert-FmpTrue -Name 'consistencia HTML x JSON: texto da pergunta igual' -Condition ($q4.Html.Contains((Get-FmpEsc $ch['text']).Substring(0, 40)))

# =====================================================================
Start-FmpSuite '9. Defeitos da homologacao fisica da Rapida (0.2.3)'
# 1: with every disk read natively, the storage limitation must not mention disks without native metrics.
Assert-FmpTrue -Name 'limitacao 4/4 sem "discos sem metricas"' -Condition ($t4 -match 'todos os 4 discos identificados' -and $t4 -notmatch 'Discos sem m\S+tricas nativas')
Assert-FmpTrue -Name 'limitacao 2/4 mantem "discos sem metricas"' -Condition ($t2 -match '2 de 4 discos identificados' -and $t2 -match 'Discos sem m\S+tricas nativas')
Assert-FmpTrue -Name 'EN limitacao 2/4 com texto original' -Condition ((Get-Text $e2.Html) -match 'Disks without native metrics remain unverified')
# 2: disk cards break only between two whole blocks; the second block names the disk in print.
$cardHtml = [regex]::Match($q4.Html, '<article class="kv-card disk-card">.*?</article>').Value
Assert-FmpEqual -Name 'cartao com dois blocos de impressao' -Expected 2 -Actual ([regex]::Matches($cardHtml, '<div class="disk-part">')).Count
Assert-FmpTrue -Name 'segundo bloco repete o nome do disco' -Condition ($cardHtml -match '<p class="print-only disk-cont">Synthetic NVME Disk 0 ')
Assert-FmpTrue -Name 'CSS impressao: cartao pode quebrar so entre blocos' -Condition ($css -match '\.disk-card\s*\{[^}]*break-inside:\s*auto' -and $css -match '\.disk-part\s*\{\s*break-inside:\s*avoid')
# 3: preferred wrap points instead of mid-word splits.
Assert-FmpEqual -Name 'conta de servico quebra apos a barra' -Expected 'NT AUTHORITY\<wbr>Network<wbr>Service' -Actual (Add-FmpSoftBreaks -Html 'NT AUTHORITY\NetworkService')
Assert-FmpEqual -Name 'id de servico quebra em fronteiras camelCase' -Expected 'Foxit<wbr>Phantom<wbr>PDFUpdate<wbr>Service' -Actual (Add-FmpSoftBreaks -Html 'FoxitPhantomPDFUpdateService')
Assert-FmpEqual -Name 'entidades HTML nunca sao divididas' -Expected '&lt;Redacted&gt;' -Actual (Add-FmpSoftBreaks -Html '&lt;Redacted&gt;')
Assert-FmpEqual -Name 'numeros decimais intactos' -Expected '1.5 GB' -Actual (Add-FmpSoftBreaks -Html '1.5 GB')
# 4: the review steps name the labels that actually appear in the findings.
Assert-FmpTrue -Name 'como revisar cita "O que verificar"' -Condition ($t4 -match "leia 'O que verificar'")
Assert-FmpTrue -Name 'EN: how to review cites "What to check"' -Condition ((Get-Text $e2.Html) -match "read 'What to check'")

# =====================================================================
Start-FmpSuite '10. Defeitos da homologacao fisica da Completa (0.2.3)'
# 1: a restart preceded by the power button is not presented as system instability or as a blue screen.
$pb = Invoke-SynPipeline -Doc (New-SynDoc -Restarts 1 -PowerButton 1)
$pbq = Get-Q $pb.Dx 'crash_history'
$pbk = @($pb.Dx['keyFindings'] | Where-Object { $_['id'] -eq 'crash_history' })[0]
Assert-FmpTrue -Name 'botao de energia: texto registra o botao pressionado' -Condition ($pbq['text'] -match 'Nessa reinicializa\S+, o Windows registrou o bot\S+o de energia pressionado') -Detail $pbq['text']
Assert-FmpTrue -Name 'botao de energia: hipotese de desligamento forcado, sem instabilidade' -Condition ($pbk['hypothesis'] -match 'desligamento for\S+ado' -and $pbk['hypothesis'] -match 'n\S+o indicam instabilidade') -Detail $pbk['hypothesis']
Assert-FmpTrue -Name 'botao de energia: titulo sem telas azuis' -Condition ($pbk['title'] -match '^Reinicializa\S+ inesperadas registradas$')
$pb2 = Invoke-SynPipeline -Doc (New-SynDoc -Restarts 2 -PowerButton 1)
Assert-FmpTrue -Name 'botao em 1 de 2 reinicios: hipotese neutra, nao de desligamento forcado' -Condition (@($pb2.Dx['keyFindings'] | Where-Object { $_['id'] -eq 'crash_history' })[0]['hypothesis'] -notmatch 'desligamento for' -and (Get-Q $pb2.Dx 'crash_history')['text'] -match 'Em 1 das 2 reinicializa')
$bs = Invoke-SynPipeline -Doc (New-SynDoc -Restarts 1 -PowerButton 1 -BugChecks 1)
$bsk = @($bs.Dx['keyFindings'] | Where-Object { $_['id'] -eq 'crash_history' })[0]
Assert-FmpTrue -Name 'com tela azul: titulo cita telas azuis e hipotese de instabilidade' -Condition ($bsk['title'] -match 'telas azuis' -and $bsk['hypothesis'] -match 'instabilidade do sistema') -Detail ($bsk['title'] + ' | ' + $bsk['hypothesis'])
# 3: history partly scored: the reading does not claim the history stays out of the base score.
$pbt = Get-Text $pb.Html
if (@($pb.Analysis['findings'] | Where-Object { $_['category'] -eq 'events' }).Count -gt 0) {
    Assert-FmpTrue -Name 'historico com achado na nota-base: leitura coerente' -Condition ($pbt -match 'achado da nota-base trata do mesmo hist' -and $pbt -notmatch 'elas n\S+o entram na nota-base')
}
else { Assert-FmpTrue -Name 'historico sem achado de eventos: leitura de nao pontuado' -Condition ($pbt -match 'n\S+o acionaram nenhuma regra pontuada') }
# 2: idle disks are not measured, but they no longer turn a normal measurement into "inconclusive".
$idleDoc = New-SynDoc -Mode 'full'
$idleItem = @($idleDoc['observation']['disks']['items'])[-1]
foreach ($f in @('readLatencyMs', 'writeLatencyMs')) { $idleItem[$f] = [ordered]@{ count = 0; avg = $null; max = $null; p90 = $null } }
$idleItem['activeIntervals'] = 0
$idleItem['avgQueue'] = [ordered]@{ count = 12; avg = 0; max = 0 }
$idleItem['readBytesPerSec'] = [ordered]@{ count = 12; avg = 0 }
$idleItem['writeBytesPerSec'] = [ordered]@{ count = 12; avg = 0 }
$idle = Invoke-SynPipeline -Doc $idleDoc
$iq = Get-Q $idle.Dx 'storage_slow'
Assert-FmpEqual -Name 'disco medido normal + disco ocioso: resposta "nao"' -Expected 'no' -Actual $iq['answer']
Assert-FmpTrue -Name 'texto informa o disco ocioso nao medido' -Condition ($iq['text'] -match '1 disco ficou sem atividade na janela e n\S+o p\S+de ser medido') -Detail $iq['text']
$idleItem['readBytesPerSec']['avg'] = 8192
$missingTimers = @(Get-FmpDiagStorageQuestions $idleDoc $ruleConfig)[1]
Assert-FmpTrue -Name 'atividade de disco sem temporizador fica inconclusiva e nao e marcada ociosa' -Condition (
    $missingTimers['answer'] -eq 'unknown' -and $null -eq (Get-FmpValue $missingTimers 'values.idleDisks'))
$onlyIdle = New-SynDoc -Mode 'full'
foreach ($it2 in @($onlyIdle['observation']['disks']['items'])) { foreach ($f in @('readLatencyMs', 'writeLatencyMs')) { $it2[$f] = [ordered]@{ count = 0; avg = $null; max = $null; p90 = $null } }; $it2['activeIntervals'] = 0 }
Assert-FmpEqual -Name 'todos os discos ociosos: continua inconclusivo' -Expected 'unknown' -Actual (Get-Q (Invoke-SynPipeline -Doc $onlyIdle).Dx 'storage_slow')['answer']
# 4: methodology lists print in two columns so its tail does not spill alone onto a last page.
Assert-FmpTrue -Name 'CSS impressao: metodologia em duas colunas' -Condition ($css -match '#methodology ul\.limits\s*\{\s*columns:\s*2')

# =====================================================================

Start-FmpSuite '11. Gate final: memoria, privacidade, cobertura e latencia'
function New-GateMemoryDoc {
    param([object[]]$Available, [object[]]$Pages, [object[]]$Commit, [int]$Interval = 5)
    $doc = New-SynDoc -Mode 'full'
    $obs = $doc['observation']
    $obs['intervals'] = $Available.Count
    $obs['intervalSec'] = $Interval
    $obs['actualSec'] = $Available.Count * $Interval
    $mem = $obs['memory']
    $mem['series'] = @(for ($i = 0; $i -lt $Available.Count; $i++) {
        [ordered]@{ availableMB = $Available[$i]; pagesInputPerSec = $Pages[$i]; commitPct = $Commit[$i] }
    })
    foreach ($field in @('availableMB', 'pagesInputPerSec', 'commitPct')) {
        $values = @($mem['series'] | ForEach-Object { $_[$field] } | Where-Object { $null -ne $_ } | Sort-Object)
        $stats = $values | Measure-Object -Average -Minimum -Maximum
        $mem[$field] = [ordered]@{ count = $values.Count; avg = $stats.Average; min = $stats.Minimum; max = $stats.Maximum; p90 = $null }
    }
    return $doc
}

$highRam = @(15517, 16400, 16400, 16400, 16400, 16400, 16400, 16400, 16873)
$recordedRate = @(1641.9, 9, 538, 771, 80, 1100, 505, 360, 403.2)
$lowRam = @(480) * 9
$lowCommit = @(39.1) * 9
$steadyPages = @(600) * 9
$quietPages = @(0) * 9
$highCommit = @(94) * 9
$memory = @{
    report = New-GateMemoryDoc $highRam $recordedRate $lowCommit
    sustained = New-GateMemoryDoc $lowRam $steadyPages $lowCommit
    lowOnly = New-GateMemoryDoc $lowRam $quietPages $lowCommit
    peak = New-GateMemoryDoc $highRam (@(6000) + @(0) * 8) $lowCommit
    lowWithPeak = New-GateMemoryDoc $lowRam (@(6000) + @(0) * 8) $lowCommit
    incomplete = New-GateMemoryDoc $highRam (@($null) * 9) $lowCommit
    converging = New-GateMemoryDoc $lowRam $steadyPages $highCommit
    nonOverlapping = New-GateMemoryDoc (@(20) * 5 + @(1700) * 4) (@(0) * 5 + @(1500) * 4) $lowCommit
    shortWindow = New-GateMemoryDoc $lowRam $steadyPages $lowCommit -Interval 1
}
$memory['shortWindow']['observation']['actualSec'] = 1
$memory['report']['observation']['memory']['availableMB']['avg'] = 16347.6
foreach ($expect in @(
        @('report', 'no'), @('sustained', 'yes'), @('lowOnly', 'partial'), @('peak', 'no'),
        @('lowWithPeak', 'partial'), @('incomplete', 'unknown'), @('converging', 'yes'),
        @('nonOverlapping', 'partial'), @('shortWindow', 'partial'))) {
    $q = Get-FmpDiagMemoryQuestion $memory[$expect[0]] $ruleConfig
    Assert-FmpEqual -Name ('memoria: ' + $expect[0]) -Expected $expect[1] -Actual $q['answer']
}
$snapshot = @{ performance = @{ memory = @{ availablePct = 50; availableMB = 8192 } } }
Assert-FmpEqual -Name 'snapshot com RAM livre e commit indisponivel fica inconclusivo' -Expected 'unknown' -Actual (
    Get-FmpDiagMemoryQuestion $snapshot $ruleConfig)['answer']
$reportMemory = Invoke-SynPipeline -Doc $memory['report']
$m = Get-Q $reportMemory.San['diagnosis'] 'memory_pressure'
Assert-FmpTrue -Name 'atividade de leitura com RAM disponivel: texto preservado e contextualizado no JSON' -Condition (
    $m['text'].Contains('600,9') -and $m['text'] -match 'execut\S+veis') -Detail $m['text']
Assert-FmpTrue -Name 'atividade de leitura com RAM disponivel: mesma explicacao no HTML' -Condition (
    (Get-Text $reportMemory.Html).Contains($m['text'])) -Detail $m['text']
Assert-FmpTrue -Name 'atividade de leitura sem pressao nao entra nos achados' -Condition (
    @($reportMemory.Dx['keyFindings'] | Where-Object { $_['id'] -eq 'memory_pressure' }).Count -eq 0)
Assert-FmpTrue -Name 'RAM baixa e dados convergentes preservam as duas evidencias' -Condition (
    (Get-FmpDiagMemoryQuestion $memory['converging'] $ruleConfig)['values']['sustainedPaging'] -eq $true -and
    (Get-FmpDiagMemoryQuestion $memory['converging'] $ruleConfig)['values']['sustainedCommit'] -eq $true)

$highCommitOnly = Invoke-SynPipeline -Doc (New-GateMemoryDoc $highRam $quietPages $highCommit) -Lang 'en'
$commitFinding = $highCommitOnly.San['diagnosis']['keyFindings'] | Where-Object { $_['id'] -eq 'memory_pressure' }
Assert-FmpTrue -Name 'commit alto com RAM disponivel nao atribui o sinal a falta de RAM' -Condition (
    $commitFinding['answer'] -eq 'partial' -and $commitFinding['hypothesis'].Contains('or high commit') -and
    -not $commitFinding['hypothesis'].StartsWith('Lack of available memory'))

$versions = @('1.2.3', '1.2.3.4', '2.0.300.7', '1.2.3-beta.2+build.42',
    '192.168.0.17', '8.8.8.8', '2001:db8:1:2:3:4:5:6', 'fe80::4%12', '::ffff:192.0.2.8',
    'https://8.8.4.4:443/a', 'https://[2001:db8::1]/a', 'http://127.1/a', 'http://[::ffff:192.0.2.8]/a',
    'C:\Users\Synthetic-User\app\1.2.3.4', 'tcp=10.0.2.7 build=10.0.26100.1742', '255.255.255.255', '001.002.003.004', '2001:db8::192.0.2.8', '2001:db8:1:2:3:4:192.0.2.8')
$masked = @('1.2.3', '<IP>', '2.0.300.7', '1.2.3-beta.2+build.42',
    '<IP>', '<IP>', '<IP>', '<IP>', '<IP>',
    '<Path>', '<Path>', '<Path>', '<Path>',
    '<Path>', 'tcp=<IP> build=10.0.26100.1742', '<IP>', '<IP>', '<IP>', '<IP>')
$versionDoc = @{ advanced = @{ installedApps = @{ items = @(foreach ($v in $versions) { @{ displayVersion = $v } }) } }
    displayVersion = '1.2.3.4'; arbitrary = '1.2.3.4'; bareBuild = '2.0.300.7'; path = 'C:\Users\Synthetic-User\app.exe' }
$sanVersions = ConvertTo-FmpSanitizedDiagnostic $versionDoc
for ($i = 0; $i -lt $versions.Count; $i++) {
    Assert-FmpEqual -Name ('versao tipada e privacidade: caso ' + $i) -Expected $masked[$i] -Actual $sanVersions['advanced']['installedApps']['items'][$i]['displayVersion']
}
Assert-FmpTrue -Name 'privacidade fora da lista de aplicativos e em caminhos tipados' -Condition (
    $sanVersions['displayVersion'] -eq '<IP>' -and $sanVersions['arbitrary'] -eq '<IP>' -and $sanVersions['bareBuild'] -eq '<IP>' -and $sanVersions['path'] -eq '<Redacted>')

$diskDoc = New-SynDoc -Mode 'full' -AppCrashes 0 -DotNet 0 -Services 0 -Hangs 0
$disk = $diskDoc['observation']['disks']['items'][-1]
$disk['readLatencyMs'] = [ordered]@{ count = 1; avg = 120; p90 = 120 }
$disk['writeLatencyMs'] = [ordered]@{ count = 9; avg = 10.5; p90 = 12 }
$disk['activeIntervals'] = 9
$q = @(Get-FmpDiagStorageQuestions $diskDoc $ruleConfig)[1]
Assert-FmpTrue -Name 'um pico de leitura nao herda a quantidade de amostras da gravacao' -Condition ($q['answer'] -notin @('yes', 'partial'))
$disk['readLatencyMs'] = [ordered]@{ count = 2; avg = 62; p90 = 73 }
$q = @(Get-FmpDiagStorageQuestions $diskDoc $ruleConfig)[1]
Assert-FmpTrue -Name 'duas leituras lentas: baixa confianca mesmo com nove intervalos de gravacao' -Condition (
    $q['confidence'] -eq 'low' -and @($q['limitationKeys']) -contains 'diag.lim.latency_small_sample')
$disk['readLatencyMs'] = [ordered]@{ count = 9; avg = 62; min = 52; max = 102; p90 = 102 }
$q = @(Get-FmpDiagStorageQuestions $diskDoc $ruleConfig)[1]
Assert-FmpTrue -Name 'HDD com media alta mesmo sem o pico: leitura continua alta' -Condition (
    $q['answer'] -eq 'yes' -and $q['values']['readAvgWithoutPeakMs'] -eq 57)
$disk['readLatencyMs'] = [ordered]@{ count = 9; avg = 61.95; min = 0.27; max = 470.17; p90 = 470.17 }
$disk['writeLatencyMs'] = [ordered]@{ count = 9; avg = 10.52; min = 0.25; max = 59.9; p90 = 59.9 }
$disk['avgQueue'] = [ordered]@{ count = 9; avg = 0.64; max = 1.53 }
foreach ($field in @('memory', 'intervals', 'intervalSec', 'actualSec')) { $diskDoc['observation'][$field] = $memory['report']['observation'][$field] }
$diskDoc['advanced']['installedApps'] = [ordered]@{ status = 'pass'; totalCount = 3; truncated = $false; items = @(
    [ordered]@{ displayName = ('SyntheticApplicationWithLongUnbrokenName' * 2); displayVersion = '2.0.300.7'; publisher = 'Synthetic' },
    [ordered]@{ displayName = 'Synthetic Ambiguous Version'; displayVersion = '1.2.3.4'; publisher = 'Synthetic' },
    [ordered]@{ displayName = 'Synthetic Private Publisher'; displayVersion = '1.2.3'; publisher = 'C:\Users\Synthetic-User\data' }) }
foreach ($lang in @('pt-BR', 'en')) {
    $pipeline = Invoke-SynPipeline -Doc $diskDoc -Lang $lang
    $q = Get-Q $pipeline.San['diagnosis'] 'storage_slow'
    $text = Get-Text $pipeline.Html
    $coverage = if ($lang -eq 'en') { 'Priority questions with evidence' } else { 'Perguntas priorit\S+rias com evid\S+ncias' }
    $caveat = if ($lang -eq 'en') { 'across all priorities' } else { 'em todas as prioridades' }
    $load = if ($lang -eq 'en') { 'workload could not be characterized' } else { 'o tipo de carga \S+ desconhecido' }
    $meanWithoutPeak = if ($lang -eq 'en') { '10.9 ms' } else { '10,9 ms' }
    $p90 = if ($lang -eq 'en') { '470.2 ms' } else { '470,2 ms' }
    Assert-FmpTrue -Name ('HDD: latencia observada, p90, fila e carga desconhecida ' + $lang) -Condition (
        $q['answer'] -eq 'partial' -and $q['confidence'] -eq 'medium' -and $q['text'].Contains('62 ms') -and
        $q['text'].Contains($p90) -and $q['values']['queueAvg'] -eq 0.64 -and
        $q['values']['readAvgWithoutPeakMs'] -eq 10.92 -and ($q['supporting'] -join ' ').Contains($meanWithoutPeak) -and
        ($q['limitations'] -join ' ') -match $load -and $text -match $load -and $text.Contains($meanWithoutPeak))
    $detailOnly = ConvertTo-FmpSerializable -Value $pipeline.San
    $detailOnly['diagnosis']['keyFindings'] = @($detailOnly['diagnosis']['keyFindings'] | Where-Object { $_['id'] -ne 'storage_slow' })
    $detailHtml = Get-Text (Get-FmpHtmlReportText -Diagnostic $detailOnly -Synthetic:$true)
    Assert-FmpTrue -Name ('pico e carga aparecem no HTML mesmo fora dos achados principais ' + $lang) -Condition (
        $detailHtml -match $load -and $detailHtml.Contains($meanWithoutPeak))
    Assert-FmpTrue -Name ('cobertura distingue prioridade e total ' + $lang) -Condition (
        $pipeline.Dx['coveragePct'] -eq 100 -and $pipeline.Score['coveragePct'] -lt 100 -and
        $text -match $coverage -and $text.Contains($caveat) -and $pipeline.Missing.Count -eq 0)
    Assert-FmpTrue -Name ('HTML escapa mascaras e preserva o build tipado ' + $lang) -Condition (
        $pipeline.Html.Contains('&lt;IP&gt;') -and $pipeline.Html.Contains('&lt;Path&gt;') -and
        $pipeline.Html.Contains('2.0.300.7') -and -not $pipeline.Html.Contains('Synthetic-User'))
}

if ($RenderDir -ne '') {
    Set-FmpAllowedWriteRoot $RenderDir
    New-FmpOutputDirectory $RenderDir
    foreach ($c in @(@('quick', 'simple'), @('full', 'full'))) {
        foreach ($lang in @('pt-BR', 'en')) {
            $r = Invoke-SynPipeline -Doc (New-SynDoc -Mode $c[1]) -Lang $lang
            Write-FmpUtf8File -Path (Join-Path $RenderDir ($c[0] + '.' + $lang + '.html')) -Text $r.Html
        }
    }
    foreach ($lang in @('pt-BR', 'en')) {
        $r = Invoke-SynPipeline -Doc $diskDoc -Lang $lang
        Write-FmpUtf8File -Path (Join-Path $RenderDir ('release-gate.' + $lang + '.html')) -Text $r.Html
        Write-FmpUtf8File -Path (Join-Path $RenderDir ('release-gate.' + $lang + '.json')) -Text (ConvertTo-Json -InputObject $r.San -Depth 48)
        $r.San['diagnosis']['keyFindings'] = @($r.San['diagnosis']['keyFindings'] | Where-Object { $_['id'] -ne 'storage_slow' })
        Write-FmpUtf8File -Path (Join-Path $RenderDir ('release-detail.' + $lang + '.html')) -Text (Get-FmpHtmlReportText -Diagnostic $r.San -Synthetic:$true)
    }
    Write-Host ('Rendered synthetic reports to ' + $RenderDir)
}

Write-Host ''
Write-Host ('QualityUpgrade: ' + $script:PassCount + ' passed, ' + $script:FailCount + ' failed')
foreach ($f in $script:Failures) { Write-Host ('  ' + $f) -ForegroundColor Red }
if ($script:FailCount -gt 0) { exit 1 }
exit 0
