#Requires -Version 7.0
param(
    [string]$SqliteLibrary,
    [string]$ResultsRoot = (Join-Path ([IO.Path]::GetTempPath()) 'BlockPost.ProtocolSuite')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false

if (!$SqliteLibrary -and $IsWindows) {
    $SqliteLibrary = Join-Path ([Environment]::SystemDirectory) 'winsqlite3.dll'
}
if (!$SqliteLibrary -or !(Test-Path -LiteralPath $SqliteLibrary -PathType Leaf)) {
    throw 'Укажите абсолютный путь к SQLite 3.54.1 или новее через -SqliteLibrary.'
}
$SqliteLibrary = (Resolve-Path -LiteralPath $SqliteLibrary).Path
$project = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$run = Join-Path ([IO.Path]::GetFullPath($ResultsRoot)) ([Guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $run
$started = [DateTimeOffset]::UtcNow

$coverage = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'coverage.json') -Raw | ConvertFrom-Json
$sourcePaths = @(
    'src/BlockPost/Exchange/PullHttpExchange.cs',
    'src/BlockPost/Exchange/PullExchangeProtocol.cs',
    'src/BlockPost/Exchange/PullSpool.cs',
    'src/BlockPost.Server/GatewayPullEndpoint.cs',
    'src/BlockPost.Server/Exchange/Udp/PullUdpClient.cs',
    'src/BlockPost.Server/Exchange/Udp/PullUdpChannel.cs',
    'src/BlockPost.Server/Exchange/Udp/ThirdParty/Kcp2k/Kcp.cs',
    'src/BlockPost.Server/TransferLimits.cs'
)
$sourceHashes = [ordered]@{}
foreach ($path in $sourcePaths) {
    $sourceHashes[$path] = (Get-FileHash -LiteralPath (Join-Path $project $path)).Hash.ToLowerInvariant()
}

$steps = @(
    @{ Id='soap'; Project='protocol-suite/soap/Soap.Check'; Args=@($run, $SqliteLibrary); Markers=@('PULL_SOAP_PROCESSING_STATUS=PASS', 'PULL_SOAP_CONCURRENCY=PASS', 'PULL_SOAP_QUEUE=PASS', 'PULL_SOAP_PEER_BUSY_QUEUE=PASS', 'PULL_SOAP_PEER_BUSY_RETRY_LIMIT=PASS', 'PULL_SOAP_256_CHECK=PASS') },
    @{ Id='integrity'; Project='protocol-suite/integrity/Integrity.Check'; Args=@($run); Markers=@('BLOCKPOST_INTEGRITY_CHECK=PASS') },
    @{ Id='receiver'; Project='protocol-suite/receiver/Receiver.Check'; Args=@($run, $SqliteLibrary); Markers=@('CHUNK_DEDUP_INTEGRATION=PASS', 'RECEIVER_INTEGRITY_INTEGRATION=PASS', 'RECEIVER_ACCESS_INTEGRATION=PASS', 'RECEIVER_SLICES_INTEGRATION=PASS', 'RECEIVER_UPLOAD_WINDOW_INTEGRATION=PASS', 'TRANSPORT_SELECTION_INTEGRATION=PASS', 'RECEIVER_WINDOW_KCP_RECOVERY=PASS') },
    @{ Id='kcp-upload-window'; Project='protocol-suite/kcp/Kcp.Check'; Args=@('--upload-window'); Markers=@('KCP_UPLOAD_WINDOW PASS', 'KCP_UPLOAD_WINDOW_CANCEL PASS') },
    @{ Id='kcp-paced-retransmission'; Project='protocol-suite/kcp/Kcp.Check'; Args=@('--paced-retransmission'); Markers=@('KCP_PACED_RETRANSMISSION PASS') },
    @{ Id='kcp-idle-progress'; Project='protocol-suite/kcp/Kcp.Check'; Args=@('--idle-progress'); Markers=@('KCP_IDLE_PROGRESS=PASS') },
    @{ Id='kcp-resume'; Project='protocol-suite/kcp/Kcp.Check'; Args=@(); Markers=@('KCP_RESUME PASS', 'KCP_ABANDONED PASS') },
    @{ Id='kcp-partial-response'; Project='protocol-suite/kcp/Kcp.Check'; Args=@('--partial-response'); Markers=@('KCP_PARTIAL_REPLY PASS') },
    @{ Id='kcp-lost-response'; Project='protocol-suite/kcp/Kcp.Check'; Args=@('--lost-response'); Markers=@('KCP_LOST_RESPONSE PASS') },
    @{ Id='persistent-replay'; Project='exchange-replay-check/ExchangeReplay.Check'; Args=@($SqliteLibrary, (Join-Path $run 'replay')); Markers=@('PASS: initial reserve') },
    @{ Id='tunnel'; Project='tunnel-pump-check/TunnelPump.Check'; Args=@(); Markers=@('PASS: encrypted WebSocket duplex') },
    @{ Id='weak-link'; Project='protocol-suite/weak-link/WeakLink.Check'; Args=@($run); Markers=@('SLOW_FRAME_DELIVERED=PASS') }
)

$null = New-Item -ItemType Directory -Path (Join-Path $run 'replay')
$buildLog = Join-Path $run 'build.log'
& dotnet build (Join-Path $PSScriptRoot 'ProtocolSuite.slnx') --configuration Release --nologo *> $buildLog
$buildExit = $LASTEXITCODE
$results = [System.Collections.Generic.List[object]]::new()

foreach ($step in $steps) {
    $logName = $step.Id + '.log'
    $log = Join-Path $run $logName
    if ($buildExit -ne 0) {
        $results.Add([ordered]@{ id=$step.Id; status='NOT_RUN'; reason='build-failed' })
        continue
    }
    $assembly = [IO.Path]::GetFileName($step.Project) + '.dll'
    $binary = Join-Path (Join-Path $project 'checks') (
        (Split-Path -Parent $step.Project) + "/bin/Release/net10.0/$assembly"
    )
    $watch = [Diagnostics.Stopwatch]::StartNew()
    $arguments = @($binary) + $step.Args
    & dotnet @arguments *> $log
    $exitCode = $LASTEXITCODE
    $output = Get-Content -LiteralPath $log -Raw
    if ($null -eq $output) { $output = '' }
    $missing = @($step.Markers | Where-Object { !$output.Contains($_, [StringComparison]::Ordinal) })
    $status = if ($exitCode -eq 0 -and !$missing.Count) { 'PASS' } else { 'FAIL' }
    $results.Add([ordered]@{
        id=$step.Id; status=$status; exitCode=$exitCode
        elapsedMs=$watch.ElapsedMilliseconds; missingMarkers=$missing; log=$logName
    })
}

$failed = @($results | Where-Object { $_.status -ne 'PASS' })
$verdict = if ($buildExit -eq 0 -and !$failed.Count) { 'PASS' } else { 'FAIL' }
$report = [ordered]@{
    status=$verdict
    startedUtc=$started.ToString('o')
    finishedUtc=[DateTimeOffset]::UtcNow.ToString('o')
    buildExitCode=$buildExit
    sourceSha256=$sourceHashes
    checks=$results.ToArray()
    coverage=$coverage
}
$reportPath = Join-Path $run 'report.json'
$report | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $reportPath -Encoding utf8NoBOM
[ordered]@{ status=$verdict; passed=$results.Count-$failed.Count; total=$results.Count; report=$reportPath } |
    ConvertTo-Json -Compress
if ($verdict -ne 'PASS') { exit 1 }
