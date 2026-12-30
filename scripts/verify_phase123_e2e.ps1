<#
.SYNOPSIS
    Bounded, disposable-database end-to-end verification for Phase 12.3.

.DESCRIPTION
    This script starts only resources owned by this run. It never connects to
    the project's primary database: the database name is generated here and
    the guard below rejects the primary name. Credentials are read from
    DB_PASSWORD or PGPASSWORD and are never printed.

    On success, the disposable database and diagnostics are removed. On
    failure, the database and diagnostics are deliberately retained so the
    failure can be inspected. Processes started by this script are stopped in
    either case.
#>

[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
Set-Location -LiteralPath $repo
. (Join-Path $PSScriptRoot 'phase123_timestamp_helpers.ps1')

$exitCode = 1
$workflowSucceeded = $false
$databaseCreated = $false
$environmentSaved = $false
$preflightOnly = $false
$startedProcesses = [System.Collections.Generic.List[object]]::new()
$savedEnvironment = @{}
$environmentNames = @(
    'DB_PASSWORD', 'PGPASSWORD', 'PGHOST', 'PGPORT', 'PGUSER',
    'SPRING_DATASOURCE_URL', 'SPRING_DATASOURCE_USERNAME',
    'SPRING_DATASOURCE_PASSWORD', 'SPRING_JPA_HIBERNATE_DDL_AUTO',
    'SPRING_PROFILES_ACTIVE', 'SPRING_MAIN_WEB_APPLICATION_TYPE',
    'PYTHONPATH', 'SERVER_ADDRESS', 'SERVER_PORT',
    'ML_INFERENCE_ENABLED', 'ML_DETECTION_ENABLED',
    'ML_DETECTION_FIXED_DELAY_MILLIS', 'ML_DETECTION_INITIAL_DELAY_MILLIS',
    'ML_DETECTION_MAX_EXECUTION_MILLIS', 'ML_DETECTION_LOOKBACK_WINDOWS',
    'ML_DETECTION_MAX_CLIENTS_PER_WINDOW', 'ML_DETECTION_MAX_REQUESTS_PER_CLIENT',
    'MONITOR_ADMIN_PASSWORD', 'TRAFFIC_ADMIN_USERNAME', 'TRAFFIC_ADMIN_PASSWORD'
)

function Fail([string] $Message) {
    throw [System.InvalidOperationException]::new($Message)
}

function Quote-SqlLiteral([string] $Value) {
    return "'" + $Value.Replace("'", "''") + "'"
}

function Test-FiniteDouble([double] $Value) {
    return (-not [double]::IsNaN($Value) -and -not [double]::IsInfinity($Value))
}

function Invoke-LoggedNative {
    param(
        [string] $FilePath,
        [string[]] $ArgumentList,
        [string] $LogPath
    )
    $output = @(& $FilePath @ArgumentList 2>&1)
    $code = $LASTEXITCODE
    if ($output.Count -gt 0) {
        $output | Out-File -LiteralPath $LogPath -Encoding utf8
    }
    if ($code -ne 0) {
        Fail "Command failed with exit code $code. See $LogPath"
    }
    return $output
}

function Invoke-DbScalar {
    param(
        [string] $Database,
        [string] $Sql,
        [string] $Label
    )
    if ($Database -eq 'api_security_db') {
        Fail 'Refusing to connect to the primary database name'
    }
    $logPath = Join-Path $diagnostics "psql-$Label.log"
    $output = @(& $psql -X -w -v ON_ERROR_STOP=1 -h $pgHost -p $pgPort -U $pgUser -d $Database -At -F '|' -c $Sql 2>&1)
    $code = $LASTEXITCODE
    if ($output.Count -gt 0) {
        $output | Out-File -LiteralPath $logPath -Encoding utf8
    }
    if ($code -ne 0) {
        Fail "PostgreSQL operation '$Label' failed. See $logPath"
    }
    return (($output | ForEach-Object { $_.ToString() }) -join "`n").Trim()
}

function Invoke-DbFile {
    param(
        [string] $Database,
        [string] $FilePath,
        [string] $Label
    )
    if ($Database -eq 'api_security_db') {
        Fail 'Refusing to connect to the primary database name'
    }
    $logPath = Join-Path $diagnostics "psql-$Label.log"
    $output = @(& $psql -X -w -v ON_ERROR_STOP=1 -h $pgHost -p $pgPort -U $pgUser -d $Database -f $FilePath 2>&1)
    $code = $LASTEXITCODE
    if ($output.Count -gt 0) {
        $output | Out-File -LiteralPath $logPath -Encoding utf8
    }
    if ($code -ne 0) {
        Fail "PostgreSQL file '$Label' failed. See $logPath"
    }
}

function Test-NoMatchingCimInstance([object] $ErrorRecord) {
    $errorId = [string]$ErrorRecord.FullyQualifiedErrorId
    $message = [string]$ErrorRecord.Exception.Message
    return ($errorId -match '(?i)NoMatchingCimInstance|no matching' -or
        $message -match '(?i)no matching')
}

function Test-PortOccupiedViaTcp([int] $Port, [string] $Name) {
    if (-not (Get-Command -Name Test-NetConnection -ErrorAction SilentlyContinue)) {
        Fail "Unable to inspect $Name port ${Port}: Test-NetConnection is unavailable"
    }
    try {
        return [bool](Test-NetConnection -ComputerName '127.0.0.1' -Port $Port `
            -InformationLevel Quiet -WarningAction SilentlyContinue -ErrorAction Stop)
    } catch {
        Fail "Unable to inspect $Name port ${Port} with the TCP fallback: $($_.Exception.Message)"
    }
}

function ConvertTo-ProcessArgument([string] $Value) {
    if ($Value.IndexOf(' ') -ge 0 -or $Value.IndexOf('"') -ge 0) {
        return '"' + $Value.Replace('"', '\"') + '"'
    }
    return $Value
}

function Assert-PortFree([int] $Port, [string] $Name) {
    if (Get-Command -Name Get-NetTCPConnection -ErrorAction SilentlyContinue) {
        try {
            $listeners = @(Get-NetTCPConnection -State Listen -LocalPort $Port -ErrorAction Stop)
            if ($listeners.Count -gt 0) {
                Fail "$Name port $Port is already in use; refusing to touch an existing service"
            }
            return
        } catch {
            # Windows PowerShell 5.1 raises a CIM no-matching-object error for
            # a free local port. That is the expected free-port result.
            if (Test-NoMatchingCimInstance $_) {
                return
            }

            # Some Windows hosts deny the CIM query even though a loopback TCP
            # probe is permitted. Use that independent probe when available;
            # an unavailable or failed fallback remains an inspection failure.
            $occupied = Test-PortOccupiedViaTcp $Port $Name
            if ($occupied) {
                Fail "$Name port $Port is already in use; refusing to touch an existing service"
            }
            return
        }
    }

    $occupied = Test-PortOccupiedViaTcp $Port $Name
    if ($occupied) {
        Fail "$Name port $Port is already in use; refusing to touch an existing service"
    }
}

function Start-OwnedProcess {
    param(
        [string] $FilePath,
        [string[]] $ArgumentList,
        [string] $StdoutPath,
        [string] $StderrPath
    )
    $processArguments = @($ArgumentList | ForEach-Object { ConvertTo-ProcessArgument ([string]$_) })
    $startInfo = New-Object System.Diagnostics.ProcessStartInfo
    $startInfo.FileName = $FilePath
    $startInfo.Arguments = $processArguments -join ' '
    $startInfo.WorkingDirectory = $repo
    $startInfo.UseShellExecute = $false
    $startInfo.CreateNoWindow = $true
    $startInfo.RedirectStandardOutput = $true
    $startInfo.RedirectStandardError = $true
    $process = New-Object System.Diagnostics.Process
    $process.StartInfo = $startInfo
    try {
        [void]$process.Start()
    } catch {
        Fail "Could not start '$FilePath': $($_.Exception.Message)"
    }
    $stdoutTask = $process.StandardOutput.ReadToEndAsync()
    $stderrTask = $process.StandardError.ReadToEndAsync()
    $process | Add-Member -MemberType NoteProperty -Name PhaseStdoutPath -Value $StdoutPath
    $process | Add-Member -MemberType NoteProperty -Name PhaseStderrPath -Value $StderrPath
    $process | Add-Member -MemberType NoteProperty -Name PhaseStdoutTask -Value $stdoutTask
    $process | Add-Member -MemberType NoteProperty -Name PhaseStderrTask -Value $stderrTask
    $process | Add-Member -MemberType NoteProperty -Name PhaseOutputSaved -Value $false
    $startedProcesses.Add($process)
    return $process
}

function Save-OwnedProcessOutput([object] $Process) {
    if (-not $Process -or $Process.PhaseOutputSaved) {
        return
    }
    if (-not $Process.PhaseStdoutTask.IsCompleted -or -not $Process.PhaseStderrTask.IsCompleted) {
        return
    }
    [IO.File]::WriteAllText($Process.PhaseStdoutPath, $Process.PhaseStdoutTask.Result, [Text.Encoding]::UTF8)
    [IO.File]::WriteAllText($Process.PhaseStderrPath, $Process.PhaseStderrTask.Result, [Text.Encoding]::UTF8)
    $Process.PhaseOutputSaved = $true
}

function Stop-OwnedProcess([object] $Process) {
    try {
        if ($Process -and -not $Process.HasExited) {
            & taskkill.exe /PID $Process.Id /T /F *> $null
            [void]$Process.WaitForExit(5000)
        }
        Save-OwnedProcessOutput $Process
    } catch {
        # Preserve the original verification failure. The diagnostics path
        # remains available even if a child process exits during cleanup.
    }
}

function Stop-OwnedProcesses {
    for ($index = $startedProcesses.Count - 1; $index -ge 0; $index--) {
        Stop-OwnedProcess $startedProcesses[$index]
    }
}

function Wait-HttpReady {
    param(
        [string] $Uri,
        [int] $TimeoutSeconds,
        [string] $Label,
        [object] $Process,
        [string] $DiagnosticHint
    )
    $deadline = [DateTime]::UtcNow.AddSeconds($TimeoutSeconds)
    do {
        if ($Process -and $Process.HasExited) {
            $Process.WaitForExit(5000)
            Save-OwnedProcessOutput $Process
            Fail "$Label exited with code $($Process.ExitCode) before becoming ready. See $DiagnosticHint"
        }
        try {
            $response = Invoke-WebRequest -UseBasicParsing -Uri $Uri -TimeoutSec 2 -MaximumRedirection 0
            if ($response.StatusCode -eq 200) {
                return
            }
        } catch {
            # The service may still be booting. Do not echo response bodies.
        }
        Start-Sleep -Milliseconds 500
    } while ([DateTime]::UtcNow -lt $deadline)
    Fail "$Label did not become ready within $TimeoutSeconds seconds. See $DiagnosticHint"
}

function Set-ProcessEnvironment([hashtable] $Values) {
    if (-not $environmentSaved) {
        foreach ($name in $environmentNames) {
            $savedEnvironment[$name] = [Environment]::GetEnvironmentVariable($name, 'Process')
        }
        $environmentSaved = $true
    }
    foreach ($entry in $Values.GetEnumerator()) {
        [Environment]::SetEnvironmentVariable($entry.Key, [string]$entry.Value, 'Process')
    }
}

function Restore-ProcessEnvironment {
    if (-not $environmentSaved) {
        return
    }
    foreach ($name in $environmentNames) {
        [Environment]::SetEnvironmentVariable($name, $savedEnvironment[$name], 'Process')
    }
}

try {
    $password = if ($env:DB_PASSWORD) { $env:DB_PASSWORD } elseif ($env:PGPASSWORD) { $env:PGPASSWORD } else { $null }
    $python = Join-Path $repo '.venv-phase1178\Scripts\python.exe'
    $psql = 'C:\Program Files\PostgreSQL\16\bin\psql.exe'
    $createdb = 'C:\Program Files\PostgreSQL\16\bin\createdb.exe'
    $dropdb = 'C:\Program Files\PostgreSQL\16\bin\dropdb.exe'
    $maven = Join-Path $repo 'mvnw.cmd'
    $migration = Join-Path $repo 'database\migrations\V11__support_ml_behavioral_anomaly_events.sql'
    $validation = Join-Path $repo 'database\validation\validate_V11__support_ml_behavioral_anomaly_events.sql'
    $trafficGenerator = Join-Path $repo 'experiments\traffic-generator\generate.py'
    $diagnosticBase = Join-Path $repo 'target\phase123-e2e'
    $runId = 'run_' + [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssfffZ') + '_' + ([Guid]::NewGuid().ToString('N').Substring(0, 8))
    $diagnostics = Join-Path $diagnosticBase $runId
    New-Item -ItemType Directory -Path $diagnostics -Force | Out-Null

    if (-not $password) {
        'Preflight only: DB_PASSWORD or PGPASSWORD is not set; database-dependent verification was not run.' |
            Out-File -LiteralPath (Join-Path $diagnostics 'preflight.log') -Encoding utf8
        $preflightOnly = $true
        $exitCode = 2
        throw "PostgreSQL credentials are unavailable. Script preflight was recorded at $diagnostics; no database, application, or traffic service was started."
    }

    foreach ($required in @($python, $psql, $createdb, $dropdb, $maven, $migration, $validation, $trafficGenerator)) {
        if (-not (Test-Path -LiteralPath $required -PathType Leaf)) {
            Fail "Required project tool or artifact is missing: $required"
        }
    }

    $pgHost = if ($env:PGHOST) { $env:PGHOST } else { '127.0.0.1' }
    $pgPort = if ($env:PGPORT) { $env:PGPORT } else { '5432' }
    $pgUser = if ($env:PGUSER) { $env:PGUSER } elseif ($env:POSTGRES_USER) { $env:POSTGRES_USER } else { 'postgres' }
    $dbName = 'phase123_e2e_' + [DateTime]::UtcNow.ToString('yyyyMMddTHHmmss') + '_' + ([Guid]::NewGuid().ToString('N').Substring(0, 8))
    if ($dbName -eq 'api_security_db' -or $dbName.Length -gt 63) {
        Fail 'Generated disposable database name failed the safety guard'
    }
    $appUrl = "jdbc:postgresql://${pgHost}:${pgPort}/${dbName}"
    $adminPassword = 'phase123-local-' + [Guid]::NewGuid().ToString('N')

    Assert-PortFree 8765 'Python inference service'
    Assert-PortFree 8080 'Spring Boot application'

    Set-ProcessEnvironment @{
        DB_PASSWORD = $password
        PGPASSWORD = $password
        PGHOST = $pgHost
        PGPORT = $pgPort
        PGUSER = $pgUser
        SPRING_DATASOURCE_URL = $appUrl
        SPRING_DATASOURCE_USERNAME = $pgUser
        SPRING_DATASOURCE_PASSWORD = $password
        SPRING_PROFILES_ACTIVE = 'local'
        SPRING_MAIN_WEB_APPLICATION_TYPE = 'servlet'
        PYTHONPATH = $repo
        SERVER_ADDRESS = '127.0.0.1'
        SERVER_PORT = '8080'
        MONITOR_ADMIN_PASSWORD = $adminPassword
        ML_INFERENCE_ENABLED = 'false'
        ML_DETECTION_ENABLED = 'false'
        SPRING_JPA_HIBERNATE_DDL_AUTO = 'update'
    }

    Invoke-LoggedNative $createdb @('-h', $pgHost, '-p', $pgPort, '-U', $pgUser, '-w', $dbName) (Join-Path $diagnostics 'createdb.log') | Out-Null
    $databaseCreated = $true

    $pythonProcess = Start-OwnedProcess $python @('-B', '-m', 'experiments.dataset_collection.inference_service', '--host', '127.0.0.1', '--port', '8765') `
        (Join-Path $diagnostics 'inference.stdout.log') (Join-Path $diagnostics 'inference.stderr.log')
    Wait-HttpReady 'http://127.0.0.1:8765/health' 30 'Python inference service' $pythonProcess (Join-Path $diagnostics 'inference.stderr.log')
    $health = Invoke-RestMethod -Uri 'http://127.0.0.1:8765/health' -Method Get -TimeoutSec 3
    if ($health.ready -ne $true -or $health.model_name -ne 'random_forest' -or
        $health.model_version -ne 'phase-11.7-11.8/1.0.0' -or
        $health.feature_schema -ne 'api-behavior-window/1.0.0') {
        Fail 'Python inference service health did not report the trusted frozen model identity'
    }

    $bootstrapProcess = Start-OwnedProcess $maven @('-q', 'spring-boot:run') `
        (Join-Path $diagnostics 'spring-bootstrap.stdout.log') (Join-Path $diagnostics 'spring-bootstrap.stderr.log')
    Wait-HttpReady 'http://127.0.0.1:8080/api/test' 75 'Spring Boot bootstrap application' $bootstrapProcess (Join-Path $diagnostics 'spring-bootstrap.stdout.log')

    Invoke-DbFile $dbName $migration 'apply-v11'
    Invoke-DbFile $dbName $validation 'validate-v11'
    $columnCount = [int](Invoke-DbScalar $dbName "SELECT count(*) FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'security_event' AND column_name LIKE 'ml_%';" 'schema-check')
    if ($columnCount -ne 7) {
        Fail "Expected seven ML evidence columns after V11, found $columnCount"
    }

    Stop-OwnedProcess $bootstrapProcess
    $startedProcesses.Remove($bootstrapProcess) | Out-Null
    Set-ProcessEnvironment @{
        DB_PASSWORD = $password
        PGPASSWORD = $password
        PGHOST = $pgHost
        PGPORT = $pgPort
        PGUSER = $pgUser
        SPRING_DATASOURCE_URL = $appUrl
        SPRING_DATASOURCE_USERNAME = $pgUser
        SPRING_DATASOURCE_PASSWORD = $password
        SPRING_PROFILES_ACTIVE = 'local'
        SPRING_MAIN_WEB_APPLICATION_TYPE = 'servlet'
        PYTHONPATH = $repo
        SERVER_ADDRESS = '127.0.0.1'
        SERVER_PORT = '8080'
        MONITOR_ADMIN_PASSWORD = $adminPassword
        TRAFFIC_ADMIN_USERNAME = 'admin'
        TRAFFIC_ADMIN_PASSWORD = $adminPassword
        ML_INFERENCE_ENABLED = 'true'
        ML_DETECTION_ENABLED = 'true'
        ML_DETECTION_FIXED_DELAY_MILLIS = '5000'
        ML_DETECTION_INITIAL_DELAY_MILLIS = '1000'
        ML_DETECTION_MAX_EXECUTION_MILLIS = '30000'
        ML_DETECTION_LOOKBACK_WINDOWS = '2'
        ML_DETECTION_MAX_CLIENTS_PER_WINDOW = '10'
        ML_DETECTION_MAX_REQUESTS_PER_CLIENT = '1000'
        SPRING_JPA_HIBERNATE_DDL_AUTO = 'validate'
    }
    $applicationProcess = Start-OwnedProcess $maven @('-q', 'spring-boot:run') `
        (Join-Path $diagnostics 'spring.stdout.log') (Join-Path $diagnostics 'spring.stderr.log')
    Wait-HttpReady 'http://127.0.0.1:8080/api/test' 75 'ML-enabled Spring Boot application' $applicationProcess (Join-Path $diagnostics 'spring.stdout.log')

    $trafficOutput = Join-Path $diagnostics 'traffic'
    New-Item -ItemType Directory -Path $trafficOutput -Force | Out-Null
    $trafficProcess = Start-OwnedProcess $python @('-B', $trafficGenerator, '--target', 'http://127.0.0.1:8080',
        '--scenario', 'excessive_request_activity', '--seed', '20261231', '--duration-seconds', '60',
        '--request-count', '300', '--rate-per-second', '5', '--max-rate-per-second', '20', '--concurrency', '1',
        '--timeout-seconds', '5', '--align-window', '--profile', 'phase12.3-e2e', '--output', $trafficOutput,
        '--run-group-id', $runId) (Join-Path $diagnostics 'traffic.stdout.log') (Join-Path $diagnostics 'traffic.stderr.log')
    $trafficProcess.WaitForExit()
    Save-OwnedProcessOutput $trafficProcess
    if ($trafficProcess.ExitCode -ne 0) {
        Fail "Controlled traffic generator failed with exit code $($trafficProcess.ExitCode)"
    }
    $metadataFiles = @(Get-ChildItem -LiteralPath $trafficOutput -Filter 'run-metadata.json' -Recurse -File)
    if ($metadataFiles.Count -ne 1) {
        Fail "Expected exactly one traffic-generator metadata file, found $($metadataFiles.Count)"
    }
    $metadata = Get-Content -LiteralPath $metadataFiles[0].FullName -Raw | ConvertFrom-Json
    if ($metadata.completion_status -ne 'completed' -or [int]$metadata.actual_request_count -ne 300 -or
        [int]$metadata.counts.authentication_error -ne 0 -or $metadata.alignment.enabled -ne $true) {
        Fail 'Controlled traffic generator did not complete the authenticated aligned 300-request run'
    }
    $windowStartInstant = ConvertTo-Phase123UtcInstant $metadata.alignment.window_start_utc 'traffic window start'
    $windowEndInstant = ConvertTo-Phase123UtcInstant $metadata.alignment.window_end_utc 'traffic window end'
    $windowStart = $windowStartInstant.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
    $windowEnd = $windowEndInstant.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
    $startLiteral = Quote-SqlLiteral $windowStart
    $endLiteral = Quote-SqlLiteral $windowEnd

    $requestCount = [int](Invoke-DbScalar $dbName "SELECT count(*) FROM api_request_log WHERE client_ip = '127.0.0.1' AND requested_at >= TIMESTAMPTZ $startLiteral AND requested_at < TIMESTAMPTZ $endLiteral;" 'request-persistence')
    if ($requestCount -lt 252) {
        Fail "Expected at least 252 genuine persisted requests in the canonical window, found $requestCount"
    }

    # The 10-second finalization allowance and the 5-second scheduler delay
    # are bounded explicitly here; no model or threshold is changed.
    Start-Sleep -Seconds 18
    $mlSql = @"
SELECT count(*)::text,
       COALESCE(max(ml_model_name), ''),
       COALESCE(max(ml_model_version), ''),
       COALESCE(max(ml_feature_schema), ''),
       COALESCE(max(ml_anomaly_score)::text, ''),
       COALESCE(max(ml_decision_threshold)::text, ''),
       COALESCE(max(ml_window_start)::text, ''),
       COALESCE(max(ml_window_end)::text, '')
FROM security_event
WHERE event_type = 'ML_BEHAVIORAL_ANOMALY'
  AND client_ip = '127.0.0.1'
  AND ml_window_start = TIMESTAMPTZ $startLiteral
  AND ml_window_end = TIMESTAMPTZ $endLiteral;
"@
    $mlFields = (Invoke-DbScalar $dbName $mlSql 'ml-event-check').Split('|')
    if ($mlFields.Count -ne 8 -or [int]$mlFields[0] -lt 1) {
        Fail 'No genuine persisted ML_BEHAVIORAL_ANOMALY event was produced for the generated window'
    }
    if ($mlFields[1] -ne 'random_forest' -or $mlFields[2] -ne 'phase-11.7-11.8/1.0.0' -or
        $mlFields[3] -ne 'api-behavior-window/1.0.0') {
        Fail 'Persisted ML event has an unexpected frozen model identity or feature schema'
    }
    $score = [double]::Parse($mlFields[4], [Globalization.CultureInfo]::InvariantCulture)
    $threshold = [double]::Parse($mlFields[5], [Globalization.CultureInfo]::InvariantCulture)
    if (-not (Test-FiniteDouble $score) -or -not (Test-FiniteDouble $threshold) -or $score -lt $threshold) {
        Fail 'Persisted ML score and threshold are not a valid anomalous prediction'
    }
    try {
        Assert-Phase123CanonicalWindow $windowStart $windowEnd $mlFields[6] $mlFields[7]
    }
    catch {
        Fail $_.Exception.Message
    }
    $mlCountBefore = [int]$mlFields[0]
    Start-Sleep -Seconds 12
    $mlCountAfter = [int](Invoke-DbScalar $dbName "SELECT count(*) FROM security_event WHERE event_type = 'ML_BEHAVIORAL_ANOMALY' AND client_ip = '127.0.0.1' AND ml_window_start = TIMESTAMPTZ $startLiteral AND ml_window_end = TIMESTAMPTZ $endLiteral;" 'duplicate-check')
    if ($mlCountAfter -ne $mlCountBefore) {
        Fail "Repeated scheduler processing created duplicate ML events ($mlCountBefore -> $mlCountAfter)"
    }

    $ruleCount = [int](Invoke-DbScalar $dbName "SELECT count(*) FROM security_event WHERE event_type = 'EXCESSIVE_REQUESTS' AND client_ip = '127.0.0.1' AND occurred_at >= TIMESTAMPTZ $startLiteral AND occurred_at < TIMESTAMPTZ $endLiteral;" 'rule-event-check')
    if ($ruleCount -lt 1) {
        Fail 'No rule-based EXCESSIVE_REQUESTS event was persisted alongside the ML event'
    }
    $workflowSucceeded = $true
    $exitCode = 0
    Write-Output "Phase 12.3 E2E verification passed for disposable database $dbName"
    Write-Output "Persisted requests in canonical window: $requestCount"
    Write-Output "ML_BEHAVIORAL_ANOMALY events before/after retry window: $mlCountBefore/$mlCountAfter"
    Write-Output "Rule-based EXCESSIVE_REQUESTS events: $ruleCount"
} catch {
    if ($preflightOnly) {
        [Console]::Error.WriteLine($_.Exception.Message)
        $exitCode = 2
    } else {
        [Console]::Error.WriteLine("Phase 12.3 E2E verification failed: " + $_.Exception.Message)
        if ($dbName) {
            [Console]::Error.WriteLine("Disposable database retained for inspection: $dbName")
        }
        if ($diagnostics) {
            [Console]::Error.WriteLine("Diagnostics retained at: $diagnostics")
        }
    }
} finally {
    Stop-OwnedProcesses
    if ($workflowSucceeded -and $databaseCreated) {
        try {
            & $dropdb -h $pgHost -p $pgPort -U $pgUser -w $dbName *> $null
            if ($LASTEXITCODE -ne 0) {
                throw "dropdb exited with code $LASTEXITCODE"
            }
            $databaseCreated = $false
        } catch {
            $workflowSucceeded = $false
            $exitCode = 1
            [Console]::Error.WriteLine("Success cleanup could not remove disposable database $dbName; it was retained.")
        }
    }
    try {
        Restore-ProcessEnvironment
    } catch {
        # Do not hide a verification result behind process-environment cleanup.
    }
    if ($workflowSucceeded -and $diagnostics -and (Test-Path -LiteralPath $diagnostics)) {
        Remove-Item -LiteralPath $diagnostics -Recurse -Force
    }
}

exit $exitCode
