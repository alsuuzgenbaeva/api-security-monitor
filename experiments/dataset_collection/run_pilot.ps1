param(
    [string]$Target = "http://127.0.0.1:18080",
    [int]$Port = 18080,
    [string]$Metadata = "experiments/dataset_collection/pilot-metadata",
    [string]$Output = "experiments/dataset_collection/pilot-output",
    [switch]$SmokeTest,
    [string[]]$ScenarioIds,
    [string[]]$RunGroupIds,
    [string]$RunSeeds,
    [int]$Seed = 20261228,
    [int]$DurationSeconds = 300
)

$ErrorActionPreference = "Stop"
$repo = (Resolve-Path (Join-Path $PSScriptRoot "../..")).Path
Set-Location $repo

# A Windows PowerShell -File invocation cannot bind the same array parameter
# more than once. The orchestrator passes one comma-delimited value per list;
# normalize it here while retaining support for direct array calls.
$ScenarioIds = @(
    foreach ($value in @($ScenarioIds)) {
        foreach ($item in ($value -split ",")) {
            if (-not [string]::IsNullOrWhiteSpace($item)) { $item.Trim() }
        }
    }
)
$RunGroupIds = @(
    foreach ($value in @($RunGroupIds)) {
        foreach ($item in ($value -split ",")) {
            if (-not [string]::IsNullOrWhiteSpace($item)) { $item.Trim() }
        }
    }
)
$normalizedRunSeeds = @(
    foreach ($value in @($RunSeeds)) {
        foreach ($item in ($value -split ",")) {
            if (-not [string]::IsNullOrWhiteSpace($item)) { [int]$item.Trim() }
        }
    }
)

foreach ($name in @("DB_PASSWORD", "MONITOR_ADMIN_USERNAME", "MONITOR_ADMIN_PASSWORD",
        "TRAFFIC_ADMIN_USERNAME", "TRAFFIC_ADMIN_PASSWORD")) {
    if ([string]::IsNullOrWhiteSpace([Environment]::GetEnvironmentVariable($name))) {
        throw "$name must already be set in the environment; this script never prints or creates credentials."
    }
}
if ($env:TRAFFIC_ADMIN_USERNAME -ne $env:MONITOR_ADMIN_USERNAME -or
    $env:TRAFFIC_ADMIN_PASSWORD -ne $env:MONITOR_ADMIN_PASSWORD) {
    throw "Traffic and application administrator credentials must refer to the same account."
}

$parsedTarget = [Uri]$Target
if ($parsedTarget.Scheme -ne "http" -or $parsedTarget.Host -ne "127.0.0.1" -or
    $parsedTarget.AbsolutePath -ne "/" -or $parsedTarget.UserInfo -or $parsedTarget.Port -ne $Port) {
    throw "Target must be an HTTP loopback origin."
}

$metadataPath = (Join-Path $repo $Metadata)
$outputPath = (Join-Path $repo $Output)
foreach ($path in @($metadataPath, $outputPath)) {
    if (Test-Path -LiteralPath $path) {
        $existing = @(Get-ChildItem -LiteralPath $path -Force)
        if ($existing.Count -gt 0) {
            throw "Refusing to overwrite existing collection files in $path. Choose a new output location."
        }
    } else {
        New-Item -ItemType Directory -Force -Path $path | Out-Null
    }
}

$hasScenarioSelection = $null -ne $ScenarioIds -and $ScenarioIds.Count -gt 0
if ($SmokeTest -and $hasScenarioSelection) {
    throw "SmokeTest and ScenarioIds are mutually exclusive."
}
if ($RunGroupIds -and (-not $hasScenarioSelection -or $RunGroupIds.Count -ne $ScenarioIds.Count)) {
    throw "RunGroupIds must match the selected scenario count."
}
if ($RunGroupIds -and (($RunGroupIds | Select-Object -Unique).Count -ne $RunGroupIds.Count)) {
    throw "RunGroupIds must be unique."
}
if ($DurationSeconds -lt 60 -or $DurationSeconds % 60 -ne 0) {
    throw "DurationSeconds must be a positive whole number of 60-second windows."
}
if ($hasScenarioSelection) {
    if ($ScenarioIds.Count -lt 1) { throw "At least one replacement scenario is required." }
    if (($ScenarioIds | Select-Object -Unique).Count -ne $ScenarioIds.Count) {
        throw "Replacement scenario IDs must be unique."
    }
    $runCount = $ScenarioIds.Count
    $durationSeconds = $DurationSeconds
    $requiredRuns = $runCount
    $minimumWindows = $runCount * [int]($durationSeconds / 60)
} elseif ($SmokeTest) {
    if ($DurationSeconds -ne 300 -and $DurationSeconds -ne 60) {
        throw "SmokeTest supports only the default 60-second duration."
    }
    $runCount = 2
    $durationSeconds = 60
    $requiredRuns = 2
    $minimumWindows = 2
} else {
    $runCount = 12
    $durationSeconds = $DurationSeconds
    $requiredRuns = 12
    $minimumWindows = $runCount * [int]($durationSeconds / 60)
}

$databaseName = "api_security_monitor_phase114_$([Guid]::NewGuid().ToString('N'))"
if ($databaseName -eq "api_security_db" -or $databaseName -notmatch '^api_security_monitor_phase114_[0-9a-f]{32}$') {
    throw "The generated database name is not an approved temporary experimental database."
}

$environmentNames = @(
    "PGPASSWORD",
    "PYTHONPATH",
    "SPRING_DATASOURCE_URL",
    "SPRING_DATASOURCE_USERNAME",
    "SPRING_DATASOURCE_PASSWORD",
    "SPRING_JPA_HIBERNATE_DDL_AUTO",
    "SPRING_PROFILES_ACTIVE",
    "SPRING_MAIN_WEB_APPLICATION_TYPE",
    "SERVER_ADDRESS",
    "SERVER_PORT",
    "DATASET_EXPORT_ENABLED",
    "DATASET_EXPORT_METADATA_DIRECTORY",
    "DATASET_EXPORT_OUTPUT_DIRECTORY",
    "DATASET_EXPORT_REQUIRED_RUN_COUNT",
    "DATASET_EXPORT_MINIMUM_VALID_WINDOWS"
)
$oldEnvironment = @{}
foreach ($name in $environmentNames) {
    $oldEnvironment[$name] = [Environment]::GetEnvironmentVariable($name, "Process")
}

function Restore-ExperimentalEnvironment {
    foreach ($name in $environmentNames) {
        $oldValue = $oldEnvironment[$name]
        if ($null -eq $oldValue) {
            Remove-Item -Path "Env:$name" -ErrorAction SilentlyContinue
        } else {
            Set-Item -Path "Env:$name" -Value $oldValue
        }
    }
}

function Get-SanitizedLogTail {
    param([string]$Path)

    if (-not (Test-Path -LiteralPath $Path)) {
        return "<log file was not created>"
    }
    $text = Get-Content -LiteralPath $Path -Raw -ErrorAction SilentlyContinue
    if ([string]::IsNullOrWhiteSpace($text)) {
        return "<log file is empty>"
    }
    foreach ($secretName in @("DB_PASSWORD", "MONITOR_ADMIN_PASSWORD", "TRAFFIC_ADMIN_PASSWORD", "PGPASSWORD")) {
        $secret = [Environment]::GetEnvironmentVariable($secretName, "Process")
        if (-not [string]::IsNullOrEmpty($secret)) {
            $text = $text.Replace($secret, "<redacted>")
        }
    }
    $text = [Regex]::Replace($text, "(?im)(password|passwd|secret)\s*[:=]\s*[^\s,;]+", '$1=<redacted>')
    if ($text.Length -gt 4000) {
        $text = $text.Substring($text.Length - 4000)
    }
    return $text.Trim()
}

function Stop-OwnedProcess {
    param([System.Diagnostics.Process]$Process)

    if ($null -eq $Process) { return }
    try {
        $Process.Refresh()
        if (-not $Process.HasExited) {
            & taskkill.exe /PID $Process.Id /T /F *> $null
        }
    } catch {
        # Cleanup is best effort; only the process created by this script is targeted.
    }
}

$appStdoutPath = Join-Path $metadataPath "application.stdout.log"
$appStderrPath = Join-Path $metadataPath "application.stderr.log"
$exportStdoutPath = Join-Path $metadataPath "exporter.stdout.log"
$exportStderrPath = Join-Path $metadataPath "exporter.stderr.log"
$app = $null
$databaseCreated = $false
$workflowSucceeded = $false
try {
    $env:PGPASSWORD = $env:DB_PASSWORD
    & createdb.exe -h 127.0.0.1 -U postgres $databaseName
    if ($LASTEXITCODE -ne 0) { throw "Unable to create the temporary experimental database." }
    $databaseCreated = $true

    $portProbe = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Parse("127.0.0.1"), $Port)
    try {
        $portProbe.Start()
    } catch {
        throw "Loopback port $Port is not available."
    } finally {
        if ($null -ne $portProbe) { $portProbe.Stop() }
    }

    $env:SPRING_DATASOURCE_URL = "jdbc:postgresql://127.0.0.1:5432/$databaseName"
    $env:SPRING_DATASOURCE_USERNAME = "postgres"
    $env:SPRING_DATASOURCE_PASSWORD = $env:DB_PASSWORD
    $env:SPRING_JPA_HIBERNATE_DDL_AUTO = "update"
    $env:SPRING_PROFILES_ACTIVE = "local"
    $env:SPRING_MAIN_WEB_APPLICATION_TYPE = "servlet"
    $env:SERVER_ADDRESS = "127.0.0.1"
    $env:SERVER_PORT = "$Port"
    $env:DATASET_EXPORT_ENABLED = "false"

    $app = Start-Process -FilePath ".\mvnw.cmd" -ArgumentList @("spring-boot:run") `
        -WorkingDirectory $repo -WindowStyle Hidden -PassThru `
        -RedirectStandardOutput $appStdoutPath -RedirectStandardError $appStderrPath

    $healthUri = "$Target/api/test"
    $ready = $false
    for ($attempt = 0; $attempt -lt 60; $attempt++) {
        $app.Refresh()
        if ($app.HasExited) {
            $stderrTail = Get-SanitizedLogTail $appStderrPath
            $stdoutTail = Get-SanitizedLogTail $appStdoutPath
            throw "Experimental application exited during startup (code $($app.ExitCode)). stderr: $stderrTail stdout: $stdoutTail"
        }
        try {
            $response = Invoke-WebRequest -Uri $healthUri -UseBasicParsing -TimeoutSec 2
            if ($response.StatusCode -ge 200 -and $response.StatusCode -lt 500) { $ready = $true; break }
        } catch {
            Start-Sleep -Seconds 1
        }
    }
    if (-not $ready) {
        $stderrTail = Get-SanitizedLogTail $appStderrPath
        $stdoutTail = Get-SanitizedLogTail $appStdoutPath
        throw "Experimental application did not become ready on the loopback target. stderr: $stderrTail stdout: $stdoutTail"
    }

    $env:PYTHONPATH = $repo
    $collectionArguments = @(
        "experiments/dataset_collection/collect_pilot.py",
        "--target", $Target,
        "--output", $metadataPath,
        "--runs", $runCount,
        "--duration-seconds", $durationSeconds,
        "--seed", $Seed
    )
    if ($SmokeTest) { $collectionArguments += "--smoke-test" }
    if ($hasScenarioSelection) {
        foreach ($scenarioId in $ScenarioIds) {
            $collectionArguments += @("--scenario-id", $scenarioId)
        }
    }
    if ($RunGroupIds) {
        foreach ($runGroupId in $RunGroupIds) {
            $collectionArguments += @("--run-group-id", $runGroupId)
        }
        $effectiveRunSeeds = if ($normalizedRunSeeds.Count -gt 0) {
            if ($normalizedRunSeeds.Count -ne $RunGroupIds.Count) {
                throw "RunSeeds must match the selected run-group count."
            }
            $normalizedRunSeeds
        } else {
            @($Seed..($Seed + $RunGroupIds.Count - 1))
        }
        foreach ($runSeed in $effectiveRunSeeds) {
            $collectionArguments += @("--run-seed", $runSeed)
        }
}
    & py -3.14 -B @collectionArguments
    if ($LASTEXITCODE -ne 0) { throw "Traffic collection failed; preserving the temporary database and metadata." }

    Start-Sleep -Seconds 12
    $env:SPRING_MAIN_WEB_APPLICATION_TYPE = "none"
    $env:DATASET_EXPORT_ENABLED = "true"
    $env:DATASET_EXPORT_METADATA_DIRECTORY = $metadataPath
    $env:DATASET_EXPORT_OUTPUT_DIRECTORY = $outputPath
    $env:DATASET_EXPORT_REQUIRED_RUN_COUNT = "$requiredRuns"
    $env:DATASET_EXPORT_MINIMUM_VALID_WINDOWS = "$minimumWindows"
    & .\mvnw.cmd spring-boot:run 1> $exportStdoutPath 2> $exportStderrPath
    if ($LASTEXITCODE -ne 0) {
        $stderrTail = Get-SanitizedLogTail $exportStderrPath
        $stdoutTail = Get-SanitizedLogTail $exportStdoutPath
        throw "Dataset export failed; preserving the temporary database and metadata. stderr: $stderrTail stdout: $stdoutTail"
    }
    $workflowSucceeded = $true
} finally {
    Stop-OwnedProcess $app
    Restore-ExperimentalEnvironment
    if ($databaseCreated -and $workflowSucceeded) {
        & dropdb.exe -h 127.0.0.1 -U postgres --if-exists $databaseName
        if ($LASTEXITCODE -ne 0) { throw "The completed experimental database could not be removed." }
    } elseif ($databaseCreated) {
        Write-Warning "Preserving temporary database $databaseName and metadata at $metadataPath for troubleshooting."
    }
}
