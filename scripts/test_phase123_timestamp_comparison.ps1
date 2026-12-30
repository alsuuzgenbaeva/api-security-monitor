<##
.SYNOPSIS
    Credential-independent regression checks for Phase 12.3 UTC window identity.
#>

[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'phase123_timestamp_helpers.ps1')

function Assert-Throws([scriptblock] $Action, [string] $Name) {
    try {
        & $Action
    }
    catch {
        Write-Output "PASS: $Name"
        return
    }
    throw "FAIL: $Name did not reject the input"
}

Assert-Phase123CanonicalWindow `
    '2026-12-30T23:21:00Z' `
    '2026-12-30T23:22:00Z' `
    '2026-12-30T23:21:00+00:00' `
    '2026-12-30T23:22:00+00:00'
Write-Output 'PASS: UTC timestamps compare as the same instants'

Assert-Phase123CanonicalWindow `
    '2026-12-30T23:21:00Z' `
    '2026-12-30T23:22:00Z' `
    '2026-12-31T02:21:00+03:00' `
    '2026-12-31T02:22:00+03:00'
Write-Output 'PASS: UTC+3 timestamps compare as the same UTC instants'

Assert-Throws {
    Assert-Phase123CanonicalWindow `
        '2026-12-30T23:21:00Z' `
        '2026-12-30T23:22:00Z' `
        '2026-12-30T23:22:00Z' `
        '2026-12-30T23:23:00Z'
} 'different canonical window'

Assert-Throws {
    Assert-Phase123CanonicalWindow `
        '2026-12-30T23:21:00Z' `
        '2026-12-30T23:22:00Z' `
        '2026-12-31T02:21:00+03:00' `
        '2026-12-31T02:23:00+03:00'
} 'different UTC+3 end instant'

Write-Output 'Phase 12.3 timestamp comparison regression checks passed.'
