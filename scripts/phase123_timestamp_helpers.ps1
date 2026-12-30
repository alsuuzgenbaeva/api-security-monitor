function ConvertTo-Phase123UtcInstant {
    param(
        [Parameter(Mandatory = $true)]
        [object] $Value,
        [string] $FieldName = 'timestamp'
    )

    if ($null -eq $Value -or [string]::IsNullOrWhiteSpace([string]$Value)) {
        throw "The $FieldName value is empty"
    }

    try {
        $styles = [Globalization.DateTimeStyles]::AssumeUniversal -bor
            [Globalization.DateTimeStyles]::AdjustToUniversal
        return [DateTimeOffset]::Parse(
            [string]$Value,
            [Globalization.CultureInfo]::InvariantCulture,
            $styles)
    }
    catch {
        throw "The $FieldName value '$Value' is not a valid timestamp: $($_.Exception.Message)"
    }
}

function Assert-Phase123CanonicalWindow {
    param(
        [Parameter(Mandatory = $true)]
        [object] $ExpectedStart,
        [Parameter(Mandatory = $true)]
        [object] $ExpectedEnd,
        [Parameter(Mandatory = $true)]
        [object] $ActualStart,
        [Parameter(Mandatory = $true)]
        [object] $ActualEnd
    )

    $expectedStartInstant = ConvertTo-Phase123UtcInstant $ExpectedStart 'expected window start'
    $expectedEndInstant = ConvertTo-Phase123UtcInstant $ExpectedEnd 'expected window end'
    $actualStartInstant = ConvertTo-Phase123UtcInstant $ActualStart 'persisted window start'
    $actualEndInstant = ConvertTo-Phase123UtcInstant $ActualEnd 'persisted window end'

    if ($expectedEndInstant.UtcDateTime.Ticks -le $expectedStartInstant.UtcDateTime.Ticks) {
        throw 'The expected canonical window is not a positive interval'
    }

    if ($actualStartInstant.UtcDateTime.Ticks -ne $expectedStartInstant.UtcDateTime.Ticks -or
        $actualEndInstant.UtcDateTime.Ticks -ne $expectedEndInstant.UtcDateTime.Ticks) {
        $expected = "$($expectedStartInstant.ToUniversalTime().ToString('o', [Globalization.CultureInfo]::InvariantCulture))/$($expectedEndInstant.ToUniversalTime().ToString('o', [Globalization.CultureInfo]::InvariantCulture))"
        $actual = "$($actualStartInstant.ToUniversalTime().ToString('o', [Globalization.CultureInfo]::InvariantCulture))/$($actualEndInstant.ToUniversalTime().ToString('o', [Globalization.CultureInfo]::InvariantCulture))"
        throw "Canonical window mismatch. Expected UTC interval $expected; actual UTC interval $actual"
    }
}
