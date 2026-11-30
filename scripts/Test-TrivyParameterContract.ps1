#requires -Version 7.0
param([Parameter(Mandatory)][string]$Executable)
$ErrorActionPreference = 'Stop'
$schema = Get-Content (Join-Path $PSScriptRoot '../src/main/resources/io/github/pitinga/trivy/contract.json') -Raw | ConvertFrom-Json
$actual = [System.Collections.Generic.HashSet[string]]::new()
foreach ($command in $schema.commands) {
    $words = @()
    if ($command) { $words = $command -split ' ' }
    $helpText = & $Executable @words --help
    if ($LASTEXITCODE -ne 0) { throw "Help failed: $command" }
    foreach ($line in $helpText) {
        if ($line -match '^\s*(?:-[A-Za-z0-9],\s+)?--([a-z][a-z0-9-]*)(?:\s|=|$)') { [void]$actual.Add($Matches[1]) }
    }
}
$expected = @($schema.flags.flag)
$missing = @($expected | Where-Object { -not $actual.Contains($_) })
$extra = @($actual | Where-Object { $_ -notin $expected })
if ($missing.Count -or $extra.Count) { throw "Contract drift; missing=$($missing -join ',') extra=$($extra -join ',')" }
Write-Host "PASS: $($expected.Count) native flags from Trivy $($schema.baseline)"
