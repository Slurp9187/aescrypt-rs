<#
.SYNOPSIS
Makes the official-CLI fixtures listed in manifest.tsv with the official AES
Crypt command-line tool.

.DESCRIPTION
For each manifest row whose .aes file does not exist yet, writes the row's
plaintext (common::pattern(len) in tests/common.rs) to a temporary file and
encrypts it with the official CLI, then prints the new file's SHA-256 for the
row's sha256 column. Existing files are never touched, only checked against
their recorded hash: once
committed, a fixture is frozen, because each encryption draws fresh random IVs
and a session key, so a remade file would differ byte for byte. To remake one
on purpose, delete it first.

Needs PowerShell 7 and the official CLI (licensed; not run in CI). The CLI is
taken from -AesCrypt, else $env:AESCRYPT_BIN, else the Windows install path.

.EXAMPLE
pwsh tests/fixtures/official/regenerate.ps1
pwsh tests/fixtures/official/regenerate.ps1 -AesCrypt 'C:\Program Files\AES Crypt\aescrypt.exe'
#>
param(
    [string]$AesCrypt = $(if ($env:AESCRYPT_BIN) { $env:AESCRYPT_BIN } else { 'C:\Program Files\AES Crypt\aescrypt.exe' })
)
$ErrorActionPreference = 'Stop'

if (-not (Test-Path -LiteralPath $AesCrypt)) {
    throw "official AES Crypt CLI not found at '$AesCrypt'; pass -AesCrypt or set AESCRYPT_BIN"
}
$version = (& $AesCrypt -v | Select-Object -First 1)
Write-Host "Using $AesCrypt ($version)"
if ($version -ne 'aescrypt_cli 4.0.2.0') {
    Write-Warning "README.md records aescrypt_cli 4.0.2.0; record this version for any file you add."
}

$here = $PSScriptRoot
$scratch = Join-Path ([IO.Path]::GetTempPath()) "aescrypt-rs-fixtures-$PID"
New-Item -ItemType Directory -Force $scratch | Out-Null

# Same bytes as `pattern` in tests/common.rs.
function New-Pattern([int]$len) {
    $b = [byte[]]::new($len)
    for ($i = 0; $i -lt $len; $i++) {
        $b[$i] = [byte]((($i * 31) -bxor ($i -shr 9)) -band 0xFF)
    }
    return , $b
}

try {
    foreach ($line in [IO.File]::ReadAllLines((Join-Path $here 'manifest.tsv'), [Text.Encoding]::UTF8)) {
        if ($line -eq '' -or $line.StartsWith('#')) { continue }
        $file, $len, $iterations, $sha256, $password = $line.Split("`t", 5)
        $out = Join-Path $here $file
        if (Test-Path -LiteralPath $out) {
            $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $out).Hash.ToLowerInvariant()
            if ($actual -ne $sha256) { Write-Warning "$file has SHA-256 $actual, manifest.tsv says $sha256" }
            Write-Host "keep  $file"
            continue
        }
        $plain = Join-Path $scratch "$file.plain"
        [IO.File]::WriteAllBytes($plain, (New-Pattern ([int]$len)))
        $cliArgs = @('-q', '-e', '-p', $password)
        if ($iterations -ne 'default') { $cliArgs += @('-i', $iterations) }
        $cliArgs += @('-o', $out, $plain)
        & $AesCrypt @cliArgs
        if ($LASTEXITCODE -ne 0) { throw "$AesCrypt failed on $file (exit $LASTEXITCODE)" }
        $made = (Get-FileHash -Algorithm SHA256 -LiteralPath $out).Hash.ToLowerInvariant()
        Write-Host "made  $file  sha256 $made  (put it in manifest.tsv in place of '-')"
    }
}
finally {
    Remove-Item -Recurse -Force $scratch -ErrorAction SilentlyContinue
}
