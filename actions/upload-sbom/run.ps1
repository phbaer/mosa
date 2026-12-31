# Fetches mosa-upload of the release this action belongs to, checks its
# SHA-256 and runs it. A mosa-upload on the PATH is used as it is.
# Written for Windows PowerShell 5.1, which every Windows runner has.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

function Fail($message) {
    Write-Host "::error::$message"
    exit 2
}

$installed = Get-Command mosa-upload -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
if ($installed) {
    & $installed.Source
    exit $LASTEXITCODE
}

# PROCESSOR_ARCHITEW6432 is the machine's own when this process is a 32-bit one.
$machine = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
switch ($machine) {
    'AMD64' { $name = 'mosa-upload_windows_amd64.exe' }
    'ARM64' { $name = 'mosa-upload_windows_arm64.exe' }
    default { Fail "mosa-upload has no build for $machine." }
}
$project = Get-Content -Raw -LiteralPath (Join-Path $env:GITHUB_ACTION_PATH '../../pyproject.toml')
if ($project -notmatch '(?m)^version = "([^"]+)"') { Fail 'The release of this action is unknown.' }
$from = $env:MOSA_UPLOAD_DOWNLOADS.TrimEnd('/') + '/v' + $Matches[1]
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
$folder = Join-Path ([IO.Path]::GetTempPath()) ([Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $folder | Out-Null

$code = 2
try {
    $program = Join-Path $folder $name
    $sums = Join-Path $folder 'SHA256SUMS'
    $expected = $env:MOSA_UPLOAD_SHA256
    try {
        Invoke-WebRequest -UseBasicParsing -TimeoutSec 300 -Uri "$from/$name" -OutFile $program
        if (-not $expected) {
            Invoke-WebRequest -UseBasicParsing -TimeoutSec 60 -Uri "$from/SHA256SUMS" -OutFile $sums
            foreach ($line in Get-Content -LiteralPath $sums) {
                if ($line -match '^([0-9a-f]{64}) [ *](.+)$' -and $Matches[2] -eq $name) { $expected = $Matches[1] }
            }
        }
    } catch {
        Fail "mosa-upload cannot be downloaded from ${from}: $($_.Exception.Message)"
    }
    $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $program).Hash
    if (-not $expected -or $actual -ne $expected) { Fail "$name has the SHA-256 $actual, expected $expected." }
    & $program
    $code = $LASTEXITCODE
} finally {
    Remove-Item -Recurse -Force -LiteralPath $folder -ErrorAction SilentlyContinue
}
exit $code
