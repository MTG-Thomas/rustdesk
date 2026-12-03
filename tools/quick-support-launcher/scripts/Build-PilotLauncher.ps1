param(
    [Parameter(Mandatory)][string]$PublicPins,
    [Parameter(Mandatory)][string]$OutputDirectory
)

$ErrorActionPreference = 'Stop'
$module = Split-Path -Parent $PSScriptRoot
$output = [IO.Path]::GetFullPath($OutputDirectory)
if (Test-Path -LiteralPath $output) { throw 'Use a new output directory outside the checkout.' }
$root = & git -C $module rev-parse --show-toplevel
if ($LASTEXITCODE -ne 0 -or -not $root) { throw 'Git checkout unavailable.' }
$relative = [IO.Path]::GetRelativePath($root, $output)
if (-not [IO.Path]::IsPathRooted($relative) -and $relative -ne '..' -and
    -not $relative.StartsWith('..' + [IO.Path]::DirectorySeparatorChar)) { throw 'Write the build outside the checkout.' }

function Get-CleanSource {
    $revision = & git -C $module rev-parse --verify HEAD
    if ($LASTEXITCODE -ne 0 -or $revision -cnotmatch '^[0-9a-f]{40}$') { throw 'Git source revision unavailable.' }
    $status = & git -C $module status --porcelain --untracked-files=normal
    if ($LASTEXITCODE -ne 0 -or $status) { throw 'Build from a clean reviewed checkout and write outside it.' }
    return $revision
}

$source = Get-CleanSource
$pinFile = Get-Item -LiteralPath $PublicPins
if ($pinFile.PSIsContainer -or $pinFile.Length -gt 4096) { throw 'Invalid public release inputs.' }
$pins = Get-Content -Raw -LiteralPath $pinFile.FullName | ConvertFrom-Json -AsHashtable
if ($pins -isnot [System.Collections.IDictionary] -or $pins.Count -ne 5) { throw 'Five public release inputs are required.' }
foreach ($key in 'issuer', 'public_key', 'origin', 'version', 'source_revision') {
    if ($pins[$key] -isnot [string] -or [string]::IsNullOrWhiteSpace($pins[$key])) { throw 'A public release input is missing.' }
}
if ($pins.public_key -cnotmatch '^[A-Za-z0-9_-]{43}$' -or
    $pins.source_revision -cnotmatch '^[0-9a-f]{40}$' -or
    $pins.version.Length -gt 100 -or $pins.version -cne $pins.version.Trim()) { throw 'Invalid release key, source revision or version.' }
foreach ($key in 'issuer', 'origin') {
    $value = $pins[$key]
    $uri = $null
    if ($value.Length -gt 256 -or -not [uri]::TryCreate($value, [UriKind]::Absolute, [ref]$uri) -or
        $uri.Scheme -cne 'https' -or -not $uri.Host -or $uri.UserInfo -or $value.Contains('?') -or $value.Contains('#') -or
        ($key -eq 'origin' -and $value -cne $uri.GetLeftPart([UriPartial]::Authority))) { throw 'An HTTPS release issuer and origin are required.' }
}
$publicKey = [Convert]::FromBase64String($pins.public_key.Replace('-', '+').Replace('_', '/') + '=')
$canonicalKey = [Convert]::ToBase64String($publicKey).TrimEnd('=').Replace('+', '-').Replace('/', '_')
if ($canonicalKey -cne $pins.public_key -or $publicKey.Length -ne 32) { throw 'The release public key must use canonical Ed25519 encoding.' }
$normalized = [ordered]@{
    issuer = $pins.issuer
    public_key = $pins.public_key
    origin = $pins.origin
    version = $pins.version
    source_revision = $pins.source_revision
} | ConvertTo-Json -Compress
$pinBytes = [Text.Encoding]::UTF8.GetBytes($normalized)
$encodedPins = [Convert]::ToBase64String($pinBytes).TrimEnd('=').Replace('+', '-').Replace('/', '_')
if ($encodedPins.Length -gt 2048) { throw 'Public release input exceeds the launcher limit.' }

$variables = @{ GOOS = 'windows'; GOARCH = 'amd64'; CGO_ENABLED = '0'; GOFLAGS = ''; GOWORK = 'off'; GOTOOLCHAIN = 'local' }
$prior = @{}
Push-Location $module
try {
    foreach ($name in $variables.Keys) {
        $prior[$name] = [Environment]::GetEnvironmentVariable($name)
        [Environment]::SetEnvironmentVariable($name, $variables[$name])
    }
    $toolchain = & go version
    if ($LASTEXITCODE -ne 0) { throw 'Go toolchain unavailable.' }
    New-Item -ItemType Directory -Path $output | Out-Null
    $executable = Join-Path $output 'quick-support-launcher.exe'
    & go build -mod=readonly -trimpath -buildvcs=false -ldflags ("-X main.releaseBuildPins=" + $encodedPins) -o $executable ./cmd/quick-support
    if ($LASTEXITCODE -ne 0) { throw 'Pilot launcher build failed.' }
    if ((Get-CleanSource) -cne $source) { throw 'Source changed during the launcher build.' }
    [ordered]@{
        contract = 'quick-support-unsigned-launcher-build/1'
        launcher_source_revision = $source
        receiver_source_revision = $pins.source_revision
        receiver_version = $pins.version
        public_pins_sha256 = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($pinBytes)).ToLowerInvariant()
        target = 'windows/amd64'
        go_toolchain = $toolchain
        unsigned_sha256 = (Get-FileHash -LiteralPath $executable -Algorithm SHA256).Hash.ToLowerInvariant()
        bytes = (Get-Item -LiteralPath $executable).Length
    } | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $output 'launcher-build-evidence.json') -Encoding utf8
} finally {
    foreach ($name in $prior.Keys) { [Environment]::SetEnvironmentVariable($name, $prior[$name]) }
    Pop-Location
}
