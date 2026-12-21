param(
    [Parameter(Mandatory)][string]$Version,
    [Parameter(Mandatory)][string]$SourceSha,
    [Parameter(Mandatory)][string]$ArtifactSha256,
    [Parameter(Mandatory)][string]$Signature
)
$ErrorActionPreference = 'Stop'
if ($Version -notmatch '^[0-9]{1,5}\.[0-9]{1,5}\.[0-9]{1,5}$' -or
    $SourceSha -notmatch '^[a-f0-9]{40}$' -or $ArtifactSha256 -notmatch '^[a-f0-9]{64}$' -or
    $Signature -notmatch '^[A-Za-z0-9+/]{128}$') { throw 'Invalid Beta publication inputs.' }
$handoff = [uri]$env:BETA_ARTIFACT_LINK
if (!$handoff.IsAbsoluteUri -or $handoff.Scheme -ne 'https' -or
    $handoff.Host -notmatch '(?:^|\.)(?:blob\.core\.windows\.net|actions\.githubusercontent\.com|actions-results\.githubusercontent\.com|githubusercontent\.com|oaiusercontent\.com|github\.com)$') {
    throw 'Missing or unexpected HTTPS artifact handoff.'
}
$work = Join-Path $env:RUNNER_TEMP ('batteryx-publish-' + [guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $work
$outer = Join-Path $work 'artifact.zip'
try {
    Invoke-WebRequest -Uri $handoff -OutFile $outer -TimeoutSec 75 -MaximumRedirection 2
} catch { throw 'Private artifact handoff download failed; no release was created.' }
if ((Get-FileHash -LiteralPath $outer -Algorithm SHA256).Hash -ine $ArtifactSha256) {
    throw 'Private Actions artifact digest mismatch.'
}
$package = "BatteryX-$Version-win-x64.zip"
$manifestName = 'BatteryX-update.json'
$setup = 'BatteryX-Setup-win-x64.exe'
$names = @($package,$manifestName,$setup,'build-info.json','SHA256SUMS.txt','THIRD-PARTY-NOTICES.txt')
Add-Type -AssemblyName System.IO.Compression.FileSystem
$zip = [IO.Compression.ZipFile]::OpenRead($outer)
try {
    foreach($name in $names) {
        $entries = @($zip.Entries | Where-Object FullName -CEQ $name)
        if($entries.Count -ne 1 -or $entries[0].Length -le 0 -or $entries[0].Length -gt 200MB) {
            throw "Expected exactly one bounded $name in the verified archive."
        }
        [IO.Compression.ZipFileExtensions]::ExtractToFile($entries[0],(Join-Path $work $name))
    }
} finally { $zip.Dispose() }
$manifestPath = Join-Path $work $manifestName
$manifestBytes = [IO.File]::ReadAllBytes($manifestPath)
if($manifestBytes.Length -gt 65536) { throw 'Update manifest exceeds its size limit.' }
$keyValues = (Get-Content -LiteralPath (Join-Path $PSScriptRoot 'beta-public-key.txt') -Raw).Trim()
$coords = [Convert]::FromBase64String($keyValues)
if($coords.Length -ne 96) { throw 'Trial public key is invalid.' }
[byte[]]$x = $coords[0..47]
[byte[]]$y = $coords[48..95]
$point = [Security.Cryptography.ECPoint]::new()
$point.X = $x
$point.Y = $y
$params = [Security.Cryptography.ECParameters]::new()
$params.Curve = [Security.Cryptography.ECCurve+NamedCurves]::nistP384
$params.Q = $point
$pub = [Security.Cryptography.ECDsa]::Create($params)
try {
    if(!$pub.VerifyData($manifestBytes, [Convert]::FromBase64String($Signature),
        [Security.Cryptography.HashAlgorithmName]::SHA384,
        [Security.Cryptography.DSASignatureFormat]::IeeeP1363FixedFieldConcatenation)) {
        throw 'The owner signature does not verify for this exact manifest.'
    }
} finally { $pub.Dispose() }
$m = [Text.Encoding]::UTF8.GetString($manifestBytes) | ConvertFrom-Json
$info = Get-Content -LiteralPath (Join-Path $work 'build-info.json') -Raw | ConvertFrom-Json
$candidate = Get-Item -LiteralPath (Join-Path $work $package)
if ($m.app -cne 'BatteryX' -or $m.channel -cne 'trial' -or $m.version -cne $Version -or $m.file -cne $package -or
    $m.size -ne $candidate.Length -or $m.sha256 -ine (Get-FileHash -LiteralPath $candidate.FullName -Algorithm SHA256).Hash -or
    $m.sha256 -ine $info.packageSha256 -or $info.commit -cne $SourceSha -or !$info.checksRun -or !$info.awaitingOwnerSignature) {
    throw 'Verified manifest, package and build metadata do not agree.'
}
$sigFile = "$manifestPath.sig"
[IO.File]::WriteAllText($sigFile,$Signature,[Text.Encoding]::ASCII)
$repo = '0skar11/BatteryX-Releases'
$tag = "v$Version"
$releases = & gh release list --repo $repo --limit 100 --json tagName
if ($LASTEXITCODE -ne 0) { throw 'Could not verify the existing releases.' }
if (@(($releases | ConvertFrom-Json) | Where-Object tagName -CEQ $tag).Count) { throw 'This release already exists; no files were replaced.' }
$assets = @($setup,$package,$manifestName,"$manifestName.sig",'THIRD-PARTY-NOTICES.txt') |
    ForEach-Object { Join-Path $work $_ }
& gh release create $tag @assets --repo $repo --target main --draft --latest=false --title "BatteryX Beta $Version" --notes "Windows trial preview. Screen mirroring is deferred; phone battery and Bluetooth audio remain. Install the setup once, then use BatteryX to check for signed trial updates."
if($LASTEXITCODE){throw 'The draft was not confirmed; inspect it before retrying.'}
