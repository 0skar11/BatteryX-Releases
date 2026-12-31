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
$releaseNotes = "Windows trial preview. Screen mirroring is deferred; phone battery and Bluetooth audio remain. Install the setup once, then use BatteryX to check for signed trial updates."
if ($Version -ceq '2.0.4' -or $Version -ceq '2.0.5' -or $Version -ceq '2.0.6' -or $Version -ceq '2.0.7' -or $Version -ceq '2.0.8' -or $Version -ceq '2.0.9' -or $Version -ceq '2.0.10' -or $Version -ceq '2.0.11' -or $Version -ceq '2.0.12') {
    $expectedSource = if ($Version -ceq '2.0.4') {'02204f4893557df78a2c7f4e12faba8339c7ab72'} elseif ($Version -ceq '2.0.5') {'e452ea9436cd4702aaef63a0a9e9ec40f3750b20'} elseif ($Version -ceq '2.0.6') {'c1a5071c81f426e10401f2dc4fcc44260f574eb0'} elseif ($Version -ceq '2.0.7') {'5a38545a8bf59d41296b1d8a7119d7d2adacd28a'} elseif ($Version -ceq '2.0.8') {'87f8e9e5e90079f8dff9a5ae70c069bb6bd157c5'} elseif ($Version -ceq '2.0.9') {'c80b68f7f60ceebf69fb10a1dc6f55de08687ae8'} elseif ($Version -ceq '2.0.10') {'f3a27fb7e83ffda4e80320c876cef6c73f5518e7'} elseif ($Version -ceq '2.0.11') {'7c96af48df66316d57d43acb77789e15eabc9dce'} else {'05c0bdb61395b076305e45fa3c579ce521fff29c'}
    if ($SourceSha -cne $expectedSource) { throw 'Unexpected reviewed BatteryX Beta source.' }
    $source = Join-Path $work 'Third-party-source'
    $null = New-Item -ItemType Directory -Path $source
    function Get-VerifiedSource([string]$Uri,[string]$Target,[string]$Digest,[string]$Algorithm='SHA256') {
        & curl --fail --location --proto '=https' --proto-redir '=https' --connect-timeout 15 --max-time 90 --retry 1 --retry-max-time 120 --silent --show-error --output $Target $Uri
        if ($LASTEXITCODE -ne 0 -or (Get-FileHash -LiteralPath $Target -Algorithm $Algorithm).Hash -ine $Digest) { throw 'Third-party source verification failed.' }
    }
    Get-VerifiedSource 'https://ffmpeg.org/releases/ffmpeg-9.1.tar.xz' (Join-Path $source 'ffmpeg-9.1.tar.xz') '1a4d394ae63d190a526cd052eb4415c156b5c5e2df37efab41a7de0b8fde2433'
    Get-VerifiedSource 'https://downloads.videolan.org/pub/videolan/dav1d/1.5.5/dav1d-1.5.5.tar.xz' (Join-Path $source 'dav1d-1.5.5.tar.xz') 'ca96b1d0ba3f01f55de7231d775892b64994ba061aaeeaaa4f662a390b3abf9e'
    $adbArchive = Join-Path $work 'platform-tools-r37.0.4-win.zip'
    Get-VerifiedSource 'https://dl.google.com/android/repository/platform-tools_r37.0.4-win.zip' $adbArchive '1f41bf0a29e264e62226a9800c7e5b7c0f2b39e8' 'SHA1'
    $adbZip = [IO.Compression.ZipFile]::OpenRead($adbArchive)
    try {
        $notice = $adbZip.GetEntry('platform-tools/NOTICE.txt')
        if (!$notice -or $notice.Length -le 0) { throw 'ADB notice missing.' }
        $noticeFile = Join-Path $source 'ADB-NOTICE.txt'
        [IO.Compression.ZipFileExtensions]::ExtractToFile($notice,$noticeFile)
        if ((Get-FileHash -LiteralPath $noticeFile -Algorithm SHA256).Hash -ine '50ba5419a9e1f9e1236dec2aabb18c0a179d225e29155567c9b0baf2fc94a302') { throw 'ADB notice mismatch.' }
    } finally { $adbZip.Dispose() }
    @'
BatteryX Mirror 1.1.0 third-party corresponding sources and build information
FFmpeg 9.1 and dav1d 1.5.5 source archives included, as pinned by the scrcpy 5.1 dependency scripts.
Source and build scripts: https://github.com/Genymobile/scrcpy/tree/3d624f8bab1295f3e8afc104296024128f62189a/app/deps
FFmpeg win64 native shared build: GCC 16.2.0-7 (MSYS2 UCRT64), Binutils 2.47-5, NASM 3.02-1, zlib 1.4-3.
zlib source/package metadata: https://packages.msys2.org/package/mingw-w64-ucrt-x86_64-zlib
CFLAGS=-static-libgcc -static
CXXFLAGS=-static-libgcc -static
LDFLAGS=-static-libgcc -static
SOURCE_DATE_EPOCH=1765497600
FFmpeg configure flags extracted from the reviewed DLLs:
--prefix=/opt/batteryx-mirror/scrcpy/app/deps/work/install/win64-native-shared --pkg-config-flags=--static --extra-cflags='-O2 -fPIC' --disable-programs --disable-doc --disable-swscale --disable-avfilter --disable-network --disable-everything --disable-vulkan --disable-vdpau --enable-swresample --enable-libdav1d --enable-decoder=h264 --enable-decoder=hevc --enable-decoder=av1 --enable-decoder=vp8 --enable-decoder=vp9 --enable-decoder=libdav1d --enable-decoder=pcm_s16le --enable-decoder=opus --enable-decoder=aac --enable-decoder=flac --enable-decoder=png --enable-protocol=file --enable-demuxer=image2 --enable-parser=png --enable-zlib --enable-muxer=matroska --enable-muxer=mp4 --enable-muxer=opus --enable-muxer=flac --enable-muxer=wav --disable-avdevice --disable-vaapi --enable-d3d11va --enable-hwaccel=h264_d3d11va --enable-hwaccel=h264_d3d11va2 --enable-hwaccel=hevc_d3d11va --enable-hwaccel=hevc_d3d11va2 --enable-hwaccel=av1_d3d11va --enable-hwaccel=av1_d3d11va2 --enable-hwaccel=vp9_d3d11va --enable-hwaccel=vp9_d3d11va2 --disable-static --enable-shared
ADB files originate from Android SDK Platform Tools 37.0.4, as shipped with scrcpy 5.1.
Original notice included; AOSP source: https://android.googlesource.com/platform/packages/modules/adb/
SDL source: https://github.com/libsdl-org/SDL/tree/release-3.4.22
See the included THIRD-PARTY-NOTICES.txt for the applicable terms.
'@ | Set-Content -LiteralPath (Join-Path $source 'FFmpeg-build-configuration.txt') -Encoding utf8
    Copy-Item -LiteralPath (Join-Path $work 'THIRD-PARTY-NOTICES.txt') -Destination $source
    $sum = Get-ChildItem -LiteralPath $source -File | Sort-Object Name | ForEach-Object { "$((Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant())  $($_.Name)" }
    $sum | Set-Content -LiteralPath (Join-Path $source 'SHA256SUMS.txt') -Encoding utf8
    $companion = Join-Path $work "BatteryX-$Version-third-party-source.zip"
    [IO.Compression.ZipFile]::CreateFromDirectory($source,$companion,[IO.Compression.CompressionLevel]::NoCompression,$false)
    $assets += $companion
    $releaseNotes = 'Windows Beta 2.0.4 Full: installed desktop and taskbar integration, Phone Mirror, phone battery and Bluetooth audio. Includes automatic signed trial updates and taskbar recovery. Still a Beta for testing, not a stable Store release. Install the setup once, then use Check for updates in BatteryX. Third-party source and notices are provided as a separate ZIP.'
    if ($Version -ceq '2.0.5') { $releaseNotes = 'Windows BatteryX Beta 2.0.5 Full: Dynamic Island, polished Liquid Glass and Start controls, Phone Link and audio improvements, a session-specific taskbar recovery helper, and graceful fallback for unavailable GPU capture APIs. Includes signed trial updates. Still a Beta for testing, not a stable Store release. Third-party source and notices are provided as a separate ZIP.' }
    if ($Version -ceq '2.0.6') { $releaseNotes = 'Windows BatteryX Beta 2.0.6 Full: Focus D Dynamic Island, smooth pointer-driven expansion, real CPU/RAM/GPU/network readings, five quick actions, bilingual draft-aware Settings, and compact neutral fresh-install defaults that preserve existing profiles. Includes the pinned Phone Mirror engine and signed trial updates. Beta for testing, not a stable Microsoft Store release. Third-party source and notices are provided as a separate ZIP.' }
    if ($Version -ceq '2.0.7') { $releaseNotes = 'Windows BatteryX Beta 2.0.7: transparent Dynamic Island, adaptive text, Start menu scrolling and screen sharing fixes, and a choice of Wi-Fi or Bluetooth for file transfers. Wi-Fi uses the secure QR pairing workflow on the same network with an existing trusted HTTPS certificate. Bluetooth uses the native Windows file transfer wizard for paired compatible devices (Android/Windows); ordinary iPhone Bluetooth file transfer is not supported. Includes the pinned Phone Mirror engine and signed trial updates. Physical phone transfers still need testing; this is a Beta, not a stable Microsoft Store release. Third-party source and notices are provided as a separate ZIP.' }
    if ($Version -ceq '2.0.8') { $releaseNotes = 'BatteryX Beta 2.0.8: Rift Dynamic Island with a minimal live performance strip, connected battery devices and a horizontal expanded control center; redesigned Start Menu with horizontal pinned-app navigation; adaptive dock, music and Discord capsule; Win+D restoration and visible edge hints; Windows-language phone keyboard selector. Includes pinned Phone Mirror 1.1.0 and signed updates. Physical phone input and live Discord-call compatibility still need device testing. Beta for Windows 11 x64; not a Microsoft Store stable release. Third-party source and notices are provided in a separate ZIP.' }
    if ($Version -ceq '2.0.9') { $releaseNotes = 'BatteryX Beta 2.0.9: customizable desktop overlays with New and Old layouts and draggable positions; live Apply for ordinary settings, adaptive performance shelf with inward expansion, music and paused media in the top Island, timer and stopwatch activity, and a one-time guide for existing users. Includes pinned Phone Mirror 1.1.0 and signed updates. Interface language, refraction mode and native taskbar takeover may require a safe restart. Physical phone and Discord-call compatibility still require device testing. Windows 11 x64 Beta; not a stable Microsoft Store release. Third-party source and notices are provided in a separate ZIP.' }
    if ($Version -ceq '2.0.10') { $releaseNotes = 'BatteryX Beta 2.0.10: compact neutral Liquid Glass media island expands on hover to show track metadata, timeline, independent controls for additional named Windows media sessions, and a bounded scrolling player list. Seek and other transport actions depend on each player reporting the relevant capability. Settings now allow edge controls to stay visible or auto-hide without restarting. Includes pinned Phone Mirror 1.1.0 and signed trial updates. Windows 11 x64 Beta; not a stable Store release. Third-party source and notices are included separately.' }
    if ($Version -ceq '2.0.11') { $releaseNotes = 'BatteryX Beta 2.0.11 for Windows 11 x64: improved Start pinned-app paging and restored vertical All Apps scrolling; compact GPU readback reduces live Liquid Glass memory allocation without disabling effects; customizable photo, clock and note widgets; adaptive media expansion from every screen edge; opt-in Android notification display, encrypted internet delivery, private-content safeguards, reconnect and background receiver settings. Android companion remains a separately installed preview; physical-phone and long-running memory testing are not complete. Includes the pinned Phone Mirror 1.1.0 engine and signed trial updates. This is a Beta, not a Microsoft Store release. Third-party source and notices are included separately.' }
    if ($Version -ceq '2.0.12') { $releaseNotes = 'BatteryX 2.0.12 for Windows 11 x64: dedicated phone notification receiver works without the desktop open and optionally reconnects at Windows sign-in. In Phone Link > Notifications, pair the phone, enable receiving and Internet sync, then select Start phone notifications when I sign in to Windows. Android BatteryX Notifications 1.0.0 resumes authorized sync after reboot and first unlock. Android app signing differs from the old local preview: uninstall the old preview and pair again once, then future same-certificate updates can retain pairing. Content sharing remains opt-in and sensitive alerts are filtered. Device/OEM restrictions may interrupt delivery, and a physical reboot is not independently verified in this release. Existing pinned Phone Mirror engine and signed Windows updates are retained. Third-party source and notices are included separately.' }
}
& gh release create $tag @assets --repo $repo --target main --draft --latest=false --title "BatteryX Beta $Version" --notes $releaseNotes
if($LASTEXITCODE){throw 'The draft was not confirmed; inspect it before retrying.'}
