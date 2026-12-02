#Requires -Version 7
# Downloads the on-device firewall release pinned in firewall-version: its
# amd64 and arm64 zips with their .sha256 and .sha256.sig, into OutDir. It
# only fetches and checks names; the release workflow then verifies the
# checksums, signatures and exes. It writes found, and when found also tag,
# version, build, zip_amd64 and zip_arm64, as key=value lines to OutputFile
# (the step's GITHUB_OUTPUT).
#
# No tag in the pin file: found=false (the release ships without the
# firewall). A pinned tag that is malformed, missing, a draft or prerelease,
# or whose assets do not match it, is an error (exit 1): the release fails.
#
# -Source int (TESTS ONLY; release.yml never passes it): fetch a signed int
# build from the int release repo (IntRepo) instead, for integration tests
# that build an MSI carrying a firewall no prod release has yet. It needs an
# explicit -Tag, v<x.y.z>-int.<n>-win or latest-int (the int build with the
# highest version and n); the pin file is not read. It accepts prereleases
# (int builds are published as prereleases) and a missing .sha256.sig (int
# builds may not have one; a test-key DMG build with
# DMG_TEST_FIREWALL_UNSIGNED=1 installs them). Every other check stays: the
# tag's form, exactly one zip per arch of the tag's version and of one build,
# that build being the tag's <n>, and the .sha256 beside each zip, which it
# also verifies here (no signature step runs after it). It also writes
# source=int and signed=true|false. It refuses to run inside a DMG release
# workflow (release.yml, publish-release.yml, publish-prerelease.yml), so a
# release can never carry an int build.
#
# gh is whatever `gh` resolves to, so tests/Test-GetPinnedFirewall.ps1 can
# stand one in.
[CmdletBinding()]
param(
    [string]$PinFile = (Join-Path $PSScriptRoot 'firewall-version'),
    [string]$Repo = 'step-security/on-device-firewall-releases',
    [Parameter(Mandatory)][string]$OutDir,
    [Parameter(Mandatory)][string]$OutputFile,
    [ValidateSet('release', 'int')][string]$Source = 'release',
    [string]$Tag = ''
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3.0

function Out-Kv([string]$Key, [string]$Value) {
    "$Key=$Value" | Out-File -FilePath $OutputFile -Append -Encoding utf8
}
function Fail([string]$Message) {
    Write-Host "::error::$Message"
    exit 1
}

$IntRepo = 'step-integration-tests/on-device-firewall-releases-int'
$intTagRe = '^v(\d+\.\d+\.\d+)-int\.(\d+)-win$'

if ($Source -eq 'int') {
    # Never inside a DMG release workflow, whatever its inputs say.
    if ($env:GITHUB_WORKFLOW_REF -match '/\.github/workflows/(release|publish-release|publish-prerelease)\.ya?ml@') {
        Fail "-Source int is for integration tests only and is refused in a release workflow ($($env:GITHUB_WORKFLOW_REF))"
    }
    if (-not $Tag) { Fail "-Source int needs an explicit -Tag (v<x.y.z>-int.<n>-win or latest-int)" }
    if ($PSBoundParameters.ContainsKey('Repo')) { Fail "-Source int always reads $IntRepo; -Repo is for the release source only" }
    $Repo = $IntRepo
    if ($Tag -ceq 'latest-int') {
        $json = gh release list -R $Repo --exclude-drafts --limit 200 --json 'tagName,isDraft'
        if ($LASTEXITCODE -ne 0) { Fail "listing the releases of $Repo failed (gh exit $LASTEXITCODE)" }
        $best = $null
        foreach ($r in @(($json | Out-String) | ConvertFrom-Json)) {
            if ($r.isDraft -or $r.tagName -cnotmatch $intTagRe) { continue }
            $key = @(([version]$Matches[1]), [long]$Matches[2])
            if (-not $best -or $key[0] -gt $best.key[0] -or ($key[0] -eq $best.key[0] -and $key[1] -gt $best.key[1])) {
                $best = @{ tag = $r.tagName; key = $key }
            }
        }
        if (-not $best) { Fail "$Repo has no Windows int build (v<x.y.z>-int.<n>-win)" }
        Write-Host "latest-int is $($best.tag) in $Repo"
        $Tag = $best.tag
    }
    if ($Tag -cnotmatch $intTagRe) { Fail "-Tag '$Tag' is not a Windows firewall int build tag (v<x.y.z>-int.<n>-win) or latest-int" }
    $tag = $Tag
    $fwver = "$($Matches[1])-int.$($Matches[2])"
    $wantBuild = $Matches[2]
} else {
    if ($Tag) { Fail "-Tag is for -Source int only; a release reads its tag from $PinFile" }
    if (-not (Test-Path -LiteralPath $PinFile)) { Fail "the firewall pin file $PinFile is missing" }
    $lines = @(Get-Content -LiteralPath $PinFile | ForEach-Object { $_.Trim() } | Where-Object { $_ -and -not $_.StartsWith('#') })
    if ($lines.Count -eq 0) {
        Write-Host "No on-device firewall release is pinned in $PinFile; this release ships without the on-device firewall (no zip in the MSIs, no firewall assets)."
        Out-Kv found false
        exit 0
    }
    if ($lines.Count -gt 1) { Fail "$PinFile pins more than one tag: $($lines -join ', ')" }
    $tag = $lines[0]
    if ($tag -cnotmatch '^v(\d+\.\d+\.\d+)-win$') { Fail "$PinFile pins '$tag', not a Windows firewall release tag (v<x.y.z>-win)" }
    $fwver = $Matches[1]
    $wantBuild = ''
}

# A native command's failure does not throw under $ErrorActionPreference:
# check its exit code, so an API error (missing tag, authentication, rate
# limit, network) fails the release.
$json = gh release view $tag -R $Repo --json 'tagName,isDraft,isPrerelease,assets'
if ($LASTEXITCODE -ne 0) { Fail "the pinned firewall release $tag was not found in $Repo (gh exit $LASTEXITCODE)" }
$rel = ($json | Out-String) | ConvertFrom-Json
if ($rel.tagName -cne $tag) { Fail "asked $Repo for $tag, got $($rel.tagName)" }
# Int builds are published as prereleases; a release takes only full ones.
if ($rel.isDraft -or ($rel.isPrerelease -and $Source -ne 'int')) { Fail "the pinned firewall release $tag is a draft or prerelease" }

# Every firewall zip in the release must be of the pinned version, and there
# must be exactly one per arch, both of one build.
$assetNames = @($rel.assets | ForEach-Object { $_.name })
$zips = @($assetNames | Where-Object { $_ -clike 'StepSecurityOnDeviceFirewall-*.zip' })
foreach ($z in $zips) {
    if ($z -cnotmatch "^StepSecurityOnDeviceFirewall-$([regex]::Escape($fwver))-\d+-(amd64|arm64)\.zip$") {
        Fail "$tag carries $z, which is not a $fwver amd64 or arm64 firewall zip"
    }
}
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$build = ''
$paths = @{}
$signed = @{}
foreach ($arch in 'amd64', 'arm64') {
    $mine = @($zips | Where-Object { $_ -cmatch "-$arch\.zip$" })
    if ($mine.Count -ne 1) { Fail "$tag must carry exactly one $arch zip (has $($mine.Count))" }
    $name = $mine[0]
    $b = [regex]::Match($name, "-(\d+)-$arch\.zip$").Groups[1].Value
    if ($build -and $b -ne $build) { Fail "${tag}: the amd64 and arm64 zips carry different builds ($build, $b)" }
    $build = $b
    if ($wantBuild -and $b -cne $wantBuild) { Fail "${tag}: $name is build $b, the int tag says build $wantBuild" }
    $files = @($name, "$name.sha256", "$name.sha256.sig")
    if ($Source -eq 'int' -and $assetNames -cnotcontains "$name.sha256.sig") { $files = @($name, "$name.sha256") }
    foreach ($f in $files[1..($files.Count - 1)]) {
        if ($assetNames -cnotcontains $f) { Fail "$tag lacks $f" }
    }
    $pat = @(); foreach ($f in $files) { $pat += @('-p', $f) }
    gh release download $tag -R $Repo @pat -D $OutDir
    if ($LASTEXITCODE -ne 0) { Fail "downloading $name from $tag failed (gh exit $LASTEXITCODE)" }
    foreach ($f in $files) {
        if (-not (Test-Path -LiteralPath (Join-Path $OutDir $f))) { Fail "the download of $tag lacks $f" }
    }
    $zipPath = (Get-Item -LiteralPath (Join-Path $OutDir $name)).FullName
    if ($Source -eq 'int') {
        # No signature step follows an int fetch: check the .sha256 here.
        $have = (Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()
        $want = ((Get-Content -LiteralPath "$zipPath.sha256" -Raw) -split '\s+' | Where-Object { $_ } | Select-Object -First 1)
        if ($have -cne "$want".ToLowerInvariant()) { Fail "${name}: sha256 $have, its .sha256 says $want" }
        $signed[$arch] = $files.Count -eq 3
    }
    $paths[$arch] = $zipPath
}
if ($Source -eq 'int') {
    Write-Host "::warning::On-device firewall: INT build $tag ($fwver, build $build) from $Repo, for tests only"
} else {
    Write-Host "On-device firewall: $tag ($fwver, build $build), pinned in $PinFile"
}
Out-Kv found true
Out-Kv source $Source
if ($Source -eq 'int') { Out-Kv signed ($signed['amd64'] -and $signed['arm64']).ToString().ToLowerInvariant() }
Out-Kv tag $tag
Out-Kv version $fwver
Out-Kv build $build
Out-Kv zip_amd64 $paths['amd64']
Out-Kv zip_arm64 $paths['arm64']
