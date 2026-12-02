#Requires -Version 7
# Tests Get-PinnedFirewall.ps1 against a stand-in gh (a function, which the
# script's `gh` resolves to). No network. Run: pwsh ./packaging/windows/tests/Test-GetPinnedFirewall.ps1
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3.0
$script:Under = Join-Path $PSScriptRoot '..\Get-PinnedFirewall.ps1'
$script:Passed = 0
$script:Failed = 0
$script:Scratch = Join-Path ([IO.Path]::GetTempPath()) ('dmg-fw-pin-tests-' + [guid]::NewGuid().ToString('N'))

# The stand-in releases: tag, flags and asset names; gh calls are recorded.
# FwRelease is the one release view and download find; FwList is what
# release list returns (tag and draft flag). A downloaded file holds its own
# name, and a .sha256 the sha256 of its zip's content (badSum: a wrong one).
# Globals: the stand-in runs in the script under test's scope.
$global:FwRelease = $null
$global:FwList = @()
$global:FwCalls = @()
function Sha256Of([string]$Text) {
    [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($Text))).ToLowerInvariant()
}
function gh {
    $global:FwCalls += , ($args -join ' ')
    if ($args[0] -ne 'release') { $global:LASTEXITCODE = 2; return }
    if ($args[1] -eq 'list') {
        $global:LASTEXITCODE = 0
        return (ConvertTo-Json -Depth 3 -InputObject @($global:FwList | ForEach-Object { @{ tagName = $_.tag; isDraft = [bool]$_['draft'] } }))
    }
    $r = $global:FwRelease
    if (-not $r -or $args[2] -cne $r.tag) { [Console]::Error.WriteLine('release not found'); $global:LASTEXITCODE = 1; return }
    switch ($args[1]) {
        'view' {
            $global:LASTEXITCODE = 0
            return (@{ tagName = $r.tag; isDraft = $r.draft; isPrerelease = $r.pre
                    assets = @($r.assets | ForEach-Object { @{ name = $_ } }) } | ConvertTo-Json -Depth 4)
        }
        'download' {
            $dir = $args[$args.IndexOf('-D') + 1]
            for ($i = 0; $i -lt $args.Count; $i++) {
                if ($args[$i] -eq '-p' -and $r.assets -ccontains $args[$i + 1] -and -not $r['failDownload']) {
                    $f = $args[$i + 1]
                    $content = if ($f -clike '*.zip.sha256') { if ($r['badSum']) { Sha256Of 'other' } else { (Sha256Of ($f -creplace '\.sha256$', '')) + "  $($f -creplace '\.sha256$', '')`n" } } else { $f }
                    Set-Content -LiteralPath (Join-Path $dir $f) -Value $content -NoNewline
                }
            }
            $global:LASTEXITCODE = if ($r['failDownload']) { 1 } else { 0 }
        }
    }
}
function Assets([string]$Ver, [string]$Build = '42', [string[]]$Arches = @('amd64', 'arm64'), [switch]$NoSig) {
    foreach ($a in $Arches) {
        $z = "StepSecurityOnDeviceFirewall-$Ver-$Build-$a.zip"
        $z; "$z.sha256"; if (-not $NoSig) { "$z.sha256.sig" }
    }
}
# Run runs the script under test with the pin file Pin, plus -Source/-Tag/-Repo
# from Extra, and GITHUB_WORKFLOW_REF set to WorkflowRef (unset when empty).
function Run([string]$Pin, [hashtable]$Extra = @{}, [string]$WorkflowRef = '') {
    $dir = Join-Path $script:Scratch ([guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    $pinFile = Join-Path $dir 'firewall-version'
    Set-Content -LiteralPath $pinFile -Value $Pin
    $out = Join-Path $dir 'out.txt'
    $global:FwCalls = @()
    $savedRef = $env:GITHUB_WORKFLOW_REF
    $env:GITHUB_WORKFLOW_REF = $WorkflowRef
    try {
        $log = & $script:Under -PinFile $pinFile -OutDir (Join-Path $dir 'fw') -OutputFile $out @Extra 6>&1 | Out-String
    } finally { $env:GITHUB_WORKFLOW_REF = $savedRef }
    $kv = @{}
    if (Test-Path $out) { Get-Content $out | ForEach-Object { $k, $v = $_ -split '=', 2; $kv[$k] = $v } }
    [PSCustomObject]@{ Exit = $LASTEXITCODE; Out = $kv; Log = $log; Dir = $dir }
}
function Assert([bool]$Ok, [string]$Why) { if (-not $Ok) { throw $Why } }
function Test-Case([string]$Title, [scriptblock]$Body) {
    try { & $Body; $script:Passed++; Write-Output "PASS $Title" }
    catch { $script:Failed++; Write-Output "FAIL $Title : $($_.Exception.Message)" }
}
function Fails([string]$Pin, [string]$Want, [hashtable]$Extra = @{}, [string]$WorkflowRef = '') {
    $r = Run $Pin $Extra $WorkflowRef
    Assert ($r.Exit -eq 1) "exit $($r.Exit), want 1 ($($r.Log))"
    Assert ($r.Out['found'] -ne 'true') 'found=true on a failure'
    Assert ($r.Log -match [regex]::Escape($Want)) "log lacks '$Want': $($r.Log)"
}
$header = "# comment`n# v9.9.9-win in a comment is not a pin`n"

Test-Case 'no tag line: release without the firewall, no gh call' {
    $global:FwRelease = @{ tag = 'v0.1.0-win'; draft = $false; pre = $false; assets = @(Assets '0.1.0') }
    foreach ($pin in @('', $header, "$header`n   `n")) {
        $r = Run $pin
        Assert ($r.Exit -eq 0 -and $r.Out['found'] -eq 'false') "exit $($r.Exit), found $($r.Out['found'])"
        Assert ($r.Log -match 'ships without the on-device firewall') "no clear log line: $($r.Log)"
        Assert ($global:FwCalls.Count -eq 0) "gh called: $($global:FwCalls -join '; ')"
    }
}
Test-Case 'the pinned tag is fetched exactly' {
    $global:FwRelease = @{ tag = 'v0.1.0-win'; draft = $false; pre = $false; assets = @(Assets '0.1.0') }
    $r = Run "${header}v0.1.0-win"
    Assert ($r.Exit -eq 0) "exit $($r.Exit): $($r.Log)"
    Assert ($r.Out['found'] -eq 'true' -and $r.Out['tag'] -eq 'v0.1.0-win' -and $r.Out['version'] -eq '0.1.0' -and $r.Out['build'] -eq '42') ($r.Out | ConvertTo-Json)
    foreach ($a in 'amd64', 'arm64') {
        $z = $r.Out["zip_$a"]
        Assert ((Split-Path $z -Leaf) -ceq "StepSecurityOnDeviceFirewall-0.1.0-42-$a.zip") "zip_$a = $z"
        Assert ((Test-Path $z) -and (Test-Path "$z.sha256") -and (Test-Path "$z.sha256.sig")) "zip_$a or its sidecars missing"
    }
    Assert (-not ($global:FwCalls | Where-Object { $_ -match 'api|list' })) "listed releases: $($global:FwCalls -join '; ')"
}
Test-Case 'malformed or extra pins fail' {
    $global:FwRelease = @{ tag = 'v0.1.0-win'; draft = $false; pre = $false; assets = @(Assets '0.1.0') }
    Fails 'v0.1.0' 'not a Windows firewall release tag'
    Fails 'latest' 'not a Windows firewall release tag'
    Fails 'v0.1-win' 'not a Windows firewall release tag'
    Fails "v0.1.0-win`nv0.2.0-win" 'more than one tag'
}
Test-Case 'a pinned tag that does not exist fails' {
    $global:FwRelease = @{ tag = 'v0.1.0-win'; draft = $false; pre = $false; assets = @(Assets '0.1.0') }
    Fails 'v0.2.0-win' 'was not found'
}
Test-Case 'a draft or prerelease fails' {
    $global:FwRelease = @{ tag = 'v0.1.0-win'; draft = $false; pre = $true; assets = @(Assets '0.1.0') }
    Fails 'v0.1.0-win' 'draft or prerelease'
    $global:FwRelease = @{ tag = 'v0.1.0-win'; draft = $true; pre = $false; assets = @(Assets '0.1.0') }
    Fails 'v0.1.0-win' 'draft or prerelease'
}
Test-Case 'assets must match the tag' {
    $global:FwRelease = @{ tag = 'v0.1.0-win'; draft = $false; pre = $false; assets = @(Assets '0.2.0') }
    Fails 'v0.1.0-win' 'not a 0.1.0 amd64 or arm64 firewall zip'
    $global:FwRelease = @{ tag = 'v0.1.0-win'; draft = $false; pre = $false; assets = @((Assets '0.1.0' '42' @('amd64')) + (Assets '0.1.0' '43' @('arm64'))) }
    Fails 'v0.1.0-win' 'different builds'
    $global:FwRelease = @{ tag = 'v0.1.0-win'; draft = $false; pre = $false; assets = @(Assets '0.1.0' '42' @('amd64')) }
    Fails 'v0.1.0-win' 'exactly one arm64 zip'
    $global:FwRelease = @{ tag = 'v0.1.0-win'; draft = $false; pre = $false; assets = @(Assets '0.1.0' '42' @('amd64', 'amd64', 'arm64')) }
    Fails 'v0.1.0-win' 'exactly one amd64 zip'
    $global:FwRelease = @{ tag = 'v0.1.0-win'; draft = $false; pre = $false; assets = @(Assets '0.1.0' | Where-Object { $_ -notlike '*arm64.zip.sha256.sig' }) }
    Fails 'v0.1.0-win' 'lacks StepSecurityOnDeviceFirewall-0.1.0-42-arm64.zip.sha256.sig'
}
Test-Case 'a failed download fails' {
    $global:FwRelease = @{ tag = 'v0.1.0-win'; draft = $false; pre = $false; assets = @(Assets '0.1.0'); failDownload = $true }
    Fails 'v0.1.0-win' 'downloading'
}
# -Source int: test-only int builds from the int release repo.
$intRepo = 'step-integration-tests/on-device-firewall-releases-int'
$int7 = @{ tag = 'v0.1.0-int.7-win'; draft = $false; pre = $true; assets = @(Assets '0.1.0-int.7' '7' -NoSig) }
Test-Case 'int: an explicit int tag is fetched from the int repo, prerelease and unsigned, ignoring the pin file' {
    $global:FwRelease = $int7
    $r = Run 'v9.9.9-win' @{ Source = 'int'; Tag = 'v0.1.0-int.7-win' }
    Assert ($r.Exit -eq 0) "exit $($r.Exit): $($r.Log)"
    Assert ($r.Out['found'] -eq 'true' -and $r.Out['source'] -eq 'int' -and $r.Out['signed'] -eq 'false') ($r.Out | ConvertTo-Json)
    Assert ($r.Out['tag'] -eq 'v0.1.0-int.7-win' -and $r.Out['version'] -eq '0.1.0-int.7' -and $r.Out['build'] -eq '7') ($r.Out | ConvertTo-Json)
    foreach ($a in 'amd64', 'arm64') {
        $z = $r.Out["zip_$a"]
        Assert ((Split-Path $z -Leaf) -ceq "StepSecurityOnDeviceFirewall-0.1.0-int.7-7-$a.zip") "zip_$a = $z"
        Assert ((Test-Path $z) -and (Test-Path "$z.sha256") -and -not (Test-Path "$z.sha256.sig")) "zip_$a or its .sha256 missing"
    }
    Assert ($r.Log -match 'INT build v0\.1\.0-int\.7-win') "no int warning: $($r.Log)"
    Assert (-not ($global:FwCalls | Where-Object { $_ -notmatch [regex]::Escape("-R $intRepo") })) "gh asked another repo: $($global:FwCalls -join '; ')"
    Assert (-not ($global:FwCalls | Where-Object { $_ -match 'v9\.9\.9' })) "read the pin file: $($global:FwCalls -join '; ')"
}
Test-Case 'int: a signed int build downloads its .sha256.sig and says signed' {
    $global:FwRelease = @{ tag = 'v0.1.0-int.7-win'; draft = $false; pre = $true; assets = @(Assets '0.1.0-int.7' '7') }
    $r = Run '' @{ Source = 'int'; Tag = 'v0.1.0-int.7-win' }
    Assert ($r.Exit -eq 0 -and $r.Out['signed'] -eq 'true') "exit $($r.Exit), signed $($r.Out['signed']): $($r.Log)"
    Assert (Test-Path "$($r.Out['zip_amd64']).sha256.sig") 'no .sha256.sig downloaded'
}
Test-Case 'int: latest-int is the highest Windows int build, never a mac tag or a draft' {
    $global:FwList = @(
        @{ tag = 'v0.1.0-int.7-win' }, @{ tag = 'v0.1.0-int.10-win' }, @{ tag = 'v0.1.0-int.9-win' },
        @{ tag = 'v0.1.0-int.12-mac' }, @{ tag = 'v0.1.0-mac' }, @{ tag = 'v0.1.0-int.11-win'; draft = $true })
    $global:FwRelease = @{ tag = 'v0.1.0-int.10-win'; draft = $false; pre = $true; assets = @(Assets '0.1.0-int.10' '10' -NoSig) }
    $r = Run '' @{ Source = 'int'; Tag = 'latest-int' }
    Assert ($r.Exit -eq 0 -and $r.Out['tag'] -eq 'v0.1.0-int.10-win' -and $r.Out['build'] -eq '10') "exit $($r.Exit), tag $($r.Out['tag']): $($r.Log)"
    $global:FwList += @(@{ tag = 'v0.2.0-int.1-win' })
    $global:FwRelease = @{ tag = 'v0.2.0-int.1-win'; draft = $false; pre = $true; assets = @(Assets '0.2.0-int.1' '1' -NoSig) }
    $r = Run '' @{ Source = 'int'; Tag = 'latest-int' }
    Assert ($r.Exit -eq 0 -and $r.Out['tag'] -eq 'v0.2.0-int.1-win') "a newer version did not win: tag $($r.Out['tag']): $($r.Log)"
    $global:FwList = @(@{ tag = 'v0.1.0-mac' })
    Fails '' 'has no Windows int build' @{ Source = 'int'; Tag = 'latest-int' }
    $global:FwList = @()
}
Test-Case 'int: needs an explicit int tag, the int repo, and -Tag only with -Source int' {
    $global:FwRelease = $int7
    Fails 'v0.1.0-win' 'needs an explicit -Tag' @{ Source = 'int' }
    foreach ($t in 'v0.1.0-win', 'latest', 'v0.1.0-int.7-mac', 'v0.1.0-int-win', 'v0.1.0-int.x-win') {
        Fails '' 'not a Windows firewall int build tag' @{ Source = 'int'; Tag = $t }
    }
    Fails '' 'always reads' @{ Source = 'int'; Tag = 'v0.1.0-int.7-win'; Repo = 'step-security/on-device-firewall-releases' }
    Fails 'v0.1.0-win' '-Tag is for -Source int only' @{ Tag = 'v0.1.0-int.7-win' }
}
Test-Case 'int: refused inside a DMG release workflow, before any gh call' {
    $global:FwRelease = $int7
    foreach ($wf in 'release.yml', 'publish-release.yml', 'publish-prerelease.yml') {
        Fails '' 'refused in a release workflow' @{ Source = 'int'; Tag = 'v0.1.0-int.7-win' } "step-security/dev-machine-guard/.github/workflows/$wf@refs/heads/main"
        Assert ($global:FwCalls.Count -eq 0) "gh called: $($global:FwCalls -join '; ')"
    }
    # Any other workflow (msi-smoke, the integration tests) may use it.
    $r = Run '' @{ Source = 'int'; Tag = 'v0.1.0-int.7-win' } 'step-security/integration-test/.github/workflows/intune-msi-integration-test.yml@refs/heads/main'
    Assert ($r.Exit -eq 0) "exit $($r.Exit): $($r.Log)"
}
Test-Case 'int: every other check stays' {
    $global:FwRelease = @{ tag = 'v0.1.0-int.7-win'; draft = $true; pre = $true; assets = @(Assets '0.1.0-int.7' '7' -NoSig) }
    Fails '' 'draft or prerelease' @{ Source = 'int'; Tag = 'v0.1.0-int.7-win' }
    $global:FwRelease = @{ tag = 'v0.1.0-int.7-win'; draft = $false; pre = $true; assets = @(Assets '0.1.0-int.7' '8' -NoSig) }
    Fails '' 'the int tag says build 7' @{ Source = 'int'; Tag = 'v0.1.0-int.7-win' }
    $global:FwRelease = @{ tag = 'v0.1.0-int.7-win'; draft = $false; pre = $true; assets = @(Assets '0.1.0-int.6' '7' -NoSig) }
    Fails '' 'not a 0.1.0-int.7 amd64 or arm64 firewall zip' @{ Source = 'int'; Tag = 'v0.1.0-int.7-win' }
    $global:FwRelease = @{ tag = 'v0.1.0-int.7-win'; draft = $false; pre = $true; assets = @(Assets '0.1.0-int.7' '7' @('amd64') -NoSig) }
    Fails '' 'exactly one arm64 zip' @{ Source = 'int'; Tag = 'v0.1.0-int.7-win' }
    $global:FwRelease = @{ tag = 'v0.1.0-int.7-win'; draft = $false; pre = $true; assets = @(Assets '0.1.0-int.7' '7' -NoSig | Where-Object { $_ -notlike '*arm64.zip.sha256' }) }
    Fails '' 'lacks StepSecurityOnDeviceFirewall-0.1.0-int.7-7-arm64.zip.sha256' @{ Source = 'int'; Tag = 'v0.1.0-int.7-win' }
    $global:FwRelease = @{ tag = 'v0.1.0-int.7-win'; draft = $false; pre = $true; assets = @(Assets '0.1.0-int.7' '7' -NoSig); badSum = $true }
    Fails '' 'its .sha256 says' @{ Source = 'int'; Tag = 'v0.1.0-int.7-win' }
    $global:FwRelease = @{ tag = 'v0.1.0-int.7-win'; draft = $false; pre = $true; assets = @(Assets '0.1.0-int.7' '7' -NoSig); failDownload = $true }
    Fails '' 'downloading' @{ Source = 'int'; Tag = 'v0.1.0-int.7-win' }
}
Test-Case 'release: still refuses a prerelease, an int tag and a missing .sha256.sig' {
    $global:FwRelease = $int7
    Fails 'v0.1.0-int.7-win' 'not a Windows firewall release tag'
    $global:FwRelease = @{ tag = 'v0.1.0-win'; draft = $false; pre = $false; assets = @(Assets '0.1.0' -NoSig) }
    Fails 'v0.1.0-win' 'lacks StepSecurityOnDeviceFirewall-0.1.0-42-amd64.zip.sha256.sig'
}
Test-Case 'the committed pin file parses' {
    $global:FwRelease = $null
    $dir = Join-Path $script:Scratch 'committed'
    $out = Join-Path $dir 'out.txt'
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    $null = & $script:Under -OutDir (Join-Path $dir 'fw') -OutputFile $out 6>&1
    Assert ($LASTEXITCODE -eq 0 -or $null -eq $LASTEXITCODE) "exit $LASTEXITCODE"
}

Remove-Item -Recurse -Force $script:Scratch -ErrorAction SilentlyContinue
Write-Output "$script:Passed passed, $script:Failed failed"
if ($script:Failed -gt 0) { exit 1 }
