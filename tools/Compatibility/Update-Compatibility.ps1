<#
    Compatibility check: does the engine find its patches in current Windows builds?

    1. Reads two public indexes of Windows files (winbindex, by m417z) to learn which termsrv.dll
       builds exist: released Windows versions, and Insider Preview builds (Canary, Dev, Beta).
       The indexes are used as lists only.
    2. Downloads each termsrv.dll from Microsoft's symbol server (msdl.microsoft.com) and checks
       its SHA-256 and version.
    3. Runs patchdiff (tools\PatchCheck) on it, which calls the engine's own patch() on a private
       copy, and records which patches were found.
    4. Writes COMPATIBILITY.md, compatibility.json and the summary block in README.md.

    "Found" means the patch search succeeded. It is not a live multi-session test on that build.
    x64 only. Needs Zydis built first (Release MD DLL, x64); it builds patchdiff itself.
    Nothing on the machine is changed.

    Run: powershell -ExecutionPolicy Bypass -File tools\Compatibility\Update-Compatibility.ps1
#>
param(
    [string]$Repo = (Split-Path (Split-Path $PSScriptRoot -Parent) -Parent),
    [string]$CacheDir = (Join-Path $env:TEMP 'termwrap-compatibility'),
    [int]$InsiderDays = 60,       # Insider builds older than this are not listed
    [int]$InsiderPerFamily = 3,   # newest branches listed per Insider family (29xxx, 28xxx, 26xxx, ...)
    [switch]$NoWrite              # print only, do not touch the files
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$File = 'termsrv.dll'
$Amd64 = 34404

function Get-Index([string]$Url) {
    $gz = Join-Path $env:TEMP ('winbindex-' + [guid]::NewGuid().ToString('N') + '.json.gz')
    try {
        Invoke-WebRequest -Uri $Url -OutFile $gz -UseBasicParsing -TimeoutSec 120
        $in = [IO.File]::OpenRead($gz)
        try {
            $reader = New-Object IO.StreamReader((New-Object IO.Compression.GZipStream($in, [IO.Compression.CompressionMode]::Decompress)))
            $text = $reader.ReadToEnd()
        } finally { $in.Dispose() }
    } finally { Remove-Item $gz -Force -ErrorAction SilentlyContinue }
    # The file is one big object keyed by SHA-256; return its entries
    return @((ConvertFrom-Json $text).PSObject.Properties)
}

function Get-FileKey($Entry) {
    # $null unless the index knows what msdl needs: x64, time stamp, image size, version
    $v = $Entry.Value
    if (-not $v.PSObject.Properties['fileInfo']) { return $null }
    $fi = $v.fileInfo
    foreach ($n in 'machineType', 'timestamp', 'virtualSize', 'version') { if (-not $fi.PSObject.Properties[$n]) { return $null } }
    if ([int]$fi.machineType -ne $Amd64) { return $null }
    $ver = ([string]$fi.version -split ' ')[0]
    if ($ver -notmatch '^\d+\.\d+\.\d+\.\d+$') { return $null }
    [pscustomobject]@{
        Sha256  = $Entry.Name.ToUpper()
        Version = $ver
        Key     = ('{0:X8}{1:x}' -f [uint32]$fi.timestamp, [uint32]$fi.virtualSize)
    }
}

# ---------------------------------------------------------------------------------------------
# 1. Which builds?
# ---------------------------------------------------------------------------------------------
Write-Host 'Reading the indexes'
$released = @{}     # label -> candidate with the highest file version
function Add-Released([string]$Label, $Key, [string]$Source) {
    if (-not $released.ContainsKey($Label) -or [version]$Key.Version -gt [version]$released[$Label].Version) {
        $released[$Label] = [pscustomobject]@{ Label = $Label; Version = $Key.Version; Key = $Key.Key; Sha256 = $Key.Sha256; Detail = $Source }
    }
}

# Released versions: one row per Windows version, the newest termsrv.dll the index lists for it
foreach ($e in (Get-Index "https://winbindex.m417z.com/data/by_filename_compressed/$File.json.gz")) {
    $k = Get-FileKey $e
    if (-not $k) { continue }
    foreach ($w in $e.Value.windowsVersions.PSObject.Properties.Name) {
        if ($w -match '^11-(.+)$') { Add-Released "Windows 11 $($Matches[1])" $k 'released' }
        elseif ($w -eq '22H2')     { Add-Released 'Windows 10 22H2' $k 'released' }
        elseif ($w -eq '21H2')     { Add-Released 'Windows 10 21H2 (LTSC 2021)' $k 'released' }
        elseif ($w -eq '1809')     { Add-Released 'Windows 10 1809 (LTSC 2019)' $k 'released' }
    }
}

# Builds seen on Windows Update (UUP): newer cumulative updates, and the Insider channels.
# The file sits in a folder named after the low byte of the djb2 hash of its name.
$h = 5381 % 256
foreach ($c in [char[]]$File) { $h = ($h * 33 + [int]$c) % 256 }
$insider = @()
$cutoff = (Get-Date).ToUniversalTime().AddDays(-$InsiderDays)
foreach ($e in (Get-Index ("https://m417z.com/winbindex-data-insider/by_filename_compressed/{0:x2}/$File.json.gz" -f $h))) {
    $k = Get-FileKey $e
    if (-not $k) { continue }
    if (-not $e.Value.windowsVersions.PSObject.Properties['builds']) { continue }
    foreach ($b in $e.Value.windowsVersions.builds.PSObject.Properties) {
        $u = $b.Value.updateInfo
        if ([string]$u.arch -ne 'amd64') { continue }
        $title = [string]$u.title
        $created = [DateTimeOffset]::FromUnixTimeSeconds([int64]$u.created).UtcDateTime
        if ($title -match 'Insider Preview') {
            if ($created -lt $cutoff) { continue }
            $insider += [pscustomobject]@{ Label = "Insider $($u.build)"; Branch = ([string]$u.build -split '\.')[0]; Created = $created
                Version = $k.Version; Key = $k.Key; Sha256 = $k.Sha256; Detail = $title }
        } elseif ($title -match '^Windows 11, version (\S+) \(') {
            Add-Released "Windows 11 $($Matches[1])" $k 'released'
        }
    }
}
# One row per Insider branch (the first part of the build number): its newest build, and of that
# build the newest termsrv.dll. Then the newest few branches of each family (29xxx, 28xxx, ...),
# so that one fast-moving channel does not push the others off the list.
$perBranch = @($insider | Group-Object Branch | ForEach-Object {
        $_.Group | Sort-Object @{ Expression = 'Created'; Descending = $true }, @{ Expression = { [version]$_.Version }; Descending = $true } | Select-Object -First 1
    })
$insiderRows = @($perBranch | Group-Object { [math]::Floor([int]$_.Branch / 1000) } | ForEach-Object {
        $_.Group | Sort-Object { [int]$_.Branch } -Descending | Select-Object -First $InsiderPerFamily
    } | Sort-Object { [int]$_.Branch } -Descending)
$releasedRows = @($released.Values | Sort-Object @{ Expression = { $_.Label -like 'Windows 11*' }; Descending = $true }, @{ Expression = 'Label'; Descending = $true })
Write-Host "  released versions: $($releasedRows.Count), Insider branches: $($insiderRows.Count)"

# ---------------------------------------------------------------------------------------------
# 2-3. Download each distinct file and run the engine's patch search on it
# ---------------------------------------------------------------------------------------------
$exe = Join-Path $Repo 'x64\PatchCheck\patchdiff_TermWrap.exe'
if (-not (Test-Path $exe)) {
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $Repo 'tools\PatchCheck\Build-PatchCheck.ps1') -Repo $Repo | Out-Host
    if (-not (Test-Path $exe)) { throw 'patchdiff_TermWrap.exe could not be built.' }
}

$results = @{}
function Test-Build($Row) {
    if ($results.ContainsKey($Row.Sha256)) { return $results[$Row.Sha256] }
    $r = [pscustomobject]@{ Status = 'error'; Regions = 0; Notes = ''; Version = $Row.Version }
    $dir = Join-Path $CacheDir $Row.Key
    $path = Join-Path $dir $File
    try {
        if (-not (Test-Path $path)) {
            New-Item -ItemType Directory -Force -Path $dir | Out-Null
            Invoke-WebRequest -Uri "https://msdl.microsoft.com/download/symbols/$File/$($Row.Key)/$File" -OutFile $path -UseBasicParsing -TimeoutSec 180
        }
        $sha = (Get-FileHash $path -Algorithm SHA256).Hash
        $ver = (Get-Item $path).VersionInfo.FileVersionRaw.ToString()
        $sameBranch = (($ver -split '\.')[0..2] -join '.') -eq (($Row.Version -split '\.')[0..2] -join '.')
        if ($sha -ne $Row.Sha256 -and -not $sameBranch) {
            Remove-Item $path -Force
            $r.Notes = "Microsoft's file does not match the index (version $ver)"
        } else {
            # Microsoft sometimes serves a newer file of the same branch under the same key.
            # It is still Microsoft's file, so test what was served and say which version it is.
            if ($sha -ne $Row.Sha256) { $r.Version = $ver; $r.Notes = "the index lists $($Row.Version); Microsoft serves $ver" }
            $prev = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
            $lines = @(& $exe $path 2>&1 | ForEach-Object { "$_" })
            $code = $LASTEXITCODE
            $ErrorActionPreference = $prev
            $r.Regions = @($lines | Where-Object { $_ -match 'RVA 0x' }).Count
            $msgs = @($lines | ForEach-Object { if ($_ -match '\[dbg\]\s*(.+?)\s*$') { $Matches[1] } } | Select-Object -Unique)
            if ($code -ne 0) { $r.Status = 'broken'; $r.Notes = "the patch search crashed (exit code $code)" }
            elseif ($r.Regions -eq 0) { $r.Status = 'broken'; $r.Notes = (@('nothing patched') + $msgs) -join '; ' }
            elseif ($msgs.Count) { $r.Status = 'partial'; $r.Notes = (@($r.Notes) + $msgs | Where-Object { $_ }) -join '; ' }
            else { $r.Status = 'ok' }
        }
    } catch {
        $r.Notes = if ("$($_.Exception.Message)" -match '404') { "Microsoft's server does not have this file (often a build's base file that a later update replaces)" } else { "could not get the file from Microsoft ($($_.Exception.Message))" }
    }
    $results[$Row.Sha256] = $r
    return $r
}

$icon = @{ ok = 'OK'; partial = 'PARTIAL'; broken = 'BROKEN'; error = 'NOT CHECKED' }
$mark = @{ ok = [char]0x2705; partial = ([string][char]0x26A0 + [char]0xFE0F); broken = [char]0x274C; error = [char]0x2754 }
$all = @()
foreach ($set in @(@('Released', $releasedRows), @('Insider', $insiderRows))) {
    Write-Host "`n$($set[0])"
    foreach ($row in $set[1]) {
        $t = Test-Build $row
        $all += [pscustomobject]@{ Channel = $set[0]; Label = $row.Label; Version = $t.Version; Status = $t.Status; Regions = $t.Regions
            Notes = $t.Notes; Detail = $row.Detail; Sha256 = $row.Sha256; Key = $row.Key }
        Write-Host ("  {0,-12} {1,-22} termsrv.dll {2,-18} {3} regions  {4}" -f $icon[$t.Status], $row.Label, $t.Version, $t.Regions, $t.Notes)
    }
}

# ---------------------------------------------------------------------------------------------
# 4. Write the report
# ---------------------------------------------------------------------------------------------
function Format-Table2($Rows, [string]$FirstColumn) {
    $out = @("| $FirstColumn | termsrv.dll | Patch search | Notes |", '|---|---|---|---|')
    foreach ($r in $Rows) {
        $word = switch ($r.Status) { 'ok' { 'all patches found' } 'partial' { "partial ($($r.Regions) places patched)" } 'broken' { 'not working' } default { 'not checked' } }
        $out += "| $($r.Label) | $($r.Version) | $($mark[$r.Status]) $word | $($r.Notes -replace '\|', '/') |"
    }
    return $out
}
function Get-Summary([string]$Channel) {
    # Builds that could not be downloaded say nothing about the engine, so they are counted apart
    $rows = @($all | Where-Object { $_.Channel -eq $Channel })
    $checked = @($rows | Where-Object { $_.Status -ne 'error' })
    $ok = @($checked | Where-Object { $_.Status -eq 'ok' }).Count
    $bad = @($checked | Where-Object { $_.Status -ne 'ok' })
    $worst = if (-not $checked.Count) { 'error' } elseif (@($bad | Where-Object { $_.Status -eq 'broken' }).Count) { 'broken' } elseif ($bad.Count) { 'partial' } else { 'ok' }
    $text = "$ok of $($checked.Count) checked builds: all patches found"
    if ($bad.Count) { $text += '. Needs attention: ' + (($bad | ForEach-Object { "$($_.Label) ($($_.Version))" }) -join ', ') }
    $skipped = $rows.Count - $checked.Count
    if ($skipped) { $text += ". $skipped more could not be checked" }
    "$($mark[$worst]) $text"
}

$releasedOut = @($all | Where-Object { $_.Channel -eq 'Released' })
$insiderOut = @($all | Where-Object { $_.Channel -eq 'Insider' })
$report = @(
    '# Compatibility'
    ''
    'This page is written by a scheduled check (`.github/workflows/compatibility.yml`). Do not edit it by hand.'
    ''
    'For each Windows build below, the check downloads that build''s `termsrv.dll` from Microsoft and runs the engine''s patch search on a private copy of it. **"All patches found" means the search succeeded; it is not a live multi-session test on that build.** x64 only.'
    ''
    '## Released Windows versions'
    ''
    'The newest `termsrv.dll` known for each version.'
    ''
) + (Format-Table2 $releasedOut 'Windows version') + @(
    ''
    '## Insider Preview'
    ''
    "The newest build of each Insider branch seen in the last $InsiderDays days. The index sometimes lists only a build's base ``termsrv.dll``, not the one a later update replaces it with, so treat this as an early warning, not a guarantee."
    ''
) + (Format-Table2 $insiderOut 'Insider build') + @(
    ''
    'Build lists come from [Winbindex](https://winbindex.m417z.com/) (used as an index only). Every file is downloaded from Microsoft''s symbol server and checked against the listed SHA-256. When Microsoft serves a newer file of the same branch instead, that file is tested and the Notes column says so.'
    ''
)
$block = @(
    '<!-- compatibility:start -->'
    '| Channel | Status |'
    '|---|---|'
    "| Released Windows 10 and 11 | $(Get-Summary 'Released') |"
    "| Insider Preview | $(Get-Summary 'Insider') |"
    ''
    'Details per build: [COMPATIBILITY.md](COMPATIBILITY.md). This table is updated by a scheduled check; "found" means the patch search succeeded on that build''s `termsrv.dll`, not that it was tested live.'
    '<!-- compatibility:end -->'
)

Write-Host ''
$block | Where-Object { $_ -match '^\| (Released|Insider)' } | ForEach-Object { Write-Host $_ }
if ($NoWrite) { exit 0 }

$utf8 = New-Object Text.UTF8Encoding $false
[IO.File]::WriteAllText((Join-Path $Repo 'COMPATIBILITY.md'), (($report -join "`n") + "`n"), $utf8)
$json = [pscustomobject]@{ builds = @($all | Select-Object Channel, Label, Version, Status, Regions, Notes, Detail, Key, Sha256) }
[IO.File]::WriteAllText((Join-Path $Repo 'compatibility.json'), ((ConvertTo-Json $json -Depth 5) + "`n"), $utf8)

$readmePath = Join-Path $Repo 'README.md'
$readme = [IO.File]::ReadAllText($readmePath)
$nl = if ($readme.Contains("`r`n")) { "`r`n" } else { "`n" }
$start = $readme.IndexOf('<!-- compatibility:start -->')
$end = $readme.IndexOf('<!-- compatibility:end -->')
if ($start -ge 0 -and $end -gt $start) {
    $readme = $readme.Substring(0, $start) + ($block -join $nl) + $readme.Substring($end + '<!-- compatibility:end -->'.Length)
    [IO.File]::WriteAllText($readmePath, $readme, $utf8)
} else {
    Write-Host '::warning::README.md has no compatibility block to update'
}
Write-Host 'Wrote COMPATIBILITY.md, compatibility.json and the README block'
