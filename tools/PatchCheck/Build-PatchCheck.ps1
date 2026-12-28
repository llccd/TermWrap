<#
    Builds patchdiff for the x64 TermWrap: x64\PatchCheck\patchdiff_TermWrap.exe.

    patchdiff maps a termsrv.dll into its own memory, runs the engine's patch() on that copy and
    prints what was changed. Nothing on the machine is touched. tools\Compatibility uses it.

    Needs the Visual Studio C++ tools, and Zydis built first:
      msbuild zydis\msvc\zydis\Zydis.vcxproj /p:Configuration="Release MD DLL" /p:Platform=x64

    Run: powershell -ExecutionPolicy Bypass -File tools\PatchCheck\Build-PatchCheck.ps1
#>
param([string]$Repo = (Split-Path (Split-Path $PSScriptRoot -Parent) -Parent))
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2

# The compiler: the one on PATH, or a Visual Studio x64 environment
if (-not (Get-Command cl.exe -ErrorAction SilentlyContinue)) {
    $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
    if (-not (Test-Path $vswhere)) { throw 'cl.exe is not on PATH and vswhere.exe was not found. Install the Visual Studio C++ build tools.' }
    $vs = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
    if (-not $vs) { throw 'No Visual Studio installation with the C++ tools was found.' }
    $devcmd = Join-Path $vs 'Common7\Tools\VsDevCmd.bat'
    cmd /c "`"$devcmd`" -arch=x64 -host_arch=x64 >nul 2>nul && set" | ForEach-Object {
        if ($_ -match '^([^=]+)=(.*)$') { Set-Item -Path "env:$($Matches[1])" -Value $Matches[2] }
    }
}

$out = Join-Path $Repo 'x64\PatchCheck'
New-Item -ItemType Directory -Force -Path $out | Out-Null
$zydisBin = Join-Path $Repo 'zydis\msvc\bin\ReleaseX64'
if (-not (Test-Path (Join-Path $zydisBin 'Zydis.lib'))) { throw "Build Zydis first (Release MD DLL, x64): $zydisBin\Zydis.lib is missing." }
Copy-Item (Join-Path $zydisBin 'Zydis.dll') $out -Force
$exe = Join-Path $out 'patchdiff_TermWrap.exe'
$log = & cl.exe /nologo /O2 /MD /EHsc /std:c++17 /DNDEBUG /DHAS_REPORT "/I$Repo\zydis\include" "/I$Repo\zydis\dependencies\zycore\include" "/I$Repo\zydis\msvc" `
    (Join-Path $Repo 'tools\PatchCheck\patchdiff.cpp') (Join-Path $Repo 'TermWrap\Patch.cpp') "/Fo$out\" "/Fe$exe" /link (Join-Path $zydisBin 'Zydis.lib') advapi32.lib 2>&1
if ($LASTEXITCODE -ne 0) { $log | Write-Host; throw 'patchdiff did not build.' }
Write-Host "Built $exe"
