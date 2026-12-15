param([switch]$SkipTests)
$ErrorActionPreference = 'Stop'
$env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
$userDotnet = Join-Path $env:LOCALAPPDATA 'Microsoft\dotnet'
if (Test-Path $userDotnet) { $env:PATH = "$userDotnet;$env:PATH" }
Set-Location $PSScriptRoot

Get-Process CryptonWinVulnAudit,WinVulnAudit -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 300

if (-not $SkipTests) {
    dotnet test WinVulnAudit.slnx -c Release
    if ($LASTEXITCODE -ne 0) { throw 'Testler basarisiz.' }
}

$out = Join-Path $PSScriptRoot 'dist'
if (Test-Path $out) { Remove-Item $out -Recurse -Force }

dotnet publish WinVulnAudit/WinVulnAudit.csproj -c Release -r win-x64 --self-contained true `
    -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:EnableCompressionInSingleFile=true `
    -p:DebugType=none -p:DebugSymbols=false -o $out

if ($LASTEXITCODE -ne 0) { throw 'Publish basarisiz.' }

$exe = Join-Path $out 'CryptonWinVulnAudit.exe'
Write-Host "Hazir: $exe"
Write-Host "SHA-256: $((Get-FileHash $exe -Algorithm SHA256).Hash)"