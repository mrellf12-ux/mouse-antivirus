$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$csc = 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe'
$web = 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\System.Web.Extensions.dll'
$out = Join-Path $root 'dist\MouseAntivirus.exe'
$icon = Join-Path $root 'assets\mouseantivirus.ico'
$manifest = Join-Path $root 'src\app.manifest'
$resource = (Join-Path $root 'assets\mouseantivirus-256.png') + ',MouseAntivirus.Logo.png'

$sources = @(
    'src\AssemblyInfo.cs',
    'src\AppPaths.cs',
    'src\Logger.cs',
    'src\JsonHelper.cs',
    'src\Models.cs',
    'src\HashUtil.cs',
    'src\SignatureStore.cs',
    'src\AppConfig.cs',
    'src\StartupManager.cs',
    'src\Heuristics.cs',
    'src\ScanLocations.cs',
    'src\ScanEngine.cs',
    'src\QuarantineManager.cs',
    'src\RealtimeProtection.cs',
    'src\CommandLine.cs',
    'src\ProgressUtil.cs',
    'src\ConsoleBridge.cs',
    'src\CliRunner.cs',
    'src\SelfTest.cs',
    'src\Theme.cs',
    'src\MainForm.cs',
    'src\Program.cs'
) | ForEach-Object { Join-Path $root $_ }

New-Item -ItemType Directory -Force -Path (Join-Path $root 'dist') | Out-Null
& $csc /nologo /target:winexe /codepage:65001 /platform:anycpu /optimize+ /checked- `
    "/out:$out" `
    "/win32icon:$icon" `
    "/win32manifest:$manifest" `
    "/resource:$resource" `
    /reference:System.dll `
    /reference:System.Core.dll `
    /reference:System.Drawing.dll `
    /reference:System.Windows.Forms.dll `
    /reference:System.Security.dll `
    "/reference:$web" `
    $sources

if ($LASTEXITCODE -ne 0) { throw "csc failed: $LASTEXITCODE" }
Get-Item $out | Select-Object FullName, Length, LastWriteTime

