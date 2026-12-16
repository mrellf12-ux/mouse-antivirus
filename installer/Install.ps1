[CmdletBinding()]
param(
    [switch]$NoLaunch,
    [switch]$NoTask
)

$ErrorActionPreference = 'Stop'

function New-Shortcut {
    param(
        [string]$Path,
        [string]$Target,
        [string]$Arguments,
        [string]$Description
    )
    $shell = New-Object -ComObject WScript.Shell
    $link = $null
    try {
        $link = $shell.CreateShortcut($Path)
        $link.TargetPath = $Target
        $link.Arguments = $Arguments
        $link.WorkingDirectory = Split-Path -Parent $Target
        $link.IconLocation = "$Target,0"
        $link.Description = $Description
        $link.Save()
    }
    finally {
        if ($link -ne $null) { [void][Runtime.InteropServices.Marshal]::ReleaseComObject($link) }
        [void][Runtime.InteropServices.Marshal]::ReleaseComObject($shell)
    }
}

$project = Split-Path -Parent $PSScriptRoot
$source = Join-Path $project 'dist'
$exeSource = Join-Path $source 'MouseAntivirus.exe'
if (-not (Test-Path $exeSource)) {
    throw "Не найден $exeSource. Сначала соберите проект: .\build.ps1"
}

$install = Join-Path $env:LOCALAPPDATA 'MouseAntivirus'
$exe = Join-Path $install 'MouseAntivirus.exe'
$data = Join-Path $install 'data'

Write-Host 'Mouse Antivirus 1.0 — установка в профиль пользователя' -ForegroundColor Cyan
Write-Host "Папка: $install"

Get-Process -Name 'MouseAntivirus','CyberMouse','DeepSeekAntivirus' -ErrorAction SilentlyContinue |
    Stop-Process -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 700

# Убираем ярлыки, задачи и записи прежних версий.
$desktop = [Environment]::GetFolderPath('Desktop')
$programs = [Environment]::GetFolderPath('Programs')
$startup = [Environment]::GetFolderPath('Startup')

foreach ($name in @('Mouse Antivirus.lnk','Кибермышь.lnk','DeepSeek Antivirus.lnk')) {
    Remove-Item -Path (Join-Path $desktop $name) -Force -ErrorAction SilentlyContinue
    Remove-Item -Path (Join-Path $startup $name) -Force -ErrorAction SilentlyContinue
}
foreach ($dir in @('Mouse Antivirus','Кибермышь','DeepSeek Antivirus')) {
    Remove-Item -Path (Join-Path $programs $dir) -Recurse -Force -ErrorAction SilentlyContinue
}
foreach ($task in @('Mouse Antivirus - Quick Scan','CyberMouse - Quick Scan','DeepSeek Antivirus - Quick Scan')) {
    & cmd.exe /c "schtasks.exe /Delete /TN `"$task`" /F >nul 2>&1" | Out-Null
}
foreach ($key in @('MouseAntivirus','CyberMouse','DeepSeekAntivirus')) {
    Remove-Item -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\$key" -Recurse -Force -ErrorAction SilentlyContinue
}

# Удаляем старые папки, если в их карантине нет файлов.
foreach ($oldInstall in @((Join-Path $env:LOCALAPPDATA 'CyberMouse'), (Join-Path $env:LOCALAPPDATA 'DeepSeekAntivirus'))) {
    if (Test-Path $oldInstall) {
        $oldQ = @(Get-ChildItem (Join-Path $oldInstall 'data\quarantine') -Filter *.q -ErrorAction SilentlyContinue)
        if ($oldQ.Count -eq 0) {
            Remove-Item -Path $oldInstall -Recurse -Force -ErrorAction SilentlyContinue
        }
        else {
            Write-Warning "В старой папке остались файлы карантина: $oldInstall. Она не удалена."
        }
    }
}

New-Item -ItemType Directory -Force -Path $install | Out-Null
Copy-Item -Path $exeSource -Destination $exe -Force
Copy-Item -Path (Join-Path $source 'signatures.json') -Destination (Join-Path $install 'signatures.json') -Force
Copy-Item -Path (Join-Path $project 'README.md') -Destination (Join-Path $install 'README.md') -Force
$report = Join-Path $project 'ОТЧЁТ-АНТИВИРУСЫ.md'
if (Test-Path $report) {
    Copy-Item -Path $report -Destination (Join-Path $install 'ОТЧЁТ-АНТИВИРУСЫ.md') -Force
}
Copy-Item -Path (Join-Path $PSScriptRoot 'Uninstall.ps1') -Destination (Join-Path $install 'Uninstall.ps1') -Force

$menuDir = Join-Path $programs 'Mouse Antivirus'
New-Item -ItemType Directory -Force -Path $menuDir | Out-Null

New-Shortcut -Path (Join-Path $desktop 'Mouse Antivirus.lnk') -Target $exe -Arguments '' `
    -Description 'Mouse Antivirus — локальный антивирус'
New-Shortcut -Path (Join-Path $menuDir 'Mouse Antivirus.lnk') -Target $exe -Arguments '' `
    -Description 'Mouse Antivirus — локальный антивирус'
New-Shortcut -Path (Join-Path $menuDir 'Удалить Mouse Antivirus.lnk') `
    -Target "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" `
    -Arguments "-NoProfile -ExecutionPolicy Bypass -File `"$install\Uninstall.ps1`"" `
    -Description 'Удаление Mouse Antivirus'
New-Shortcut -Path (Join-Path $startup 'Mouse Antivirus.lnk') -Target $exe -Arguments '--tray' `
    -Description 'Mouse Antivirus — защита в реальном времени'

$uninstallKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\MouseAntivirus'
New-Item -Path $uninstallKey -Force | Out-Null
Set-ItemProperty -Path $uninstallKey -Name DisplayName -Value 'Mouse Antivirus'
Set-ItemProperty -Path $uninstallKey -Name DisplayVersion -Value '1.0.0'
Set-ItemProperty -Path $uninstallKey -Name Publisher -Value 'Mouse Antivirus'
Set-ItemProperty -Path $uninstallKey -Name InstallLocation -Value $install
Set-ItemProperty -Path $uninstallKey -Name DisplayIcon -Value "$exe,0"
$uninstallCommand = "powershell.exe -NoProfile -ExecutionPolicy Bypass -File `"$install\Uninstall.ps1`""
Set-ItemProperty -Path $uninstallKey -Name UninstallString -Value $uninstallCommand
Set-ItemProperty -Path $uninstallKey -Name InstallDate -Value (Get-Date -Format 'yyyyMMdd')
New-ItemProperty -Path $uninstallKey -Name NoModify -PropertyType DWord -Value 1 -Force | Out-Null
New-ItemProperty -Path $uninstallKey -Name NoRepair -PropertyType DWord -Value 1 -Force | Out-Null

$taskName = 'Mouse Antivirus - Quick Scan'
if (-not $NoTask) {
    $taskAction = '"' + $exe + '" --scan quick --silent --quarantine'
    & schtasks.exe /Create /TN $taskName /TR $taskAction /SC DAILY /ST 12:00 /F | Out-Host
    if ($LASTEXITCODE -ne 0) {
        Write-Warning 'Не удалось создать задачу планировщика. Быстрая проверка в 12:00 не добавлена.'
    }
    else {
        Write-Host 'Создана ежедневная быстрая проверка в 12:00.' -ForegroundColor Green
    }
}

Write-Host ''
Write-Host 'Установка завершена.' -ForegroundColor Green
Write-Host "  Программа: $exe"
Write-Host "  Данные:    $data"
Write-Host "  Карантин:  $(Join-Path $data 'quarantine')"
Write-Host "  Задача:    $taskName"
Write-Host '  Удаление:  %LOCALAPPDATA%\MouseAntivirus\Uninstall.ps1'
Write-Host ''
Write-Host 'Microsoft Defender не отключался. Mouse Antivirus работает вместе с ним.' -ForegroundColor Yellow

if (-not $NoLaunch) {
    Start-Process -FilePath $exe -WorkingDirectory $install
    Write-Host 'Приложение запущено.' -ForegroundColor Green
}
