[CmdletBinding()]
param(
    [switch]$PurgeData
)

$ErrorActionPreference = 'Continue'
$install = Split-Path -Parent $MyInvocation.MyCommand.Path
$exe = Join-Path $install 'MouseAntivirus.exe'
$data = Join-Path $install 'data'
$taskName = 'Mouse Antivirus - Quick Scan'

Write-Host 'Удаление Mouse Antivirus...' -ForegroundColor Cyan

Get-Process -Name 'MouseAntivirus' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 500

$desktop = [Environment]::GetFolderPath('Desktop')
$programs = [Environment]::GetFolderPath('Programs')
$startup = [Environment]::GetFolderPath('Startup')
Remove-Item -Path (Join-Path $desktop 'Mouse Antivirus.lnk') -Force -ErrorAction SilentlyContinue
Remove-Item -Path (Join-Path $startup 'Mouse Antivirus.lnk') -Force -ErrorAction SilentlyContinue
Remove-Item -Path (Join-Path $programs 'Mouse Antivirus') -Recurse -Force -ErrorAction SilentlyContinue

& schtasks.exe /Delete /TN $taskName /F 2>$null | Out-Null
Remove-Item -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\MouseAntivirus' -Recurse -Force -ErrorAction SilentlyContinue

Remove-Item -Path (Join-Path $install 'signatures.json') -Force -ErrorAction SilentlyContinue
Remove-Item -Path (Join-Path $install 'README.md') -Force -ErrorAction SilentlyContinue
Remove-Item -Path (Join-Path $install 'ОТЧЁТ-АНТИВИРУСЫ.md') -Force -ErrorAction SilentlyContinue
Remove-Item -Path $exe -Force -ErrorAction SilentlyContinue

if ($PurgeData) {
    Remove-Item -Path $data -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item -Path (Join-Path $install 'Uninstall.ps1') -Force -ErrorAction SilentlyContinue
    Remove-Item -Path $install -Force -ErrorAction SilentlyContinue
    Write-Host 'Программа и все данные удалены.' -ForegroundColor Green
}
else {
    Write-Host 'Программа удалена.' -ForegroundColor Green
    Write-Host "Данные сохранены: $data" -ForegroundColor Yellow
    Write-Host 'Чтобы удалить их, запустите Uninstall.ps1 с параметром -PurgeData.' -ForegroundColor Yellow
    Remove-Item -Path (Join-Path $install 'Uninstall.ps1') -Force -ErrorAction SilentlyContinue
}
