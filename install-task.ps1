# Одноразовая установка автозапуска watchdog при входе в Windows
# Запуск: powershell -ExecutionPolicy Bypass -File .\install-task.ps1

$dir = Split-Path -Parent $MyInvocation.MyCommand.Path
$pythonw = (Get-Command pythonw -ErrorAction SilentlyContinue).Source
if (-not $pythonw) {
    $pythonw = Join-Path (Split-Path -Parent (Get-Command python).Source) "pythonw.exe"
}
if (-not (Test-Path $pythonw)) { throw "pythonw.exe не найден" }

$action  = New-ScheduledTaskAction -Execute $pythonw -Argument "`"$dir\watchdog.py`"" -WorkingDirectory $dir
$trigger = New-ScheduledTaskTrigger -AtLogOn
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero)

Register-ScheduledTask -TaskName "vphub-watchdog" -Action $action -Trigger $trigger -Settings $settings -Force
Write-Host "Готово. Задача 'vphub-watchdog' будет стартовать при входе в систему."
Write-Host "Результат публикации смотри в приватной GitHub-репке, статус - в state.json"
Write-Host "Удалить: Unregister-ScheduledTask -TaskName 'vphub-watchdog' -Confirm:`$false"
