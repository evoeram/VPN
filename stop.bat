@echo off
rem vphub-watchdog: остановка фонового процесса
powershell -NoProfile -Command "$p = Get-CimInstance Win32_Process -Filter \"Name like 'python%%'\" | Where-Object { $_.CommandLine -like '*watchdog.py*' }; if ($p) { $p | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }; Write-Host 'Watchdog остановлен.' } else { Write-Host 'Watchdog не запущен.' }"
