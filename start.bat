@echo off
rem vphub-watchdog: запуск в скрытом окне (без дублей)
cd /d "%~dp0"
powershell -NoProfile -Command "$p = Get-CimInstance Win32_Process -Filter \"Name like 'python%%'\" | Where-Object { $_.CommandLine -like '*watchdog.py*' }; if ($p) { Write-Host 'Watchdog уже запущен (PID' ($p.ProcessId -join ', ')').' } else { Start-Process -FilePath 'pythonw' -ArgumentList '\"%~dp0watchdog.py\"' -WorkingDirectory '%~dp0' -WindowStyle Hidden; Write-Host 'Watchdog запущен в фоне. Результат - в приватной GitHub-репке, статус - в state.json' }"
