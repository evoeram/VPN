@echo off
rem vphub-watchdog: запуск в скрытом окне
cd /d "%~dp0"
start "vphub-watchdog" /min pythonw watchdog.py
echo Watchdog запущен в фоне. Результат - в приватной GitHub-репке, статус - в state.json
