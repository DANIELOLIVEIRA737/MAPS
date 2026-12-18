@echo off
rem Para a vigilancia, o browser da parede e o servidor local do PaliPali (nao mexe no seu Edge normal).
powershell -NoProfile -ExecutionPolicy Bypass -Command ^
 "Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -like '*PaliPali-parede.ps1*' -or ($_.Name -eq 'msedge.exe' -and $_.CommandLine -like '*PaliPali\edge*') -or ($_.Name -like 'python*' -and $_.CommandLine -like '*server.py*') } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }"
echo PaliPali parado.
timeout /t 3 >nul
