@echo off
rem Abre o PaliPali na parede de monitores e mantem-no aberto. Para parar: "Parar PaliPali.bat".
start "PaliPali parede" /min powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0PaliPali-parede.ps1"
