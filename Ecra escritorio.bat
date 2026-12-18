@echo off
rem Abre o mapa em ecra inteiro (modo quiosque) para a TV do escritorio.
rem Quando o site publico estiver no ar, troque o endereco abaixo pelo publico, por exemplo:
rem   set URL=https://O-SEU-UTILIZADOR.github.io/mapa-ciberataques/#tv
set URL=http://127.0.0.1:8787/#tv

cd /d "%~dp0"
echo %URL% | find "127.0.0.1" >nul && start "Mapa - servidor" /min python server.py && timeout /t 4 >nul

rem Edge em modo quiosque. Para sair: Alt+F4.
start "" msedge --kiosk "%URL%" --edge-kiosk-type=fullscreen --no-first-run --disable-features=Translate
