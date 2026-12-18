@echo off
rem Corra isto UMA vez no PC ligado ao Blustream: o PaliPali passa a abrir sozinho quando o Windows arranca.
rem Para desfazer: apague o atalho "PaliPali parede" da pasta que se abre com Win+R -> shell:startup
powershell -NoProfile -Command ^
 "$s=(New-Object -ComObject WScript.Shell).CreateShortcut([Environment]::GetFolderPath('Startup')+'\PaliPali parede.lnk');$s.TargetPath='%~dp0PaliPali parede.bat';$s.WorkingDirectory='%~dp0';$s.WindowStyle=7;$s.Save()"
echo Feito: o PaliPali abre sozinho no proximo arranque do Windows.
pause
