@echo off
setlocal
cd /d "%~dp0"
title WINPERF - analisador e otimizador do Windows
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0WinPerf.ps1" %*
if errorlevel 1 (
    echo.
    echo O WinPerf terminou com erro. Ver o log em %%ProgramData%%\WinPerf\winperf.log
    pause
)
endlocal
