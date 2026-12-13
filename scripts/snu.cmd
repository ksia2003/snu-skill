@echo off
setlocal
set PYTHONUTF8=1
set PYTHONDONTWRITEBYTECODE=1
where py >nul 2>nul
if %ERRORLEVEL% EQU 0 (
    py -3 -B "%~dp0snu" %*
    exit /b %ERRORLEVEL%
)
python -B "%~dp0snu" %*
exit /b %ERRORLEVEL%
