@echo off
setlocal
set PYTHONUTF8=1
set PYTHONDONTWRITEBYTECODE=1

where py >nul 2>nul
if errorlevel 1 goto fallback

py -3 -B "%~dp0snu" %*
exit /b %ERRORLEVEL%

:fallback
python -B "%~dp0snu" %*
exit /b %ERRORLEVEL%
