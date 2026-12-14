@echo off
setlocal
set PYTHONUTF8=1
set PYTHONDONTWRITEBYTECODE=1

if defined VIRTUAL_ENV if exist "%VIRTUAL_ENV%\Scripts\python.exe" goto run_venv
if defined CONDA_PREFIX if exist "%CONDA_PREFIX%\python.exe" goto run_conda
if defined pythonLocation if exist "%pythonLocation%\python.exe" goto run_setup_python

where py >nul 2>nul
if errorlevel 1 goto fallback

py -3 -BS -c "" >nul 2>nul
if errorlevel 1 goto fallback

py -3 -B "%~dp0snu" %*
exit /b %ERRORLEVEL%

:run_venv
"%VIRTUAL_ENV%\Scripts\python.exe" -B "%~dp0snu" %*
exit /b %ERRORLEVEL%

:run_conda
"%CONDA_PREFIX%\python.exe" -B "%~dp0snu" %*
exit /b %ERRORLEVEL%

:run_setup_python
"%pythonLocation%\python.exe" -B "%~dp0snu" %*
exit /b %ERRORLEVEL%

:fallback
python -B "%~dp0snu" %*
exit /b %ERRORLEVEL%
