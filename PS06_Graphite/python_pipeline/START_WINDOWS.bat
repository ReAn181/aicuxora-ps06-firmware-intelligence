@echo off
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" py -m venv .venv
if errorlevel 1 goto fail
".venv\Scripts\python.exe" -m pip install -r requirements-tested.txt
if errorlevel 1 goto fail
".venv\Scripts\python.exe" ml_pipeline.py
if errorlevel 1 goto fail
".venv\Scripts\python.exe" -m streamlit run app.py
goto end
:fail
echo Setup failed. Open README.md for manual commands.
pause
:end
