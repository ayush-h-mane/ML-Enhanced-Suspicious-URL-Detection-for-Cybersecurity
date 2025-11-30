@echo off
echo ================================================
echo      FIXING CONDA - AUTO REPAIR SCRIPT
echo ================================================

REM --- Set your Anaconda installation path here ---
set CONDA_PATH=C:\College_Files\Softwares.2\Anaconda

echo Using Conda located at:
echo %CONDA_PATH%
echo.

REM --- Verify conda.exe exists ---
if not exist "%CONDA_PATH%\Scripts\conda.exe" (
    echo ERROR: conda.exe NOT found!
    echo Make sure Anaconda is installed at:
    echo %CONDA_PATH%
    pause
    exit /b
)

echo Found conda.exe. Adding it to PATH...
setx PATH "%CONDA_PATH%;%CONDA_PATH%\Scripts;%CONDA_PATH%\Library\bin;%PATH%"

echo.
echo Running: conda init powershell
"%CONDA_PATH%\Scripts\conda.exe" init powershell

echo.
echo ================================================
echo  CONDA FIXED SUCCESSFULLY!
echo  Close ALL terminals and VS Code
echo  Then open VS Code again and run:
echo      conda activate base
echo ================================================
pause