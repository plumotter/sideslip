@echo off
rem build a sideslip artifact:  build.bat PAYLOAD [OUT.dll]
rem in build.py and needs python + cmake + a gcc on PATH
rem (set CC= if yours is not x86_64-w64-mingw32-gcc).
cd /d "%~dp0"
if "%~1"=="" (
  echo usage: build.bat PAYLOAD [OUT.dll] -- inputs documented in build.py
  exit /b 2
)
if not exist "%~1" (
  echo payload not found: %~1
  exit /b 2
)
if "%~2"=="" (
  python build.py "%~1"
) else (
  python build.py "%~1" "%~2"
)
