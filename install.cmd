@echo off
rem abusemap installer for Windows. Run again to update.
setlocal
set "URL=https://raw.githubusercontent.com/n1mblesfaceit/abusemap/main/abusemap.py"
set "APP=%LOCALAPPDATA%\abusemap"
set "BIN=%LOCALAPPDATA%\Microsoft\WindowsApps"

set "PY="
py -3 -c "import sys; sys.exit(sys.version_info < (3, 9))" >nul 2>nul && set "PY=py -3"
if not defined PY python -c "import sys; sys.exit(sys.version_info < (3, 9))" >nul 2>nul && set "PY=python"
if not defined PY goto nopython

if not exist "%APP%" mkdir "%APP%"
if not exist "%BIN%" mkdir "%BIN%"
curl -fsSL "%URL%" -o "%APP%\abusemap.new.py" || goto nonet
%PY% -m py_compile "%APP%\abusemap.new.py" || goto nonet
move /y "%APP%\abusemap.new.py" "%APP%\abusemap.py" >nul

> "%BIN%\abusemap.cmd" echo @echo off
>> "%BIN%\abusemap.cmd" echo %PY% "%%LOCALAPPDATA%%\abusemap\abusemap.py" %%*
where abusemap >nul 2>nul || goto nopath
echo Done. Type: abusemap
exit /b 0

:nopython
echo Python 3.9 or newer is needed. Install it with this command, open a NEW window and run the installer again:
echo   winget install Python.Python.3.13
exit /b 1

:nonet
echo Download failed. Check the internet connection and try again.
exit /b 1

:nopath
echo Installed, but this folder is not in PATH: %BIN%
echo Add it to PATH, or run the file directly: "%BIN%\abusemap.cmd"
exit /b 1
