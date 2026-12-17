@echo off
setlocal
cd /d "%~dp0"
if not exist dist mkdir dist
set "GPP="
for /f "delims=" %%F in ('dir /b /s "%~dp0..\.toolchain\*g++.exe" 2^>nul') do (
  set "GPP=%%F"
  goto :found
)
:found
if not defined GPP (
  echo g++ was not found in .toolchain
  exit /b 1
)
for %%G in ("%GPP%") do set "BIN=%%~dpG"
set "PATH=%BIN%;%PATH%"
"%BIN%windres.exe" -O coff -i src\app.rc -o dist\app.res
if errorlevel 1 exit /b 1
"%GPP%" -std=c++17 -O2 -municode -mwindows -DUNICODE -D_UNICODE -D_CRT_SECURE_NO_WARNINGS -Wall -Wno-unused-parameter -o dist\WindowsL.exe src\Main.cpp src\Scan.cpp src\Actions.cpp dist\app.res -lcomctl32 -lole32 -loleaut32 -lshell32 -ltaskschd -ladvapi32 -lshlwapi -luser32 -lgdi32 -lcomdlg32 -luuid -lversion -lsecur32 -lwintrust -lcrypt32 -lbcrypt -static-libgcc -static-libstdc++
if errorlevel 1 exit /b 1
set "CSC=%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
if not exist "%CSC%" set "CSC=%WINDIR%\Microsoft.NET\Framework\v4.0.30319\csc.exe"
"%CSC%" /nologo /target:winexe /optimize+ /out:dist\WindowsL-Setup.exe /win32icon:src\app.ico /resource:dist\WindowsL.exe,WindowsL.exe /r:System.Windows.Forms.dll /r:System.Drawing.dll src\Setup.cs
exit /b %ERRORLEVEL%
