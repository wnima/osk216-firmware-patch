@echo off
chcp 65001 >nul
setlocal
title OSK216 One-Click Fix Tool
pushd "%~dp0"

set "CSC=%SystemRoot%\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
if not exist "%CSC%" set "CSC=%SystemRoot%\Microsoft.NET\Framework\v4.0.30319\csc.exe"
if not exist "%CSC%" (
    echo [ERROR] .NET Framework 4.x csc.exe not found!
    pause
    popd
    exit /b 1
)

if not exist "work" mkdir "work"
if not exist "work\Osk216Fix.exe" (
    echo Compiling Osk216Fix.exe using built-in Windows .NET Framework...
    "%CSC%" /nologo /target:exe /optimize+ /utf8output /resource:data\br25loader.bin,br25loader.bin /out:work\Osk216Fix.exe src\Osk216Fix.cs
    if errorlevel 1 (
        echo [ERROR] Compilation failed!
        pause
        popd
        exit /b 1
    )
)

work\Osk216Fix.exe %*
set "RC=%errorlevel%"
popd
if not "%RC%"=="0" pause
exit /b %RC%
