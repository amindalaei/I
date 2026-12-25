@echo off
setlocal
where msbuild >nul 2>nul
if errorlevel 1 (
  echo MSBuild not found. Open "x64 Native Tools Command Prompt for VS 2022" and run this file again.
  pause
  exit /b 1
)
msbuild "%~dp0MK1AI_RuntimeLogger.vcxproj" /m /p:Configuration=Release /p:Platform=x64
if errorlevel 1 (
  echo Build failed. Review compiler errors above.
  pause
  exit /b 1
)
echo.
echo Build succeeded:
echo %~dp0x64\Release\MK1AI_RuntimeLogger_v2.ehp
pause
