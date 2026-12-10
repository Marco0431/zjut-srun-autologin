@echo off
setlocal
cd /d "%~dp0.."
if not defined VCToolsInstallDir (
  for /f "usebackq tokens=*" %%p in (`"%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do call "%%p\VC\Auxiliary\Build\vcvars64.bat" >nul
)
if not exist build\tests mkdir build\tests
rc /nologo /c65001 /fo build\tests\test.res native.rc || exit /b 1
pushd build\tests
cl /nologo /O1 /MT /utf-8 /EHsc /std:c++17 /DUNICODE /D_UNICODE /DNOMINMAX /DCAMPUS_NETWORK_TEST /I..\..\..\third_party ..\..\tests\driver.cpp ..\..\settings.cpp ..\..\storage.cpp ..\..\profiles.cpp ..\..\network.cpp ..\..\protocol.cpp test.res /Fe:test-driver.exe /link /SUBSYSTEM:CONSOLE user32.lib shell32.lib advapi32.lib crypt32.lib xmllite.lib shlwapi.lib uuid.lib winhttp.lib bcrypt.lib
set "status=%errorlevel%"
popd
if not "%status%"=="0" exit /b %status%
node tests\loopback.cjs
exit /b %errorlevel%
