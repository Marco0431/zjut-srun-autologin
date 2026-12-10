@echo off
setlocal
cd /d "%~dp0"
if not defined VCToolsInstallDir (
  for /f "usebackq tokens=*" %%p in (`"%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do call "%%p\VC\Auxiliary\Build\vcvars64.bat" >nul
)
if not exist build mkdir build
rc /nologo /c65001 /fo build\native.res native.rc || exit /b 1
pushd build
cl /nologo /O1 /GL /Gy /Gw /MT /utf-8 /EHsc /std:c++17 /DUNICODE /D_UNICODE /DNOMINMAX /DNDEBUG /I..\..\third_party ..\tray.cpp ..\settings.cpp ..\storage.cpp ..\profiles.cpp ..\network.cpp ..\protocol.cpp native.res /Fe:SRunCampusLogin.exe /link /SUBSYSTEM:WINDOWS /MANIFEST:NO /OPT:REF /OPT:ICF /LTCG /DEBUG:NONE /INCREMENTAL:NO /Brepro user32.lib shell32.lib advapi32.lib crypt32.lib xmllite.lib shlwapi.lib uuid.lib winhttp.lib bcrypt.lib delayimp.lib /DELAYLOAD:winhttp.dll /DELAYLOAD:bcrypt.dll /DELAYLOAD:xmllite.dll /DELAYLOAD:shlwapi.dll /DELAYLOAD:crypt32.dll /DELAYLOAD:ws2_32.dll /DELAYLOAD:normaliz.dll
set "status=%errorlevel%"
popd
exit /b %status%
