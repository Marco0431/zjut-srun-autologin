#include "app.h"
#include <shellapi.h>
#include <cwchar>

namespace {
constexpr wchar_t windowClass[] = L"SRunCampusLogin.Tray.1";
constexpr wchar_t caption[] = L"校园网自动登录";
constexpr UINT iconEvent = WM_APP + 1, openSettings = WM_APP + 2, getStatus = WM_APP + 3;
constexpr UINT_PTR timerId = 1;
constexpr int settingsCmd = 1, startupCmd = 2, quitCmd = 3;
constexpr wchar_t const* results[] = {
    L"Starting", L"AlreadyOnline", L"Authenticated", L"QuietHours", L"InternetAvailable",
    L"PortalStatusUnknown", L"AgreementStatusUnknown", L"AgreementRequired", L"CaptchaRequired",
    L"AccountSetupNeeded", L"AccountUnreadable", L"AccountNeedsAttention", L"CredentialRejected",
    L"AccountLocked", L"PasswordChangeRequired", L"SubmittedUnconfirmed", L"LoginNotSubmitted",
    L"LoginFailed", L"PortalChanged", L"OfflineCheckOnly", L"CheckError", L"LoginHelperError",
    L"UnsupportedPortal", L"AcIdMismatch", L"SchoolChanged", L"SchoolConfigInvalid",
    L"PasswordNotSaved", L"AccountChanged", L"SchoolSetupNeeded"
};
constexpr DWORD resultCount = sizeof(results) / sizeof(*results);
UINT taskbarCreated = 0;
HANDLE worker = nullptr, editor = nullptr, childJob = nullptr;
DWORD editorPid = 0, lastResult = 0;
HICON icon = nullptr;
bool settingsPending = false;

void print(const std::wstring& s) {
    HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
    if (!out || out == INVALID_HANDLE_VALUE) return;
    std::string bytes(s.size() * 4 + 2, '\0');
    int n = WideCharToMultiByte(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), bytes.data(),
                                static_cast<int>(bytes.size()-2), nullptr, nullptr);
    bytes[n++] = '\r'; bytes[n++] = '\n';
    DWORD done;
    WriteFile(out, bytes.data(), n, &done, nullptr);
}

HANDLE launch(const wchar_t* option, DWORD* pid = nullptr) {
    wchar_t file[MAX_PATH];
    DWORD length = GetModuleFileNameW(nullptr, file, MAX_PATH);
    if (!length || length == MAX_PATH) return nullptr;
    std::wstring args = L"\"" + std::wstring(file) + L"\" " + option;
    STARTUPINFOW si{sizeof(si)};
    PROCESS_INFORMATION pi{};
    if (!CreateProcessW(file, args.data(), nullptr, nullptr, FALSE, CREATE_SUSPENDED,
                        nullptr, nullptr, &si, &pi)) return nullptr;
    // Keep helpers tied to the monitor, including if Windows ends the session.
    if ((childJob && !AssignProcessToJobObject(childJob, pi.hProcess))
        || ResumeThread(pi.hThread) == static_cast<DWORD>(-1)) {
        TerminateProcess(pi.hProcess, 1);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        return nullptr;
    }
    if (pid) *pid = pi.dwProcessId;
    CloseHandle(pi.hThread);
    return pi.hProcess;
}

bool inQuiet(int minute, Settings s) {
    if (s.startMinute == s.endMinute) return false;
    if (s.startMinute < s.endMinute) return minute >= s.startMinute && minute < s.endMinute;
    return minute >= s.startMinute || minute < s.endMinute;
}

UINT nextDelay(const SYSTEMTIME& t, Settings s) {
    int minute = t.wHour * 60 + t.wMinute;
    int step = 5 - minute % 5;
    if (s.startMinute != s.endMinute) {
        int end = (s.endMinute - minute + 1440) % 1440;
        if (inQuiet(minute, s) || (end > 0 && end < step)) step = end;
    }
    return static_cast<UINT>(step * 60000 - t.wSecond * 1000 - t.wMilliseconds);
}

void schedule(HWND w) {
    SYSTEMTIME t;
    GetLocalTime(&t);
    SetTimer(w, timerId, nextDelay(t, LoadSettings()), nullptr);
}

void check(HWND w) {
    KillTimer(w, timerId);
    if (worker) return;
    if (IsQuietNow()) {
        lastResult = 3;
        LogLine(L"status.log", L"QuietHours");
    } else {
        worker = launch(L"--worker");
        if (worker) return;
        lastResult = 20;
        LogLine(L"diagnostics.log", L"WorkerStartFailed");
        LogLine(L"status.log", L"CheckError");
    }
    schedule(w);
}

BOOL CALLBACK activateEditor(HWND h, LPARAM pid) {
    DWORD windowPid;
    GetWindowThreadProcessId(h, &windowPid);
    if (windowPid != static_cast<DWORD>(pid) || !IsWindowVisible(h)) return TRUE;
    HWND popup = GetLastActivePopup(h);
    if (IsIconic(popup)) ShowWindow(popup, SW_RESTORE);
    SetForegroundWindow(popup);
    return FALSE;
}

void edit(HWND w) {
    if (editor && WaitForSingleObject(editor, 0) == WAIT_TIMEOUT) {
        AllowSetForegroundWindow(editorPid);
        EnumWindows(activateEditor, static_cast<LPARAM>(editorPid));
        return;
    }
    if (editor) CloseHandle(editor);
    editor = launch(L"--ui", &editorPid);
    if (!editor) MessageBoxW(w, L"设置窗口未能打开。", caption, MB_ICONWARNING);
    else AllowSetForegroundWindow(editorPid);
}

void notify(HWND w, DWORD command) {
    NOTIFYICONDATAW n{};
    n.cbSize = sizeof(n); n.hWnd = w; n.uID = 1;
    n.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
    n.uCallbackMessage = iconEvent; n.hIcon = icon;
    wcscpy_s(n.szTip, caption);
    Shell_NotifyIconW(command, &n);
}

void menu(HWND w) {
    HMENU m = CreatePopupMenu();
    if (!m) return;
    AppendMenuW(m, MF_STRING, settingsCmd, L"设置与日志");
    AppendMenuW(m, MF_STRING | (GetStartup() ? MF_CHECKED : MF_UNCHECKED), startupCmd, L"开机自启");
    AppendMenuW(m, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(m, MF_STRING, quitCmd, L"退出自动登录");
    SetMenuDefaultItem(m, settingsCmd, FALSE);
    POINT p; GetCursorPos(&p);
    SetForegroundWindow(w);
    UINT pick = TrackPopupMenu(m, TPM_RETURNCMD | TPM_NONOTIFY | TPM_RIGHTBUTTON,
                               p.x, p.y, 0, w, nullptr);
    DestroyMenu(m);
    PostMessageW(w, WM_NULL, 0, 0);
    if (pick == settingsCmd) edit(w);
    if (pick == startupCmd && !SetStartup(!GetStartup()))
        MessageBoxW(w, L"更改开机自启失败。", caption, MB_ICONWARNING);
    if (pick == quitCmd) PostMessageW(w, WM_CLOSE, 0, 0);
}

LRESULT CALLBACK procedure(HWND w, UINT msg, WPARAM wp, LPARAM lp) {
    if (msg == taskbarCreated && msg) { notify(w, NIM_ADD); return 0; }
    switch (msg) {
    case iconEvent:
        if (lp == WM_LBUTTONDBLCLK) edit(w);
        if (lp == WM_RBUTTONUP || lp == WM_CONTEXTMENU) menu(w);
        return 0;
    case openSettings: edit(w); return 0;
    case getStatus: return lastResult;
    case WM_TIMER: if (wp == timerId) check(w); return 0;
    case WM_SETTINGS_UPDATED:
        if (worker) settingsPending = true; else SetTimer(w, timerId, 30, nullptr);
        return 0;
    case WM_TIMECHANGE:
        if (worker) settingsPending = true; else SetTimer(w, timerId, 50, nullptr);
        return 0;
    case WM_POWERBROADCAST:
        if (wp == PBT_APMRESUMEAUTOMATIC || wp == PBT_APMRESUMESUSPEND) {
            if (worker) settingsPending = true; else SetTimer(w, timerId, 500, nullptr);
        }
        return TRUE;
    case WM_QUERYENDSESSION: return TRUE;
    case WM_ENDSESSION: if (!wp) return 0; [[fallthrough]];
    case WM_CLOSE: DestroyWindow(w); return 0;
    case WM_DESTROY: notify(w, NIM_DELETE); PostQuitMessage(0); return 0;
    }
    return DefWindowProcW(w, msg, wp, lp);
}

int resident(bool show) {
    HINSTANCE instance = GetModuleHandleW(nullptr);
    HANDLE singleton = CreateMutexW(nullptr, FALSE, L"Local\\SRunCampusLogin.Singleton.1");
    if (!singleton) return 1;
    if (GetLastError() == ERROR_ALREADY_EXISTS) {
        if (show) {
            HWND existing = nullptr;
            for (int i = 0; !existing && i < 40; ++i) {
                existing = FindWindowW(windowClass, nullptr);
                if (!existing) Sleep(50);
            }
            if (existing) {
                DWORD pid; GetWindowThreadProcessId(existing, &pid);
                AllowSetForegroundWindow(pid);
                PostMessageW(existing, openSettings, 0, 0);
            }
        }
        CloseHandle(singleton);
        return 0;
    }
    WNDCLASSW wc{}; wc.lpfnWndProc = procedure; wc.hInstance = instance; wc.lpszClassName = windowClass;
    if (!RegisterClassW(&wc)) return 1;
    HWND w = CreateWindowExW(WS_EX_TOOLWINDOW, windowClass, caption, WS_POPUP, 0,0,0,0, nullptr,nullptr, instance,nullptr);
    if (!w) return 1;
    childJob = CreateJobObjectW(nullptr, nullptr);
    if (childJob) {
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION info{};
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if (!SetInformationJobObject(childJob, JobObjectExtendedLimitInformation, &info, sizeof(info))) {
            CloseHandle(childJob); childJob = nullptr;
        }
    }
    taskbarCreated = RegisterWindowMessageW(L"TaskbarCreated");
    icon = LoadIconW(nullptr, IDI_APPLICATION);
    notify(w, NIM_ADD);
    LogLine(L"diagnostics.log", L"MonitorStarted");
    if (show) PostMessageW(w, openSettings, 0, 0);
    SetTimer(w, timerId, 20, nullptr);
    for (;;) {
        DWORD event = MsgWaitForMultipleObjectsEx(worker ? 1 : 0, worker ? &worker : nullptr,
            INFINITE, QS_ALLINPUT, MWMO_INPUTAVAILABLE);
        if (event == WAIT_FAILED) break;
        if (worker && event == WAIT_OBJECT_0) {
            DWORD code = 0;
            GetExitCodeProcess(worker, &code);
            CloseHandle(worker); worker = nullptr;
            lastResult = code >= 41 && code < 40 + resultCount ? code - 40 : 20;
            LogLine(L"status.log", results[lastResult]);
            if (settingsPending) { settingsPending = false; SetTimer(w, timerId, 50, nullptr); }
            else schedule(w);
        }
        MSG msg;
        while (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) {
            if (msg.message == WM_QUIT) goto finished;
            TranslateMessage(&msg); DispatchMessageW(&msg);
        }
    }
finished:
    if (childJob) CloseHandle(childJob);
    else {
        if (worker) TerminateProcess(worker, 0);
        if (editor) TerminateProcess(editor, 0);
    }
    if (worker) CloseHandle(worker);
    if (editor) CloseHandle(editor);
    CloseHandle(singleton);
    return 0;
}
}

int WINAPI wWinMain(HINSTANCE, HINSTANCE, PWSTR args, int) {
    const std::wstring option(args ? args : L"");
    if (option == L"--worker" || option == L"--check") {
        const bool readOnly = option == L"--check";
        std::wstring result;
        try { result = CheckNetwork(readOnly); } catch (...) { result = L"CheckError"; }
        if (readOnly) { print(result); return 0; }
        for (DWORD i=1; i<resultCount; ++i) if (result == results[i]) return 40+i;
        return 60;
    }
    if (option == L"--ui") { ShowSettings(FindWindowW(windowClass, nullptr)); return 0; }
    if (option == L"--status" || option == L"--stop") {
        HWND w = FindWindowW(windowClass, nullptr);
        if (!w) { print(L"CampusMonitor not running"); return 0; }
        if (option == L"--stop") { PostMessageW(w, WM_CLOSE, 0, 0); print(L"CampusMonitor Stopped"); return 0; }
        DWORD_PTR status = 0;
        if (!SendMessageTimeoutW(w, getStatus, 0, 0, SMTO_ABORTIFHUNG, 1200, &status)) return 1;
        print(std::wstring(L"CampusMonitor ") + (status < resultCount ? results[status] : L"CheckError"));
        return 0;
    }
    if (!option.empty() && option != L"--settings" && option != L"--start") return 1;
    return resident(option != L"--start");
}
