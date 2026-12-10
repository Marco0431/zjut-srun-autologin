#include "app.h"
#include "settings.h"
#include <algorithm>
#include <cwchar>
#include <string>
#include <string_view>
#include <utility>

namespace {
constexpr UINT_PTR logTimer = 1;
constexpr DWORD tailBytes = 65536;
constexpr size_t tailLines = 100;
HWND openedWindow = nullptr;

struct DialogState {
    HWND owner{};
    Settings original{};
    bool originalStartup{};
    SchoolList originalSchools, schools;
    std::wstring originalUsername;
    bool originalRemember{true}, storedPassword{};
    bool passwordVisible{true}, passwordEdited{};
    int displayedKind{-1};
    FILETIME displayedWriteTime{};
    LONGLONG displayedSize{-1};
};

struct PasswordText {
    std::wstring text;
    ~PasswordText() {
        if (!text.empty()) SecureZeroMemory(text.data(), text.size() * sizeof(wchar_t));
    }
};

void readText(HWND dialog, int id, std::wstring& out) {
    HWND field = GetDlgItem(dialog, id);
    out.resize(static_cast<size_t>(GetWindowTextLengthW(field)) + 1);
    const int copied = GetWindowTextW(field, out.data(), static_cast<int>(out.size()));
    out.resize(copied);
}

std::wstring formatTime(int minute) {
    wchar_t text[6]{};
    if (minute >= 0 && minute < 1440)
        swprintf(text, 6, L"%02d:%02d", minute / 60, minute % 60);
    return text;
}

bool parseTime(HWND dialog, int id, int& minute) {
    std::wstring text;
    readText(dialog, id, text);
    if (text.size() != 5 || text[2] != L':') return false;
    for (int index : { 0, 1, 3, 4 })
        if (text[index] < L'0' || text[index] > L'9') return false;
    const int hours = (text[0] - L'0') * 10 + text[1] - L'0';
    const int minutes = (text[3] - L'0') * 10 + text[4] - L'0';
    if (hours >= 24 || minutes >= 60) return false;
    minute = hours * 60 + minutes;
    return true;
}

bool error(HWND dialog, const wchar_t* message, int field = 0) {
    MessageBoxW(dialog, message, L"校园网自动登录设置", MB_ICONWARNING | MB_OK);
    if (field) {
        SendMessageW(dialog, WM_NEXTDLGCTL, reinterpret_cast<WPARAM>(GetDlgItem(dialog, field)), TRUE);
        SendDlgItemMessageW(dialog, field, EM_SETSEL, 0, -1);
    }
    return false;
}

bool sameSchools(const SchoolList& a, const SchoolList& b) {
    return a.active == b.active && a.schools.size() == b.schools.size() &&
        std::equal(a.schools.begin(), a.schools.end(), b.schools.begin(),
            [](const auto& x, const auto& y) { return x.name == y.name && x.key == y.key && x.url == y.url; });
}

void fillPasswordField(HWND dialog, DialogState& state, const wchar_t* text) {
    SetDlgItemTextW(dialog, IDC_PASSWORD_NEW, text);
    SendDlgItemMessageW(dialog, IDC_PASSWORD_NEW, EM_EMPTYUNDOBUFFER, 0, 0);
    SendDlgItemMessageW(dialog, IDC_PASSWORD_NEW, EM_SETMODIFY, FALSE, 0);
    state.passwordEdited = false;
}

void updatePasswordVisibility(HWND dialog, DialogState& state) {
    HWND edit = GetDlgItem(dialog, IDC_PASSWORD_NEW);
    const bool edited = state.passwordEdited;
    SendMessageW(edit, EM_SETPASSWORDCHAR, state.passwordVisible ? 0 : L'\u25cf', 0);
    state.passwordEdited = edited;
    InvalidateRect(edit, nullptr, TRUE);
    SetDlgItemTextW(dialog, IDC_TOGGLE_PASSWORD, state.passwordVisible ? L"隐藏(&V)" : L"显示(&V)");
}

void showPasswordMode(HWND dialog, DialogState& state) {
    const bool remember = IsDlgButtonChecked(dialog, IDC_REMEMBER_PASSWORD) == BST_CHECKED;
    EnableWindow(GetDlgItem(dialog, IDC_PASSWORD_NEW), remember);
    EnableWindow(GetDlgItem(dialog, IDC_TOGGLE_PASSWORD), remember);
    updatePasswordVisibility(dialog, state);
    const bool readSaved = remember && state.storedPassword;
    bool loaded = false;
    if (readSaved) {
        PasswordText saved;
        std::wstring owner;
        loaded = LoadAccount(state.schools.schools[state.schools.active], owner, saved.text) &&
                 owner == state.originalUsername;
        fillPasswordField(dialog, state, loaded ? saved.text.c_str() : L"");
    } else fillPasswordField(dialog, state, L"");
    const wchar_t* status;
    if (readSaved)
        status = loaded ? L"密码已保存。输入新密码可替换，留空沿用原密码。"
                        : L"已存密码无法读取。请填写新密码，或取消记住密码。";
    else if (remember)
        status = L"本校尚未保存密码。填写账号和密码后可自动登录。";
    else
        status = state.storedPassword ? L"保存后将清除本校密码，并暂停本校自动登录。"
                                      : L"本校未保存密码，已暂停自动登录。";
    SetDlgItemTextW(dialog, IDC_PASSWORD_STATUS, status);
}

void showSchool(HWND dialog, DialogState& state, size_t index) {
    state.schools.active = index;
    const auto& school = state.schools.schools[index];
    SendDlgItemMessageW(dialog, IDC_SCHOOL_LIST, CB_SETCURSEL, index, 0);
    fillPasswordField(dialog, state, L"");
    state.originalUsername.clear();
    state.storedPassword = false;
    const bool hasRecord = ReadAccountSettings(school, state.originalUsername, state.storedPassword);
    if (!hasRecord) { state.originalUsername.clear(); state.storedPassword = false; }
    state.originalRemember = !hasRecord || state.storedPassword;
    CheckDlgButton(dialog, IDC_REMEMBER_PASSWORD, state.originalRemember ? BST_CHECKED : BST_UNCHECKED);
    showPasswordMode(dialog, state);
    SetDlgItemTextW(dialog, IDC_ACCOUNT, state.originalUsername.c_str());
    SetDlgItemTextW(dialog, IDC_SCHOOL_ADDRESS, school.url.c_str());
}

bool canSwitch(HWND dialog, const DialogState& state) {
    std::wstring username;
    readText(dialog, IDC_ACCOUNT, username);
    const bool remember = IsDlgButtonChecked(dialog, IDC_REMEMBER_PASSWORD) == BST_CHECKED;
    if (username == state.originalUsername && remember == state.originalRemember &&
        (!state.passwordEdited || GetWindowTextLengthW(GetDlgItem(dialog, IDC_PASSWORD_NEW)) == 0))
        return true;
    return MessageBoxW(dialog, L"当前学校的账号修改尚未保存。放弃这些修改并切换学校？",
                       L"切换学校", MB_OKCANCEL | MB_ICONQUESTION | MB_DEFBUTTON2) == IDOK;
}

struct NewSchoolForm { const SchoolList& existing; SchoolProfile added; };

INT_PTR CALLBACK addSchoolDialog(HWND dialog, UINT message, WPARAM wParam, LPARAM lParam) {
    if (message == WM_INITDIALOG) {
        SetWindowLongPtrW(dialog, DWLP_USER, lParam);
        SendDlgItemMessageW(dialog, IDC_NEW_SCHOOL_NAME, EM_SETLIMITTEXT, 64, 0);
        SendDlgItemMessageW(dialog, IDC_NEW_SCHOOL_URL, EM_SETLIMITTEXT, 4096, 0);
        return TRUE;
    }
    if (message == WM_CLOSE || (message == WM_COMMAND && LOWORD(wParam) == IDCANCEL)) {
        EndDialog(dialog, IDCANCEL);
        return TRUE;
    }
    if (message != WM_COMMAND || LOWORD(wParam) != IDOK) return FALSE;
    auto& form = *reinterpret_cast<NewSchoolForm*>(GetWindowLongPtrW(dialog, DWLP_USER));
    std::wstring name, url, failure;
    readText(dialog, IDC_NEW_SCHOOL_NAME, name);
    readText(dialog, IDC_NEW_SCHOOL_URL, url);
    if (!MakeSchool(name, url, form.added, failure)) {
        error(dialog, failure.empty() ? L"请检查学校名称和认证网址。" : failure.c_str(),
              name.empty() ? IDC_NEW_SCHOOL_NAME : IDC_NEW_SCHOOL_URL);
        return TRUE;
    }
    for (const auto& known : form.existing.schools) {
        if (CompareStringOrdinal(known.name.c_str(), -1, form.added.name.c_str(), -1, TRUE) == CSTR_EQUAL) {
            error(dialog, L"此学校名称已被使用。请填写不同的名称。", IDC_NEW_SCHOOL_NAME);
            return TRUE;
        }
        if (known.key == form.added.key) {
            error(dialog, L"这所学校已在列表中。", IDC_NEW_SCHOOL_NAME);
            return TRUE;
        }
    }
    EndDialog(dialog, IDOK);
    return TRUE;
}

void addSchool(HWND dialog, DialogState& state) {
    if (state.schools.schools.size() >= 64) { error(dialog, L"最多可保存 64 所学校。"); return; }
    NewSchoolForm form{state.schools, {}};
    INT_PTR answer = DialogBoxParamW(GetModuleHandleW(nullptr), MAKEINTRESOURCEW(IDD_ADD_SCHOOL), dialog,
                                    addSchoolDialog, reinterpret_cast<LPARAM>(&form));
    if (answer == -1) { error(dialog, L"无法打开新增学校窗口。"); return; }
    if (answer != IDOK || (!state.schools.schools.empty() && !canSwitch(dialog, state))) return;
    for (int id : {IDC_SCHOOL_LIST, IDC_ACCOUNT, IDC_REMEMBER_PASSWORD, IDC_PASSWORD_NEW, IDC_TOGGLE_PASSWORD, IDOK})
        EnableWindow(GetDlgItem(dialog,id),TRUE);
    state.schools.schools.push_back(std::move(form.added));
    SendDlgItemMessageW(dialog, IDC_SCHOOL_LIST, CB_ADDSTRING, 0,
                        reinterpret_cast<LPARAM>(state.schools.schools.back().name.c_str()));
    showSchool(dialog, state, state.schools.schools.size() - 1);
    SendMessageW(dialog, WM_NEXTDLGCTL, reinterpret_cast<WPARAM>(GetDlgItem(dialog, IDC_ACCOUNT)), TRUE);
}

bool save(HWND dialog, DialogState& state) {
    if (state.schools.active >= state.schools.schools.size()) return false;
    Settings requested{};
    if (!parseTime(dialog, IDC_QUIET_START, requested.startMinute))
        return error(dialog, L"请输入有效的开始时间，例如 00:30。", IDC_QUIET_START);
    if (!parseTime(dialog, IDC_QUIET_END, requested.endMinute))
        return error(dialog, L"请输入有效的结束时间，例如 08:00。", IDC_QUIET_END);
    const bool startup = IsDlgButtonChecked(dialog, IDC_AUTOSTART) == BST_CHECKED;
    std::wstring username;
    readText(dialog, IDC_ACCOUNT, username);
    const auto start = username.find_first_not_of(L" \t\r\n");
    if (start == std::wstring::npos) username.clear();
    else username = username.substr(start, username.find_last_not_of(L" \t\r\n") - start + 1);
    PasswordText password;
    const bool remember = IsDlgButtonChecked(dialog, IDC_REMEMBER_PASSWORD) == BST_CHECKED;
    if (remember && state.passwordEdited) readText(dialog, IDC_PASSWORD_NEW, password.text);
    const bool editAccount = username != state.originalUsername || !password.text.empty() || remember != state.originalRemember;
    if (editAccount && remember && username.empty()) return error(dialog, L"请填写校园网账号。", IDC_ACCOUNT);
    if (editAccount && remember && !state.storedPassword && password.text.empty())
        return error(dialog, L"请填写需要记住的校园网密码。", IDC_PASSWORD_NEW);

    SchoolList current;
    if (!LoadSchools(current) || !sameSchools(current, state.originalSchools))
        return error(dialog, L"学校列表已更改或无法读取。请重新打开设置后核对。");
    const bool changeSchools = !sameSchools(current, state.schools);
    // Prepare the selected school's credentials before publishing a changed active school.
    const Settings before = LoadSettings();
    const bool changeTime = (requested.startMinute != state.original.startMinute ||
                             requested.endMinute != state.original.endMinute) &&
                            (requested.startMinute != before.startMinute || requested.endMinute != before.endMinute);
    const bool oldStartup = GetStartup();
    const bool changeStartup = (startup != state.originalStartup && startup != oldStartup);
    if (changeTime && !SaveSettings(requested))
        return error(dialog, L"静默时段保存失败，请检查当前用户的数据目录。");
    if (changeStartup && !SetStartup(startup)) {
        const bool restored = !changeTime || SaveSettings(before);
        return error(dialog, restored ? L"开机自启设置失败，请检查 Windows 启动应用设置。"
                                      : L"开机自启设置失败，静默时段也未能还原。请关闭并重新打开设置核对。");
    }
    auto undoPreferences = [&]() {
        const bool restoredStartup = !changeStartup || SetStartup(oldStartup);
        const bool restoredTime = !changeTime || SaveSettings(before);
        return restoredStartup && restoredTime;
    };
    if (editAccount) {
        const auto& school = state.schools.schools[state.schools.active];
        const bool saved = remember ? SaveAccount(school, username, password.text) : SaveAccountNameOnly(school, username);
        if (!saved)
            return error(dialog, undoPreferences() ? L"校园网账号设置保存失败。请重试。"
                : L"账号保存失败，部分设置未能还原。请关闭并重新打开设置核对。");
    }
    if (changeSchools && !SaveSchools(state.schools)) {
        if (editAccount) showSchool(dialog, state, state.schools.active);
        if (!undoPreferences())
            return error(dialog, L"学校列表保存失败，部分设置未能还原。请关闭并重新打开设置核对。");
        return error(dialog, editAccount ? L"账号已保存在所选学校，但学校列表保存失败。请重试保存。"
                                         : L"学校列表保存失败。请重试保存。");
    }
    if (changeTime || changeStartup || changeSchools || editAccount) PostMessageW(state.owner, WM_SETTINGS_UPDATED, 0, 0);
    return true;
}

std::wstring recentLines(std::string bytes, bool startsMidFile) {
    size_t begin = 0;
    if (startsMidFile) {
        // Skip the initial fragment, which can start inside a multibyte character.
        const auto firstBreak = bytes.find('\n');
        if (firstBreak != std::string::npos) begin = firstBreak + 1;
        else while (begin < bytes.size() && (static_cast<unsigned char>(bytes[begin]) & 0xc0) == 0x80) ++begin;
    }
    if (!startsMidFile && bytes.compare(0, 3, "\xef\xbb\xbf") == 0) begin = 3;
    size_t end = bytes.size();
    while (end > begin && (bytes[end - 1] == '\n' || bytes[end - 1] == '\r')) --end;
    size_t lines = 1;
    for (size_t i = end; i > begin; --i) {
        if (bytes[i - 1] == '\n' && ++lines > tailLines) { begin = i; break; }
    }
    if (begin >= end) return {};
    const char* ptr = bytes.data() + begin;
    const int count = static_cast<int>(end - begin);
    const int needed = MultiByteToWideChar(CP_UTF8, 0, ptr, count, nullptr, 0);
    std::wstring decoded(needed, L'\0');
    if (!needed || !MultiByteToWideChar(CP_UTF8, 0, ptr, count, decoded.data(), needed)) return {};
    std::wstring result;
    result.reserve(decoded.size());
    for (size_t i = 0; i < decoded.size(); ++i) {
        if (decoded[i] == L'\n' && (i == 0 || decoded[i-1] != L'\r')) result += L'\r';
        result += decoded[i];
    }
    return result;
}

void translateStatusLines(std::wstring& text) {
    static constexpr struct { std::wstring_view code, label; } labels[] = {
        {L"AlreadyOnline", L"校园网已在线"}, {L"Authenticated", L"校园网登录成功"},
        {L"InternetAvailable", L"互联网可用，已跳过登录"}, {L"QuietHours", L"静默时段，暂停登录"},
        {L"CaptchaRequired", L"需要在校园网网页输入验证码"},
        {L"AgreementRequired", L"需要在校园网网页确认使用协议"},
        {L"AgreementStatusUnknown", L"暂时无法确认校园网协议状态"},
        {L"AccountSetupNeeded", L"请在设置中填写校园网账号和密码"},
        {L"CredentialRejected", L"校园网拒绝了账号或密码"}, {L"AccountLocked", L"校园网账号已锁定"},
        {L"PasswordChangeRequired", L"学校要求修改密码"}, {L"AccountUnreadable", L"无法读取已存账号"},
        {L"AccountNeedsAttention", L"账号需要处理，已暂停尝试登录"},
        {L"PortalStatusUnknown", L"暂时无法确认校园网在线状态"},
        {L"SubmittedUnconfirmed", L"已提交登录，尚未确认在线"},
        {L"LoginFailed", L"校园网登录失败"}, {L"PortalChanged", L"无法识别校园网登录页面"},
        {L"LoginNotSubmitted", L"本次未提交登录"}, {L"BrowserUnavailable", L"登录所需的浏览器不可用"},
        {L"LoginHelperError", L"登录程序运行出错"}, {L"CheckError", L"网络检查出错"},
        {L"OfflineCheckOnly", L"检测到离线，仅检查状态"}, {L"Starting", L"正在启动"},
        {L"UnsupportedPortal", L"此认证页面暂不支持"},
        {L"AcIdMismatch", L"认证页的接入控制器编号与学校配置不一致"},
        {L"SchoolChanged", L"已切换学校，本次检查结束"},
        {L"SchoolSetupNeeded", L"请在设置中新增学校"},
        {L"SchoolConfigInvalid", L"学校配置无效，请检查认证网址和学校列表"},
        {L"PasswordNotSaved", L"本校未保存密码，已暂停自动登录"},
        {L"AccountChanged", L"账号已更新，本次尝试已结束"},
    };
    std::wstring result;
    const std::wstring_view input(text);
    size_t from = 0;
    while (from < input.size()) {
        const auto next = input.find(L"\r\n", from);
        const auto line = input.substr(from, next == input.npos ? input.npos : next - from);
        const auto delimiter = !line.empty() && line.front() == L'[' ? line.find(L"] ") : line.npos;
        const auto prefix = delimiter == line.npos ? 0 : delimiter + 2;
        auto status = line.substr(prefix);
        result.append(line.substr(0, prefix));
        for (const auto& entry : labels) {
            if (status == entry.code) { status = entry.label; break; }
        }
        result.append(status);
        if (next == input.npos) break;
        result += L"\r\n";
        from = next + 2;
    }
    text = std::move(result);
}

void refreshLogs(HWND dialog, DialogState& state, bool force) {
    const int kind = static_cast<int>(SendDlgItemMessageW(dialog, IDC_LOG_KIND, CB_GETCURSEL, 0, 0));
    const auto file = DataFile(kind == 1 ? L"diagnostics.log" : L"status.log");
    HANDLE handle = CreateFileW(file.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    const bool changedKind = kind != state.displayedKind;
    FILETIME mtime{};
    LARGE_INTEGER size{};
    size.QuadPart = -1;
    std::wstring content;
    if (handle != INVALID_HANDLE_VALUE) {
        if (GetFileTime(handle, nullptr, nullptr, &mtime) && GetFileSizeEx(handle, &size)) {
            if (!force && !changedKind && size.QuadPart == state.displayedSize &&
                CompareFileTime(&mtime, &state.displayedWriteTime) == 0) {
                CloseHandle(handle);
                return;
            }
            const auto count = static_cast<DWORD>(std::min<LONGLONG>(size.QuadPart, tailBytes));
            if (count) {
                LARGE_INTEGER offset{};
                offset.QuadPart = size.QuadPart - count;
                std::string bytes(count, '\0');
                DWORD copied{};
                if (SetFilePointerEx(handle, offset, nullptr, FILE_BEGIN) &&
                    ReadFile(handle, bytes.data(), count, &copied, nullptr)) {
                    bytes.resize(copied);
                    content = recentLines(std::move(bytes), offset.QuadPart > 0);
                    if (kind == 0) translateStatusLines(content);
                } else content = L"日志读取失败。";
            }
        } else content = L"日志读取失败。";
        CloseHandle(handle);
    } else {
        const DWORD cause = GetLastError();
        if (cause != ERROR_FILE_NOT_FOUND && cause != ERROR_PATH_NOT_FOUND) content = L"日志暂时无法打开。";
        if (!force && !changedKind && state.displayedSize == -1) return;
    }
    if (content.empty()) content = kind == 1 ? L"暂无诊断记录。" : L"暂无运行记录。";
    state.displayedKind = kind;
    state.displayedSize = size.QuadPart;
    state.displayedWriteTime = mtime;
    HWND edit = GetDlgItem(dialog, IDC_LOG_CONTENT);
    SCROLLINFO scroll{};
    scroll.cbSize = sizeof(scroll);
    scroll.fMask = SIF_ALL;
    const bool follow = changedKind || !GetScrollInfo(edit, SB_VERT, &scroll) ||
                        scroll.nPos + static_cast<int>(scroll.nPage) >= scroll.nMax;
    const LRESULT firstLine = SendMessageW(edit, EM_GETFIRSTVISIBLELINE, 0, 0);
    DWORD selStart{}, selEnd{};
    SendMessageW(edit, EM_GETSEL, reinterpret_cast<WPARAM>(&selStart), reinterpret_cast<LPARAM>(&selEnd));
    SetWindowTextW(edit, content.c_str());
    if (follow && (changedKind || selStart == selEnd)) {
        SendMessageW(edit, EM_SETSEL, content.size(), content.size());
        SendMessageW(edit, EM_SCROLLCARET, 0, 0);
    } else {
        SendMessageW(edit, EM_SETSEL, selStart, selEnd);
        SendMessageW(edit, EM_LINESCROLL, 0, firstLine - SendMessageW(edit, EM_GETFIRSTVISIBLELINE, 0, 0));
    }
}

INT_PTR CALLBACK dialogProc(HWND dialog, UINT message, WPARAM wParam, LPARAM lParam) {
    auto* state = reinterpret_cast<DialogState*>(GetWindowLongPtrW(dialog, DWLP_USER));
    switch (message) {
    case WM_INITDIALOG:
        state = reinterpret_cast<DialogState*>(lParam);
        SetWindowLongPtrW(dialog, DWLP_USER, lParam);
        openedWindow = dialog;
        if (HICON icon = LoadIconW(nullptr, IDI_APPLICATION)) {
            SendMessageW(dialog, WM_SETICON, ICON_SMALL, reinterpret_cast<LPARAM>(icon));
            SendMessageW(dialog, WM_SETICON, ICON_BIG, reinterpret_cast<LPARAM>(icon));
        }
        state->original = LoadSettings();
        state->originalStartup = GetStartup();
        SetDlgItemTextW(dialog, IDC_QUIET_START, formatTime(state->original.startMinute).c_str());
        SetDlgItemTextW(dialog, IDC_QUIET_END, formatTime(state->original.endMinute).c_str());
        CheckDlgButton(dialog, IDC_AUTOSTART, state->originalStartup ? BST_CHECKED : BST_UNCHECKED);
        if (LoadSchools(state->schools)) {
            state->originalSchools = state->schools;
            for (const auto& school : state->schools.schools) {
                SendDlgItemMessageW(dialog, IDC_SCHOOL_LIST, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(school.name.c_str()));
            }
            if (state->schools.schools.empty()) {
                SetDlgItemTextW(dialog, IDC_SCHOOL_ADDRESS, L"请先新增学校，填写校园网登录页地址。");
                for (int id : {IDC_SCHOOL_LIST, IDC_ACCOUNT, IDC_REMEMBER_PASSWORD, IDC_PASSWORD_NEW, IDC_TOGGLE_PASSWORD, IDOK})
                    EnableWindow(GetDlgItem(dialog,id),FALSE);
            } else showSchool(dialog, *state, state->schools.active);
        } else {
            state->schools = {};
            SetDlgItemTextW(dialog, IDC_SCHOOL_ADDRESS, L"学校列表无法读取，请检查配置文件。");
            for (int id : {IDC_SCHOOL_LIST, IDC_ADD_SCHOOL, IDC_ACCOUNT, IDC_REMEMBER_PASSWORD, IDC_PASSWORD_NEW, IDC_TOGGLE_PASSWORD, IDOK})
                EnableWindow(GetDlgItem(dialog, id), FALSE);
        }
        SendDlgItemMessageW(dialog, IDC_ACCOUNT, EM_SETLIMITTEXT, 512, 0);
        SendDlgItemMessageW(dialog, IDC_PASSWORD_NEW, EM_SETLIMITTEXT, 2048, 0);
        SendDlgItemMessageW(dialog, IDC_LOG_KIND, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"运行状态"));
        SendDlgItemMessageW(dialog, IDC_LOG_KIND, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"诊断详情"));
        SendDlgItemMessageW(dialog, IDC_LOG_KIND, CB_SETCURSEL, 0, 0);
        refreshLogs(dialog, *state, true);
        SetTimer(dialog, logTimer, 3000, nullptr);
        return TRUE;
    case WM_TIMER:
        if (state && wParam == logTimer) refreshLogs(dialog, *state, false);
        return TRUE;
    case WM_COMMAND:
        if (!state) return FALSE;
        switch (LOWORD(wParam)) {
        case IDOK:
            if (save(dialog, *state)) EndDialog(dialog, IDOK);
            return TRUE;
        case IDCANCEL:
            EndDialog(dialog, IDCANCEL);
            return TRUE;
        case IDC_SCHOOL_LIST:
            if (HIWORD(wParam) == CBN_SELCHANGE) {
                const LRESULT index = SendDlgItemMessageW(dialog, IDC_SCHOOL_LIST, CB_GETCURSEL, 0, 0);
                if (index >= 0 && static_cast<size_t>(index) < state->schools.schools.size() &&
                    static_cast<size_t>(index) != state->schools.active) {
                    if (canSwitch(dialog, *state)) showSchool(dialog, *state, static_cast<size_t>(index));
                    else SendDlgItemMessageW(dialog, IDC_SCHOOL_LIST, CB_SETCURSEL, state->schools.active, 0);
                }
            }
            return TRUE;
        case IDC_ADD_SCHOOL:
            if (IsWindowEnabled(GetDlgItem(dialog,IDC_ADD_SCHOOL))) addSchool(dialog, *state);
            return TRUE;
        case IDC_REMEMBER_PASSWORD:
            if (HIWORD(wParam) == BN_CLICKED) showPasswordMode(dialog, *state);
            return TRUE;
        case IDC_TOGGLE_PASSWORD:
            if (HIWORD(wParam) == BN_CLICKED) {
                state->passwordVisible = !state->passwordVisible;
                updatePasswordVisibility(dialog, *state);
            }
            return TRUE;
        case IDC_PASSWORD_NEW:
            if (HIWORD(wParam) == EN_CHANGE) state->passwordEdited = true;
            return TRUE;
        case IDC_LOG_KIND:
            if (HIWORD(wParam) == CBN_SELCHANGE) refreshLogs(dialog, *state, true);
            return TRUE;
        case IDC_LOG_REFRESH:
            refreshLogs(dialog, *state, true);
            return TRUE;
        }
        break;
    case WM_CLOSE:
        EndDialog(dialog, IDCANCEL);
        return TRUE;
    case WM_DESTROY:
        KillTimer(dialog, logTimer);
        if (state) fillPasswordField(dialog, *state, L"");
        openedWindow = nullptr;
        return TRUE;
    }
    return FALSE;
}
}

void ShowSettings(HWND owner) {
    if (openedWindow && IsWindow(openedWindow)) {
        SetForegroundWindow(openedWindow);
        return;
    }
    DialogState state{};
    state.owner = owner;
    // This dialog runs in its own temporary process. Keep focus, IME and
    // activation messages on this UI thread; the monitor only receives a save notification.
    if (DialogBoxParamW(GetModuleHandleW(nullptr), MAKEINTRESOURCEW(IDD_CAMPUS_SETTINGS), nullptr,
                        dialogProc, reinterpret_cast<LPARAM>(&state)) == -1)
        MessageBoxW(owner, L"无法打开设置窗口。", L"校园网自动登录", MB_OK | MB_ICONERROR);
}
