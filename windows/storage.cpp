#include "app.h"
#include <wincrypt.h>
#include <shlwapi.h>
#include <xmllite.h>
#include <algorithm>
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <memory>
#include <vector>

namespace {
constexpr DWORD maxAccountBytes = 1024 * 1024;
constexpr Settings defaults{30, 480};
constexpr wchar_t valueName[] = L"SRunCampusLogin";
constexpr wchar_t runKey[] = L"Software\\Microsoft\\Windows\\CurrentVersion\\Run";
constexpr wchar_t approvalKey[] = L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\Run";

std::wstring Directory() {
    DWORD size = GetEnvironmentVariableW(L"LOCALAPPDATA", nullptr, 0);
    if (!size) return {};
    std::vector<wchar_t> buffer(size);
    DWORD n = GetEnvironmentVariableW(L"LOCALAPPDATA", buffer.data(), size);
    if (!n || n >= size) return {};
    std::wstring dir(buffer.data(), n);
    if (dir.back() != L'\\' && dir.back() != L'/') dir += L'\\';
    return dir + L"SRunCampusLogin";
}

bool EnsureDirectory() {
    std::wstring dir = Directory();
    return !dir.empty() && (CreateDirectoryW(dir.c_str(), nullptr) || GetLastError() == ERROR_ALREADY_EXISTS);
}

bool ReadBytes(const std::wstring& path, DWORD limit, std::vector<BYTE>& result) {
    HANDLE file = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                              nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER size{};
    bool ok = GetFileSizeEx(file, &size) && size.QuadPart > 0 && size.QuadPart <= limit;
    if (ok) {
        DWORD count = 0;
        result.resize(static_cast<size_t>(size.QuadPart));
        ok = ReadFile(file, result.data(), static_cast<DWORD>(result.size()), &count, nullptr) && count == result.size();
    }
    CloseHandle(file);
    return ok;
}

bool AtomicWriteAt(const std::wstring& target, const std::string& content) {
    if (target.empty() || !EnsureDirectory()) return false;
    static volatile LONG sequence = 0;
    std::wstring stage;
    HANDLE file = INVALID_HANDLE_VALUE;
    for (unsigned i = 0; i < 16; ++i) {
        stage = target + L".tmp." + std::to_wstring(GetCurrentProcessId()) + L"." + std::to_wstring(InterlockedIncrement(&sequence));
        file = CreateFileW(stage.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (file != INVALID_HANDLE_VALUE) break;
        if (GetLastError() != ERROR_FILE_EXISTS) return false;
    }
    if (file == INVALID_HANDLE_VALUE) return false;
    DWORD count{};
    bool ok = WriteFile(file, content.data(), static_cast<DWORD>(content.size()), &count, nullptr)
           && count == content.size() && FlushFileBuffers(file);
    CloseHandle(file);
    if (ok) ok = MoveFileExW(stage.c_str(), target.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) != 0;
    if (!ok) DeleteFileW(stage.c_str());
    return ok;
}

bool AtomicWrite(const wchar_t* name, const std::string& content) {
    return AtomicWriteAt(DataFile(name), content);
}

int Digit(wchar_t c) {
    if (c >= L'0' && c <= L'9') return c - L'0';
    if (c >= L'a' && c <= L'f') return c - L'a' + 10;
    if (c >= L'A' && c <= L'F') return c - L'A' + 10;
    return -1;
}

// PowerShell escapes UTF-16 code units after the XML escaping layer.
std::wstring DecodeCliText(const std::wstring& text) {
    std::wstring result;
    for (size_t i = 0; i < text.size(); ++i) {
        if (i + 6 < text.size() && text[i] == L'_' && text[i+1] == L'x' && text[i+6] == L'_') {
            unsigned n = 0, j = 2;
            for (; j != 6 && Digit(text[i+j]) >= 0; ++j) n = (n << 4) | Digit(text[i+j]);
            if (j == 6) { result += static_cast<wchar_t>(n); i += 6; continue; }
        }
        result += text[i];
    }
    return result;
}

constexpr char hex[] = "0123456789abcdef";

std::string EncodeCliText(const std::wstring& text) {
    std::string result;
    for (wchar_t c : text) {
        if (c == L'&') result += "&amp;";
        else if (c == L'<') result += "&lt;";
        else if (c == L'>') result += "&gt;";
        else if (c >= 32 && c < 127 && c != L'_') result += static_cast<char>(c);
        else {
            result += "_x";
            for (int shift = 12; shift >= 0; shift -= 4) result += hex[(c >> shift) & 15];
            result += '_';
        }
    }
    return result;
}

template<class T> struct ReleaseCom { void operator()(T* obj) const { if (obj) obj->Release(); } };
template<class T> using Com = std::unique_ptr<T, ReleaseCom<T>>;

bool AccountFields(const std::wstring& path, std::wstring& user, std::wstring& cipher) {
    std::vector<BYTE> bytes;
    if (path.empty() || !ReadBytes(path, maxAccountBytes, bytes)) return false;
    Com<IStream> input(SHCreateMemStream(bytes.data(), static_cast<UINT>(bytes.size())));
    IXmlReader* raw = nullptr;
    if (!input || FAILED(CreateXmlReader(__uuidof(IXmlReader), reinterpret_cast<void**>(&raw), nullptr))) return false;
    Com<IXmlReader> xml(raw);
    if (FAILED(xml->SetProperty(XmlReaderProperty_DtdProcessing, DtdProcessing_Prohibit)) ||
        FAILED(xml->SetInput(input.get()))) return false;
    std::wstring name, secret, remember;
    std::wstring* field = nullptr;
    bool inProps = false, sawObj = false, sawProps = false, sawUser = false, sawSecret = false, sawRemember = false;
    XmlNodeType type;
    HRESULT hr;
    while ((hr = xml->Read(&type)) == S_OK) {
        UINT depth = 0;
        if (FAILED(xml->GetDepth(&depth))) return false;
        if (type == XmlNodeType_Element) {
            const wchar_t* local = L"";
            if (FAILED(xml->GetLocalName(&local, nullptr))) return false;
            if (depth == 0 && wcscmp(local,L"Objs") != 0) return false;
            if (depth == 1) {
                if (sawObj || wcscmp(local,L"Obj") != 0) return false;
                sawObj = true;
            }
            if (depth == 2) {
                inProps = wcscmp(local, L"Props") == 0;
                if (inProps && sawProps) return false;
                if (inProps) sawProps = true;
            }
            if (inProps && depth == 3) {
                field = nullptr;
                const bool isText = wcscmp(local, L"S") == 0, isSecret = wcscmp(local, L"SS") == 0;
                const bool isBool = wcscmp(local, L"B") == 0;
                if (xml->MoveToAttributeByName(L"N", nullptr) != S_OK) continue;
                const wchar_t* attr = L"";
                if (FAILED(xml->GetValue(&attr, nullptr))) return false;
                if (wcscmp(attr, L"UserName") == 0) {
                    if (!isText || sawUser) return false;
                    sawUser = true; field = &name;
                } else if (wcscmp(attr, L"Password") == 0) {
                    if (!isSecret || sawSecret) return false;
                    sawSecret = true; field = &secret;
                } else if (wcscmp(attr, L"RememberPassword") == 0) {
                    if (!isBool || sawRemember) return false;
                    sawRemember = true; field = &remember;
                }
                xml->MoveToElement();
            }
        } else if (type == XmlNodeType_EndElement) {
            if (depth == 3) field = nullptr;
            if (depth == 2) inProps = false;
        } else if (field && depth == 4 && (type == XmlNodeType_Text || type == XmlNodeType_CDATA || type == XmlNodeType_Whitespace)) {
            const wchar_t* value = nullptr;
            UINT n = 0;
            if (FAILED(xml->GetValue(&value, &n))) return false;
            field->append(value, n);
        }
    }
    if (hr != S_FALSE || !sawUser) return false;
    if (sawRemember && remember != L"false" && remember != L"true") return false;
    const bool wantsPassword = !sawRemember || remember == L"true";
    if (sawSecret != wantsPassword) return false;
    if (sawSecret) {
        if (name.empty() || secret.empty() || secret.size()%2 ||
            !std::all_of(secret.begin(),secret.end(),[](wchar_t c){return Digit(c)>=0;})) return false;
    }
    auto decoded = DecodeCliText(name);
    if (decoded.find(L'\0') != std::wstring::npos) return false;
    user.swap(decoded);
    cipher.swap(secret);
    return true;
}

bool Decrypt(const std::wstring& cipher, std::wstring& password) {
    std::vector<BYTE> bytes(cipher.size() / 2);
    for (size_t i = 0; i < bytes.size(); ++i) bytes[i] = static_cast<BYTE>((Digit(cipher[2*i]) << 4) | Digit(cipher[2*i+1]));
    DATA_BLOB in{static_cast<DWORD>(bytes.size()), bytes.data()}, out{};
    if (!CryptUnprotectData(&in, nullptr, nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &out)) return false;
    bool ok = out.cbData != 0 && out.cbData % sizeof(wchar_t) == 0;
    if (ok) password.assign(reinterpret_cast<const wchar_t*>(out.pbData), out.cbData / sizeof(wchar_t));
    SecureZeroMemory(out.pbData, out.cbData);
    LocalFree(out.pbData);
    return ok;
}

std::wstring ModuleCommand() {
    std::vector<wchar_t> exe(32768);
    DWORD n = GetModuleFileNameW(nullptr, exe.data(), static_cast<DWORD>(exe.size()));
    if (!n || n >= exe.size()) return {};
    return L"\"" + std::wstring(exe.data(), n) + L"\" --start";
}

LONG ReadApproval(bool& disabled) {
    disabled = false;
    BYTE value[64]{};
    DWORD bytes = sizeof(value);
    LONG rc = RegGetValueW(HKEY_CURRENT_USER, approvalKey, valueName, RRF_RT_REG_BINARY | RRF_SUBKEY_WOW6464KEY,
                           nullptr, value, &bytes);
    if (rc == ERROR_FILE_NOT_FOUND || rc == ERROR_PATH_NOT_FOUND) return ERROR_SUCCESS;
    if (rc == ERROR_SUCCESS && bytes) disabled = value[0] == 3 || value[0] == 7;
    return rc;
}

bool RemoveValue(const wchar_t* subkey) {
    HKEY key{};
    LONG rc = RegOpenKeyExW(HKEY_CURRENT_USER, subkey, 0, KEY_SET_VALUE | KEY_WOW64_64KEY, &key);
    if (rc == ERROR_FILE_NOT_FOUND || rc == ERROR_PATH_NOT_FOUND) return true;
    if (rc != ERROR_SUCCESS) return false;
    rc = RegDeleteValueW(key, valueName);
    RegCloseKey(key);
    return rc == ERROR_SUCCESS || rc == ERROR_FILE_NOT_FOUND;
}
}

std::wstring DataFile(const wchar_t* name) {
    const auto dir = Directory();
    return dir.empty() ? std::wstring() : dir + L"\\" + name;
}

namespace {
bool MatchesCanonical(const SchoolProfile& p) {
    SchoolProfile rebuilt;
    std::wstring error;
    return MakeSchool(p.name,p.url,rebuilt,error) && rebuilt.name==p.name && rebuilt.url==p.url &&
           rebuilt.key==p.key && rebuilt.acId==p.acId && rebuilt.origin==p.origin && rebuilt.path==p.path;
}

bool Unique(const std::vector<SchoolProfile>& prior, const SchoolProfile& school) {
    return std::none_of(prior.begin(),prior.end(),[&](const SchoolProfile& other) {
        return other.key==school.key || CompareStringOrdinal(other.name.c_str(),-1,school.name.c_str(),-1,TRUE)==CSTR_EQUAL;
    });
}

bool SmallIndex(const std::wstring& digits, size_t& n) {
    if (digits.empty() || digits.size()>2) return false;
    n=0;
    for (auto c : digits) {
        if (c<L'0' || c>L'9') return false;
        n=n*10+(c-L'0');
    }
    return true;
}
}

bool LoadSchools(SchoolList& list) {
    list = {};
    const auto path = DataFile(L"schools.dat");
    if (path.empty()) return false;
    if (GetFileAttributesW(path.c_str())==INVALID_FILE_ATTRIBUTES) {
        auto err=GetLastError();
        if (err!=ERROR_FILE_NOT_FOUND && err!=ERROR_PATH_NOT_FOUND) return false;
        return true;
    }
    std::vector<BYTE> bytes;
    if (!ReadBytes(path,1024*1024,bytes) || bytes.size()%sizeof(wchar_t)) return false;
    std::wstring data(bytes.size()/sizeof(wchar_t),L'\0');
    std::memcpy(data.data(),bytes.data(),bytes.size());
    size_t pos=0;
    auto take=[&](wchar_t separator,std::wstring& value) {
        auto end=data.find(separator,pos);
        if (end==std::wstring::npos) return false;
        value=data.substr(pos,end-pos);
        pos=end+1;
        return true;
    };
    std::wstring token;
    SchoolList parsed;
    size_t count=0;
    if (!take(L'\t',token) || token!=L"\ufeffSRunProfiles1" ||
        !take(L'\t',token) || !SmallIndex(token,count) || count==0 || count>64 ||
        !take(L'\n',token) || !SmallIndex(token,parsed.active) || parsed.active>=count) return false;
    for (size_t i=0; i<count; ++i) {
        std::wstring name,url,error;
        SchoolProfile p;
        if (!take(L'\t',name) || !take(L'\n',url) || !MakeSchool(name,url,p,error) ||
            p.name!=name || p.url!=url || !Unique(parsed.schools,p)) return false;
        parsed.schools.push_back(std::move(p));
    }
    if (pos!=data.size()) return false;
    list=std::move(parsed);
    return true;
}

bool SaveSchools(const SchoolList& list) {
    if (list.schools.empty() || list.schools.size()>64 || list.active>=list.schools.size()) return false;
    std::wstring data=L"\ufeffSRunProfiles1\t" + std::to_wstring(list.schools.size()) + L"\t" + std::to_wstring(list.active) + L"\n";
    std::vector<SchoolProfile> checked;
    for (const auto& p : list.schools) {
        if (!MatchesCanonical(p) || !Unique(checked,p)) return false;
        data+=p.name + L"\t" + p.url + L"\n";
        checked.push_back(p);
    }
    return AtomicWrite(L"schools.dat",std::string(reinterpret_cast<const char*>(data.data()),data.size()*sizeof(wchar_t)));
}

std::wstring SchoolFile(const SchoolProfile& p, const wchar_t* filename) {
    if (!filename || !MatchesCanonical(p)) return {};
    const std::wstring leaf(filename);
    if (leaf.empty() || leaf.size()>64 || leaf.front()==L'.' || leaf.back()==L'.' ||
        leaf.find(L"..")!=std::wstring::npos || leaf.find_first_not_of(L"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-")!=std::wstring::npos) return {};
    return DataFile((L"school-"+p.key+L"-"+leaf).c_str());
}

Settings LoadSettings() {
    std::vector<BYTE> bytes;
    if (!ReadBytes(DataFile(L"quiet-hours.txt"), 64, bytes)) return defaults;
    bytes.push_back(0);
    Settings value{};
    char extra;
    if (std::sscanf(reinterpret_cast<const char*>(bytes.data()), "%4d %4d %c", &value.startMinute, &value.endMinute, &extra) != 2 ||
        value.startMinute < 0 || value.startMinute >= 1440 || value.endMinute < 0 || value.endMinute >= 1440) return defaults;
    return value;
}

bool SaveSettings(const Settings& value) {
    if (value.startMinute < 0 || value.startMinute >= 1440 || value.endMinute < 0 || value.endMinute >= 1440) return false;
    return AtomicWrite(L"quiet-hours.txt", std::to_string(value.startMinute) + " " + std::to_string(value.endMinute) + "\r\n");
}

bool IsQuietNow() {
    SYSTEMTIME now;
    GetLocalTime(&now);
    const int minutes = now.wHour * 60 + now.wMinute;
    const auto range = LoadSettings();
    if (range.startMinute > range.endMinute) return minutes >= range.startMinute || minutes < range.endMinute;
    return minutes >= range.startMinute && minutes < range.endMinute;
}

bool ReadAccountName(const SchoolProfile& school, std::wstring& username) {
    bool hasPassword = false;
    return ReadAccountSettings(school,username,hasPassword);
}

bool ReadAccountSettings(const SchoolProfile& school,std::wstring& username,bool& hasPassword) {
    username.clear();
    std::wstring encrypted;
    bool ok = AccountFields(SchoolFile(school,L"account.xml"),username,encrypted);
    hasPassword = ok && !encrypted.empty();
    return ok;
}

bool LoadAccount(const SchoolProfile& school, std::wstring& username, std::wstring& password) {
    username.clear();
    if (!password.empty()) SecureZeroMemory(password.data(), password.size() * sizeof(wchar_t));
    password.clear();
    std::wstring name, encrypted;
    if (!AccountFields(SchoolFile(school,L"account.xml"),name,encrypted) || encrypted.empty() || !Decrypt(encrypted,password)) return false;
    username.swap(name);
    return true;
}

namespace {
bool StoreAccount(const SchoolProfile& school,const std::wstring& accountPath,
                  const std::wstring& username,const std::string& encrypted) {
    std::string xml = "<?xml version=\"1.0\" encoding=\"utf-8\"?>\r\n"
        "<Objs Version=\"1.1.0.1\" xmlns=\"http://schemas.microsoft.com/powershell/2004/04\"><Obj RefId=\"0\">";
    if (!encrypted.empty())
        xml += "<TN RefId=\"0\"><T>System.Management.Automation.PSCredential</T><T>System.Object</T></TN>"
               "<ToString>System.Management.Automation.PSCredential</ToString>";
    xml += "<Props><S N=\"UserName\">" + EncodeCliText(username) + "</S>";
    if (encrypted.empty()) xml += "<B N=\"RememberPassword\">false</B>";
    else xml += "<SS N=\"Password\">" + encrypted + "</SS>";
    xml += "</Props></Obj></Objs>\r\n";
    if (!AtomicWriteAt(accountPath,xml)) return false;
    DeleteFileW(SchoolFile(school,L"login-pause.txt").c_str());
    return true;
}
}

bool SaveAccountNameOnly(const SchoolProfile& school,const std::wstring& username) {
    if (username.size()>4096 || username.find(L'\0')!=std::wstring::npos) return false;
    return StoreAccount(school,SchoolFile(school,L"account.xml"),username,{});
}

bool SaveAccount(const SchoolProfile& school, const std::wstring& username, const std::wstring& newPassword) {
    if (username.empty() || username.size() > 4096 || username.find(L'\0') != std::wstring::npos || newPassword.size() > 8192) return false;
    const auto accountPath=SchoolFile(school,L"account.xml");
    if (accountPath.empty()) return false;
    std::string encrypted;
    if (newPassword.empty()) {
        std::wstring oldName, oldCipher;
        if (!AccountFields(accountPath,oldName,oldCipher) || oldCipher.empty()) return false;
        encrypted.reserve(oldCipher.size());
        for (wchar_t digit : oldCipher) encrypted += static_cast<char>(digit); // Validated ASCII hex.
    } else {
        DATA_BLOB in{static_cast<DWORD>(newPassword.size() * sizeof(wchar_t)), reinterpret_cast<BYTE*>(const_cast<wchar_t*>(newPassword.data()))};
        DATA_BLOB out{};
        if (!CryptProtectData(&in, nullptr, nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &out)) return false;
        encrypted.reserve(out.cbData * 2);
        for (DWORD i = 0; i < out.cbData; ++i) {
            encrypted += hex[out.pbData[i] >> 4]; encrypted += hex[out.pbData[i] & 15];
        }
        LocalFree(out.pbData);
    }
    return StoreAccount(school,accountPath,username,encrypted);
}

bool GetStartup() {
    std::vector<wchar_t> command(32768);
    DWORD bytes = static_cast<DWORD>(command.size() * sizeof(wchar_t));
    if (RegGetValueW(HKEY_CURRENT_USER, runKey, valueName, RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY,
                     nullptr, command.data(), &bytes) != ERROR_SUCCESS) return false;
    auto expected = ModuleCommand();
    bool disabled = false;
    return !expected.empty() && _wcsicmp(expected.c_str(), command.data()) == 0 &&
           ReadApproval(disabled) == ERROR_SUCCESS && !disabled;
}

bool SetStartup(bool enabled) {
    if (!enabled) return RemoveValue(runKey);
    auto command = ModuleCommand();
    if (command.empty()) return false;
    HKEY key{};
    if (RegCreateKeyExW(HKEY_CURRENT_USER, runKey, 0, nullptr, 0, KEY_SET_VALUE | KEY_WOW64_64KEY, nullptr, &key, nullptr) != ERROR_SUCCESS) return false;
    LONG rc = RegSetValueExW(key, valueName, 0, REG_SZ, reinterpret_cast<const BYTE*>(command.c_str()),
                             static_cast<DWORD>((command.size() + 1) * sizeof(wchar_t)));
    RegCloseKey(key);
    bool disabled = false;
    return rc == ERROR_SUCCESS && ReadApproval(disabled) == ERROR_SUCCESS && (!disabled || RemoveValue(approvalKey)) && GetStartup();
}

void LogLine(const wchar_t* name, const std::wstring& text) {
    if (!EnsureDirectory() || text.size() > 65536) return;
    SYSTEMTIME now;
    GetLocalTime(&now);
    char timestamp[32];
    std::snprintf(timestamp, sizeof(timestamp), "[%04u-%02u-%02u %02u:%02u:%02u] ",
                  now.wYear, now.wMonth, now.wDay, now.wHour, now.wMinute, now.wSecond);
    std::string line(timestamp);
    if (!text.empty()) {
        int count = WideCharToMultiByte(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), nullptr, 0, nullptr, nullptr);
        if (!count) return;
        auto offset = line.size();
        line.resize(offset + count);
        WideCharToMultiByte(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), &line[offset], count, nullptr, nullptr);
    }
    line += "\r\n";
    const auto path = DataFile(name);
    static SRWLOCK lock = SRWLOCK_INIT;
    AcquireSRWLockExclusive(&lock);
    WIN32_FILE_ATTRIBUTE_DATA info{};
    if (GetFileAttributesExW(path.c_str(), GetFileExInfoStandard, &info) &&
        (info.nFileSizeHigh != 0 || info.nFileSizeLow >= 131072))
        MoveFileExW(path.c_str(), (path + L".1").c_str(), MOVEFILE_REPLACE_EXISTING);
    HANDLE file = CreateFileW(path.c_str(), FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                              nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file != INVALID_HANDLE_VALUE) {
        DWORD written;
        WriteFile(file, line.data(), static_cast<DWORD>(line.size()), &written, nullptr);
        CloseHandle(file);
    }
    ReleaseSRWLockExclusive(&lock);
}
