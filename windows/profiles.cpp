#include <winsock2.h>
#include "app.h"
#include <bcrypt.h>
#include <ws2tcpip.h>
#include <algorithm>
#include <vector>

#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "normaliz.lib")

namespace {
bool Alpha(wchar_t c) { return (c >= L'A' && c <= L'Z') || (c >= L'a' && c <= L'z'); }
bool Numeric(wchar_t c) { return c >= L'0' && c <= L'9'; }
bool Unreserved(wchar_t c) { return Alpha(c) || Numeric(c) || c == L'_' || c == L'-' || c == L'.' || c == L'~'; }
std::wstring Lower(std::wstring text) {
    for (auto& c : text) if (c >= L'A' && c <= L'Z') c += L'a' - L'A';
    return text;
}
std::wstring Trim(const std::wstring& value) {
    auto b = value.find_first_not_of(L" \t\r\n"), e = value.find_last_not_of(L" \t\r\n");
    return b == std::wstring::npos ? L"" : value.substr(b, e-b+1);
}
bool Digits(const std::wstring& text) {
    return !text.empty() && std::all_of(text.begin(), text.end(), Numeric);
}

bool CanonicalAuthority(std::wstring source, bool tls, std::wstring& authority) {
    if (source.empty() || source.find_first_of(L"@%\\") != std::wstring::npos) return false;
    std::wstring host;
    size_t end;
    if (source.front() == L'[') {
        size_t close = source.find(L']');
        if (close == std::wstring::npos) return false;
        IN6_ADDR addr{};
        wchar_t buffer[INET6_ADDRSTRLEN];
        if (InetPtonW(AF_INET6, source.substr(1, close-1).c_str(), &addr) != 1 ||
            !InetNtopW(AF_INET6, &addr, buffer, INET6_ADDRSTRLEN)) return false;
        host = L"[" + Lower(buffer) + L"]";
        end = close+1;
    } else {
        end = source.find(L':');
        if (end == std::wstring::npos) end = source.size();
        auto dns = source.substr(0,end);
        if (dns.empty()) return false;
        wchar_t ascii[256];
        int n = IdnToAscii(IDN_USE_STD3_ASCII_RULES, dns.data(), static_cast<int>(dns.size()), ascii, 256);
        if (n <= 0 || n > 254) return false;
        host = Lower(std::wstring(ascii,n));
        size_t label = 0;
        while (label < host.size()) {
            size_t dot = host.find(L'.',label);
            if (dot == std::wstring::npos) dot = host.size();
            if (dot == label || dot-label > 63 || host[label] == L'-' || host[dot-1] == L'-') return false;
            for (size_t i=label; i<dot; ++i) if (!Alpha(host[i]) && !Numeric(host[i]) && host[i] != L'-') return false;
            label = dot+1;
        }
    }
    authority = host;
    if (end == source.size()) return true;
    if (source[end] != L':') return false;
    auto port = source.substr(end+1);
    if (port.size() > 5 || !Digits(port)) return false;
    unsigned long p = wcstoul(port.c_str(), nullptr, 10);
    if (p == 0 || p > 65535) return false;
    if (p != (tls ? 443u : 80u)) authority += L":" + std::to_wstring(p);
    return true;
}

// Keep plain page paths. Decode unreserved escapes once; encoded separators and
// dot segments could otherwise target a different handler than the path shown.
bool PagePath(const std::wstring& raw, std::wstring& path) {
    for (size_t i=0; i<raw.size(); ++i) {
        wchar_t c = raw[i];
        if (c == L'%') {
            if (i+2 >= raw.size() || !iswxdigit(raw[i+1]) || !iswxdigit(raw[i+2])) return false;
            c = static_cast<wchar_t>(wcstoul(raw.substr(i+1,2).c_str(), nullptr, 16));
            if (!Unreserved(c)) return false;
            i += 2;
        }
        if (c != L'/' && !Unreserved(c)) return false;
        path += c;
    }
    if (path.empty() || path == L"/" || path == L"/srun_portal_success" || path == L"/srun_portal_success/")
        path = L"/srun_portal_pc";
    if (path.find(L"//") != std::wstring::npos) return false;
    for (size_t start=1; start<path.size();) {
        size_t end = path.find(L'/',start);
        if (end == std::wstring::npos) end = path.size();
        auto segment = Lower(path.substr(start,end-start));
        if (segment == L".." || segment == L"." || segment == L"cgi-bin") return false;
        segment.erase(std::remove_if(segment.begin(),segment.end(),[](wchar_t c){return c==L'-'||c==L'_'||c==L'.';}),segment.end());
        if (segment.find(L"logout") != std::wstring::npos || segment.find(L"logoff") != std::wstring::npos ||
            segment.find(L"signout") != std::wstring::npos) return false;
        start = end+1;
    }
    return true;
}

std::wstring ProfileKey(const std::wstring& scope) {
    int size = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, scope.data(), static_cast<int>(scope.size()), nullptr, 0, nullptr, nullptr);
    if (!size) return {};
    std::vector<BYTE> bytes(size);
    if (!WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, scope.data(), static_cast<int>(scope.size()),
                             reinterpret_cast<char*>(bytes.data()), size, nullptr, nullptr)) return {};
    BYTE digest[32];
    BCRYPT_ALG_HANDLE alg{};
    if (BCryptOpenAlgorithmProvider(&alg,BCRYPT_SHA256_ALGORITHM,nullptr,0) < 0) return {};
    NTSTATUS st = BCryptHash(alg,nullptr,0,bytes.data(),static_cast<ULONG>(bytes.size()),digest,sizeof(digest));
    BCryptCloseAlgorithmProvider(alg,0);
    if (st < 0) return {};
    constexpr wchar_t digits[] = L"0123456789abcdef";
    std::wstring key;
    for (BYTE b : digest) { key += digits[b >> 4]; key += digits[b & 15]; }
    return key;
}
}

bool MakeSchool(const std::wstring& display, const std::wstring& enteredUrl, SchoolProfile& out, std::wstring& error) {
    SchoolProfile p{};
    p.name = Trim(display);
    auto url = Trim(enteredUrl);
    error = L"请输入学校名称和完整的 HTTP 或 HTTPS 校园网登录地址。";
    if (p.name.empty() || p.name.size() > 64 || url.size() > 4096 ||
        std::any_of(p.name.begin(),p.name.end(),[](wchar_t c){return c<32 || c==127;}) ||
        url.find_first_of(L"#\\") != std::wstring::npos ||
        std::any_of(url.begin(),url.end(),[](wchar_t c){return c<=32 || c==127;})) return false;
    auto colon = url.find(L"://");
    if (colon == std::wstring::npos) return false;
    auto scheme = Lower(url.substr(0,colon));
    if (scheme != L"http" && scheme != L"https") return false;
    auto first = colon+3, slash = url.find_first_of(L"/?",first);
    std::wstring authority;
    if (!CanonicalAuthority(url.substr(first,slash==std::wstring::npos ? slash : slash-first),scheme==L"https",authority)) return false;
    p.origin = scheme + L"://" + authority;
    auto query = url.find(L'?', first);
    auto rawPath = slash==std::wstring::npos ? L"" : url.substr(slash,query==std::wstring::npos ? query : query-slash);
    error = L"请提供校园网登录页面，地址中不能含注销操作或不明确的路径。";
    if (!PagePath(rawPath,p.path)) return false;
    std::wstring theme;
    error = L"请使用登录页地址，检查 ac_id、theme 是否有效，并移除登录动作或令牌参数。";
    if (query != std::wstring::npos && query+1 < url.size()) {
        std::vector<std::wstring> seen;
        for (size_t pos=query+1;;) {
            auto end = url.find(L'&',pos);
            auto item = url.substr(pos,end==std::wstring::npos ? end : end-pos);
            auto eq = item.find(L'=');
            if (eq==std::wstring::npos) return false;
            auto key = item.substr(0,eq), value = item.substr(eq+1);
            if (std::find(seen.begin(),seen.end(),key)!=seen.end()) return false;
            seen.push_back(key);
            if (key==L"ac_id" && p.acId.empty() && Digits(value) && value.size() <= 10) {
                auto nz = value.find_first_not_of(L'0');
                p.acId = nz==std::wstring::npos ? L"0" : value.substr(nz);
            } else if (key==L"theme" && theme.empty() && !value.empty() && value.size()<=64 &&
                std::all_of(value.begin(),value.end(),[](wchar_t c){return Alpha(c)||Numeric(c)||c==L'_'||c==L'-';})) theme=value;
            else if (key!=L"wlanuserip" && key!=L"wlanacip" && key!=L"user_ip" && key!=L"nas_ip" &&
                     key!=L"wlanusermac" && key!=L"client_ip") return false;
            if (end==std::wstring::npos) break;
            pos=end+1;
        }
    }
    p.url = p.origin + p.path;
    if (!p.acId.empty()) p.url += L"?ac_id=" + p.acId;
    if (!theme.empty()) p.url += (p.acId.empty()?L"?theme=":L"&theme=") + theme;
    p.key = ProfileKey(p.name + L"\n" + p.origin + L"\n" + p.path + L"\n" + p.acId);
    if (p.key.empty()) { error=L"无法生成学校配置标识。"; return false; }
    out = std::move(p);
    error.clear();
    return true;
}
