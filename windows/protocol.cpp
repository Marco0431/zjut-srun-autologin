#include "protocol.h"
#include <windows.h>
#include <bcrypt.h>
#include <cstdint>
#include <stdexcept>
namespace srun {
using std::string;
using std::wstring;
string Utf8(const wstring& text) {
    if (text.empty()) return {};
    int n = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text.data(), (int)text.size(), nullptr, 0, nullptr, nullptr);
    if (n <= 0) throw std::runtime_error("invalid unicode");
    string result(n, 0);
    WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text.data(), (int)text.size(), &result[0], n, nullptr, nullptr);
    return result;
}

wstring Wide(const string& text) {
    if (text.empty()) return {};
    int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), (int)text.size(), nullptr, 0);
    if (n <= 0) throw std::runtime_error("invalid utf8");
    wstring result(n, 0);
    MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), (int)text.size(), &result[0], n);
    return result;
}

string EncodeForm(const Fields& fields) {
    static const char digits[] = "0123456789ABCDEF";
    string out;
    for (const auto& field : fields) {
        if (!out.empty()) out += '&';
        out += field.first + '=';
        for (unsigned char c : field.second) {
            if ((c>='a'&&c<='z')||(c>='A'&&c<='Z')||(c>='0'&&c<='9')||c=='-'||c=='_'||c=='.'||c=='~') out += char(c);
            else { out += '%'; out += digits[c >> 4]; out += digits[c & 15]; }
        }
    }
    return out;
}

namespace {
string Digest(LPCWSTR algorithm,const string& message,const string* key=nullptr) {
    BCRYPT_ALG_HANDLE provider=nullptr;
    if (BCryptOpenAlgorithmProvider(&provider,algorithm,nullptr,key?BCRYPT_ALG_HANDLE_HMAC_FLAG:0)<0)
        throw std::runtime_error("hash provider");
    struct Close { BCRYPT_ALG_HANDLE h; ~Close(){BCryptCloseAlgorithmProvider(h,0);} } guard{provider};
    DWORD n=0,used=0;
    if (BCryptGetProperty(provider,BCRYPT_HASH_LENGTH,(PUCHAR)&n,sizeof n,&used,0)<0 || n==0 || n>64)
        throw std::runtime_error("digest length");
    BCRYPT_HASH_HANDLE h=nullptr;
    if (BCryptCreateHash(provider,&h,nullptr,0,key?(PUCHAR)key->data():nullptr,key?(ULONG)key->size():0,0)<0)
        throw std::runtime_error("hash create");
    struct Clean { BCRYPT_HASH_HANDLE h; ~Clean(){BCryptDestroyHash(h);} } clean{h};
    unsigned char bytes[64];
    if (BCryptHashData(h,(PUCHAR)message.data(),(ULONG)message.size(),0)<0 || BCryptFinishHash(h,bytes,n,0)<0)
        throw std::runtime_error("hash finish");
    static const char hex[]="0123456789abcdef";
    string out;
    for (DWORD i=0;i<n;++i) {out+=hex[bytes[i]>>4];out+=hex[bytes[i]&15];}
    return out;
}

// Match JS charCodeAt and 32-bit shifts, including non-ASCII UTF-16 code units.
std::vector<uint32_t> Words(const wstring& text) {
    std::vector<uint32_t> words((text.size()+3)/4,0);
    for (size_t i=0;i<text.size();++i) words[i/4]|=uint32_t(text[i])<<((i%4)*8);
    return words;
}
string EncodedInfo(const string& info,const string& token) {
    const wstring units=Wide(info);
    auto words=Words(units);
    words.push_back((uint32_t)units.size());
    auto key=Words(Wide(token));
    key.resize(4);
    uint32_t z=words.back(),sum=0;
    for (size_t round=0;round<6+52/words.size();++round) {
        sum+=0x9e3779b9u;
        for (size_t p=0;p<words.size();++p) {
            uint32_t y=words[(p+1)%words.size()];
            uint32_t m=(z>>5)^(y<<2);
            m+=((y>>3)^(z<<4)^(sum^y));
            m+=key[(p&3)^((sum>>2)&3)]^z;
            z=(words[p]+=m);
        }
    }
    static const char alphabet[]="LVoJPiCN2R8G90yg+hmFHuacZ1OWMnrsSTXkYpUq/3dlbfKwv6xztjI7DeBE45QA";
    string out="{SRBX1}";
    uint32_t accumulator=0; int bits=0;
    for (auto w:words) for (int i=0;i<4;++i) {
        accumulator=(accumulator<<8)|((w>>(8*i))&255);
        bits+=8;
        while (bits>=6) {bits-=6; out+=alphabet[(accumulator>>bits)&63];}
    }
    if (bits) out+=alphabet[(accumulator<<(6-bits))&63];
    while ((out.size()-7)%4!=0) out+='=';
    return out;
}

}
Fields LoginFields(const string& user,const string& password,const string& token,const string& ac,
                   const nlohmann::json& wireAc,const string& ip,const string& nas) {
    nlohmann::ordered_json info={{"username",user},{"password",password},{"ip",ip},{"acid",wireAc},{"enc_ver","srun_bx1"}};
    string encrypted=EncodedInfo(info.dump(),token);
    string hmd5=Digest(BCRYPT_MD5_ALGORITHM,password,&token);
    string check=Digest(BCRYPT_SHA1_ALGORITHM,token+user+token+hmd5+token+ac+token+ip+token+"200"+token+"1"+token+encrypted);
    Fields fields={{"action","login"},{"username",user},{"password","{MD5}"+hmd5},{"os","Windows 10"},
        {"name","Windows"},{"nas_ip",nas},{"double_stack","0"},{"chksum",check},{"info",encrypted},
        {"ac_id",ac},{"ip",ip},{"n","200"},{"type","1"},{"captchaVal",""}};
    return fields;
}
}
