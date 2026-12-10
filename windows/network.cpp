#include "app.h"
#include <winhttp.h>
#include "protocol.h"
#include <tuple>
#include <nlohmann/json.hpp>
#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <map>
#include <stdexcept>
#include <utility>
#include <vector>

namespace {
using std::string;
using std::wstring;
using json = nlohmann::json;
using srun::Fields;
using srun::Utf8;
using srun::Wide;
using srun::EncodeForm;

struct Endpoint { wstring host; INTERNET_PORT port; bool tls; };
bool ParseOrigin(const wstring& origin,Endpoint& endpoint) {
    URL_COMPONENTS u{}; u.dwStructSize=sizeof u;
    u.dwSchemeLength=u.dwHostNameLength=u.dwUserNameLength=u.dwPasswordLength=u.dwUrlPathLength=u.dwExtraInfoLength=(DWORD)-1;
    if (!WinHttpCrackUrl(origin.c_str(),0,0,&u) || !u.dwHostNameLength || u.dwUserNameLength || u.dwPasswordLength ||
        u.dwExtraInfoLength || u.dwUrlPathLength || (u.nScheme!=INTERNET_SCHEME_HTTP && u.nScheme!=INTERNET_SCHEME_HTTPS)) return false;
    endpoint={wstring(u.lpszHostName,u.dwHostNameLength),u.nPort,u.nScheme==INTERNET_SCHEME_HTTPS};
    return true;
}
struct HttpHandle {
    HINTERNET h;
    explicit HttpHandle(HINTERNET value) : h(value) {}
    ~HttpHandle() { if (h) WinHttpCloseHandle(h); }
    HttpHandle(const HttpHandle&) = delete;
};
struct Response { DWORD code = 0; string body; };
struct SchoolChanged {};
struct AccountChanged {};
struct QuietHours {};
string Stamp(const wstring& path);
class Client {
    HttpHandle session;
    std::map<std::tuple<wstring,INTERNET_PORT,bool>,HttpHandle> connections;
    SchoolProfile selected;
    wstring accountPath;
    string accountRevision;
    void VerifySelected() const {
        SchoolList list;
        if(!LoadSchools(list)||list.active>=list.schools.size()) throw SchoolChanged{};
        const auto& active=list.schools[list.active];
        if(active.key!=selected.key || active.origin!=selected.origin || active.url!=selected.url || active.acId!=selected.acId)
            throw SchoolChanged{};
        if(accountRevision.empty() || Stamp(accountPath)!=accountRevision)throw AccountChanged{};
    }
public:
    Endpoint campus {};
    Endpoint miui {L"connect.rom.miui.com",443,true};
    Endpoint microsoft {L"www.msftconnecttest.com",80,false};
    Client(const SchoolProfile& school,const wstring& account,const string& revision) : session(WinHttpOpen(L"SRunCampusLogin/2.3", WINHTTP_ACCESS_TYPE_NO_PROXY,
                                   WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0)),selected(school),accountPath(account),accountRevision(revision) {
        if (!ParseOrigin(school.origin,campus) || school.url.compare(0,school.origin.size()+1,school.origin+L"/")!=0 ||
            school.path.empty() || school.path[0]!=L'/' || school.path.compare(0,2,L"//")==0) throw std::runtime_error("invalid portal");
#ifdef CAMPUS_NETWORK_TEST
        if (campus.host!=L"127.0.0.1") throw std::runtime_error("loopback fixture required");
        miui=microsoft=campus;
#endif
        if (!session.h || !WinHttpSetTimeouts(session.h,3000,3200,3200,3500)) throw std::runtime_error("winhttp");
    }
    Response Fetch(const Endpoint& site,const string& uri,size_t limit = 262144) {
        auto key=std::make_tuple(site.host,site.port,site.tls);
        auto found=connections.find(key);
        if (found==connections.end()) {
            HINTERNET handle=WinHttpConnect(session.h,site.host.c_str(),site.port,0);
            if (!handle) return {};
            found=connections.try_emplace(std::move(key),handle).first;
        }
        const auto& connection=found->second;
        DWORD flags=WINHTTP_FLAG_ESCAPE_DISABLE|WINHTTP_FLAG_REFRESH|(site.tls?WINHTTP_FLAG_SECURE:0);
        HttpHandle req(WinHttpOpenRequest(connection.h,L"GET",Wide(uri).c_str(),nullptr,
                                           WINHTTP_NO_REFERER,WINHTTP_DEFAULT_ACCEPT_TYPES,flags));
        if (!req.h) return {};
        DWORD disabled=WINHTTP_DISABLE_REDIRECTS|WINHTTP_DISABLE_COOKIES|WINHTTP_DISABLE_AUTHENTICATION;
        DWORD noRedirect=WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
        if (!WinHttpSetOption(req.h,WINHTTP_OPTION_DISABLE_FEATURE,&disabled,sizeof disabled) ||
            !WinHttpSetOption(req.h,WINHTTP_OPTION_REDIRECT_POLICY,&noRedirect,sizeof noRedirect)) return {};
        LPCWSTR headers=L"Cache-Control: no-cache";
        if (uri.find("username=")!=string::npos || uri.find("user_name=")!=string::npos) {
            VerifySelected();
            if (IsQuietNow()) throw QuietHours{};
        }
        if (!WinHttpSendRequest(req.h,headers,(DWORD)-1,WINHTTP_NO_REQUEST_DATA,0,0,0) || !WinHttpReceiveResponse(req.h,nullptr)) return {};
        Response out; DWORD len=sizeof(out.code);
        if (!WinHttpQueryHeaders(req.h,WINHTTP_QUERY_STATUS_CODE|WINHTTP_QUERY_FLAG_NUMBER,WINHTTP_HEADER_NAME_BY_INDEX,
                                 &out.code,&len,WINHTTP_NO_HEADER_INDEX)) return {};
        if (out.code!=200 && out.code!=204) return out;
        char buffer[4096]; DWORD n=0;
        ULONGLONG deadline=GetTickCount64()+4000;
        do {
            if (GetTickCount64()>deadline || !WinHttpReadData(req.h,buffer,sizeof buffer,&n) || out.body.size()+n>limit) return {};
            out.body.append(buffer,n);
        } while (n!=0);
        return out;
    }
    json Get(const string& path,Fields fields,bool jsonp=false,DWORD* status=nullptr) {
        if (jsonp) fields.emplace_back("callback","campusStatus");
        static unsigned counter=0;
        fields.emplace_back("_",std::to_string(GetTickCount64())+std::to_string(++counter));
        Response response=Fetch(campus,path+"?"+EncodeForm(fields));
        if(status) *status=response.code;
        if (response.code!=200) return nullptr;
        string& body=response.body;
        if (jsonp) {
            const string prefix="campusStatus(";
            while (!body.empty() && (std::isspace((unsigned char)body.back()) || body.back()==';')) body.pop_back();
            if (body.compare(0,prefix.size(),prefix) || body.back()!=')') return nullptr;
            body=body.substr(prefix.size(),body.size()-prefix.size()-1);
        }
        return json::parse(body,nullptr,false);
    }
};

string Field(const json& obj,const char* key) {
    const auto it=obj.find(key);
    return it!=obj.end() && it->is_string() ? it->get<string>() : string();
}
bool Ok(const json& obj) { return obj.is_object() && obj.contains("code") && obj["code"]==0 && obj.contains("data"); }
wstring Gate(Client& c) {
    if (IsQuietNow()) return L"QuietHours";
    const string error=Field(c.Get("/cgi-bin/rad_user_info",{},true),"error");
    if (IsQuietNow()) return L"QuietHours";
    if (error=="ok") return L"AlreadyOnline";
    if (error=="not_online_error") return {};
    return L"PortalStatusUnknown";
}

struct Page {
    string ip,nas,ac;
    json wireAc;
    bool agreement=false,classic=false,requiredCaptcha=false,protocolControl=false,extraRequired=false;
};
string Lower(string value) {
    for(char& c:value) if(c>='A'&&c<='Z')c+=('a'-'A');
    return value;
}
bool LoginControls(const string& html,Page& page) {
    int user=0,pass=0,button=0;
    for (size_t pos=0; (pos=html.find('<',pos))!=string::npos;) {
        if (html.compare(pos,4,"<!--")==0) {
            size_t end=html.find("-->",pos+4);
            if(end==string::npos) return false;
            pos=end+3;continue;
        }
        size_t start=++pos;
        while(pos<html.size() && std::isalnum((unsigned char)html[pos])) ++pos;
        string element=Lower(html.substr(start,pos-start));
        if (element!="button" && element!="input" && element!="a") continue;
        string id,attrName,type;
        bool required=false;
        while(pos<html.size() && html[pos]!='>') {
            if (std::isspace((unsigned char)html[pos])||html[pos]=='/') {++pos;continue;}
            start=pos;
            while(pos<html.size() && !std::isspace((unsigned char)html[pos]) &&
                  html[pos]!='=' && html[pos]!='>' && html[pos]!='/') ++pos;
            string name=Lower(html.substr(start,pos-start));
            if(name=="required")required=true;
            while(pos<html.size() && std::isspace((unsigned char)html[pos])) ++pos;
            if (pos==html.size()||html[pos]!='=') continue;
            ++pos;while(pos<html.size() && std::isspace((unsigned char)html[pos])) ++pos;
            if(pos==html.size())return false;
            char quote=html[pos];string value;
            if(quote=='"'||quote=='\'') {
                start=++pos;pos=html.find(quote,pos);
                if(pos==string::npos) return false;
                value=html.substr(start,pos-start);++pos;
            } else {
                start=pos;while(pos<html.size()&&!std::isspace((unsigned char)html[pos])&&html[pos]!='>')++pos;
                value=html.substr(start,pos-start);
            }
            if(name=="id")id=Lower(value);
            else if(name=="type")type=Lower(value);
            else if(name=="name")attrName=Lower(value);
        }
        if (id=="logout" || id=="logout-account") return false;
        if (id=="protocol" || attrName=="protocol") page.protocolControl=true;
        if ((id=="captcha"||attrName=="captcha"||id=="captcha-code") && required) page.requiredCaptcha=true;
        if (required && element=="input" && type!="hidden" && type!="submit" && type!="button" &&
            id!="username" && attrName!="username" && id!="password" && attrName!="password" &&
            id!="protocol" && attrName!="protocol" && id!="captcha" && attrName!="captcha" && id!="captcha-code")
            page.extraRequired=true;
        if (id=="username"||attrName=="username") {if(element!="input"||(type!=""&&type!="text"&&type!="email"))return false; ++user;}
        if (id=="password"||attrName=="password") {if(element!="input"||type!="password")return false; ++pass;}
        if (id=="login-account"||id=="login"||id=="login-btn"||id=="login-button") {
            if (element=="input" && type!="submit" && type!="button") return false;
            if (element=="button" && type!="" && type!="submit" && type!="button") return false;
            if (id!="login-account")page.classic=true;
            ++button;
        }
    }
    return user==1 && pass==1 && button==1;
}

// Parse only literal configuration fields. Unknown expressions (e.g. lang || fallback)
// are kept as opaque text, including expressions inside arrays or nested objects.
using Properties=std::map<string,string>;
bool IdentifierChar(char c) {return std::isalnum((unsigned char)c)||c=='_'||c=='$';}
void Space(const string& s,size_t& i) {while(i<s.size() && std::isspace((unsigned char)s[i])) ++i;}
bool Object(const string& s,size_t i,Properties& result) {
    if(i>=s.size() || s[i++]!='{')return false;
    while(i<s.size()) {
        Space(s,i);
        if(i>=s.size())return false;
        if(s[i]=='}')return true;
        char quote=(s[i]=='"'||s[i]=='\'')?s[i++]:0;
        size_t first=i;
        while(i<s.size() && (quote?s[i]!=quote:IdentifierChar(s[i]))) ++i;
        string key=s.substr(first,i-first);
        if(key.empty()||i==s.size())return false;
        if(quote)++i;
        Space(s,i);
        if(i==s.size()||s[i++]!=':')return false;
        Space(s,i);
        first=i;
        unsigned depth=0;quote=0;
        for(;i<s.size();++i) {
            char c=s[i];
            if(quote) {if(c=='\\' && i+1<s.size())++i;else if(c==quote)quote=0;continue;}
            if(c=='"'||c=='\''){quote=c;continue;}
            if(!depth && (c==','||c=='}'))break;
            if(c=='['||c=='{'||c=='(')++depth;
            if(c==']'||c=='}'||c==')'){if(!depth)return false;--depth;}
        }
        if(i==s.size()||i==first)return false;
        size_t last=i;
        while(last>first && std::isspace((unsigned char)s[last-1]))--last;
        if(!result.emplace(key,s.substr(first,last-first)).second)return false;
        if(s[i]=='}')return true;
        ++i;
    }
    return false;
}
bool ConfigObject(const string& html,Properties& config) {
    for(size_t i=0;(i=html.find("CONFIG",i))!=string::npos;) {
        size_t token=i;i+=6;
        if(token && IdentifierChar(html[token-1]))continue;
        Space(html,i);if(i==html.size()||html[i]!='=')continue;
        ++i;Space(html,i);
        if(i==html.size()||html[i]!='{')continue;
        return Object(html,i,config);
    }
    return false;
}
bool Literal(const string& raw,string& out) {
    if(raw.size()>=2 && raw.front()=='\'' && raw.back()=='\'' &&
       raw.find_first_of("\\'\r\n",1)==raw.size()-1){out=raw.substr(1,raw.size()-2);return true;}
    json value=json::parse(raw,nullptr,false);
    if(value.is_string()){out=value.get<string>();return true;}
    if(value.is_number_integer()){out=value.dump();return true;}
    return false;
}
bool TextField(const Properties& fields,std::initializer_list<const char*> names,string& out) {
    for(auto name:names) {
        auto it=fields.find(name);if(it!=fields.end())return Literal(it->second,out);
    }
    out.clear();return true;
}
bool Flag(const Properties& fields,const char* key,bool& out) {
    auto f=fields.find(key);
    if(f==fields.end())return true;
    if(f->second=="false" || f->second=="0"){out=false;return true;}
    if(f->second=="true" || f->second=="1"){out=true;return true;}
    return false;
}
bool SameEndpoint(const string& auth,const Endpoint& campus) {
    if(auth.empty())return true;
    wstring raw=Wide(auth);if(raw.back()==L'/')raw.pop_back();
    if(raw.find(L"://")==wstring::npos)raw=(campus.tls?L"https://":L"http://")+raw;
    Endpoint parsed{};
    return ParseOrigin(raw,parsed) && parsed.tls==campus.tls && parsed.port==campus.port &&
        _wcsicmp(parsed.host.c_str(),campus.host.c_str())==0;
}
bool IPv4(const string& ip) {
    int parts=0;size_t i=0;
    while(i<ip.size()) {
        unsigned n=0;size_t start=i;
        while(i<ip.size() && ip[i]>='0' && ip[i]<='9'){n=n*10+unsigned(ip[i++]-'0');if(i-start>3||n>255)return false;}
        if(i==start)return false;
        ++parts;if(i==ip.size())break;
        if(ip[i++]!='.'||i==ip.size())return false;
    }
    return parts==4;
}
wstring PageInfo(const string& html,const SchoolProfile& school,const Endpoint& campus,Page& page) {
    page={};
    Properties config,portal;
    if(!ConfigObject(html,config)) return L"PortalChanged";
    string kind;
    if(!TextField(config,{"page"},kind) || kind!="account")return L"UnsupportedPortal";
    if(!LoginControls(html,page))return L"PortalChanged";
    if(page.extraRequired)return L"UnsupportedPortal";
    auto p=config.find("portal");
    if(p==config.end() || !Object(p->second,0,portal))return L"UnsupportedPortal";
    bool dual=false,ipv6=false;
    for(const char* name:{"RequireOTP","RequireSMS","RequireSSO","RequireCAS"}) {
        bool required=false;
        if(!Flag(portal,name,required) || required) return L"UnsupportedPortal";
    }
    string auth,auth6;
    if(!Flag(portal,"DoubleStackPC",dual)||!Flag(config,"isIPV6",ipv6)||dual||ipv6||
        !TextField(portal,{"AuthIP"},auth)||!TextField(portal,{"AuthIP6"},auth6)||!SameEndpoint(auth,campus)||
        !SameEndpoint(auth6,campus))return L"UnsupportedPortal";
    if(!TextField(config,{"acid","ac_id","acId"},page.ac)||!TextField(config,{"ip","user_ip","client_ip"},page.ip)||
       !TextField(config,{"nas","nas_ip"},page.nas)||(!page.ip.empty()&&!IPv4(page.ip)))return L"PortalChanged";
    string fixedAc=Utf8(school.acId);
    if(page.ac.empty())page.ac=fixedAc;
    if(page.ac.empty()||page.ac.size()>10||page.ac.find_first_not_of("0123456789")!=string::npos)return L"PortalChanged";
    const auto decimal=[](const string& ac){auto i=ac.find_first_not_of('0');return i==string::npos?string("0"):ac.substr(i);};
    if(!fixedAc.empty() && decimal(page.ac)!=decimal(fixedAc))return L"AcIdMismatch";
    // Portal.js passes the page's AC into JSON.stringify without coercion. HTTP and SHA-1 use its string form.
    page.wireAc=page.ac;
    for(const char* name:{"acid","ac_id","acId"}) {
        auto it=config.find(name);
        if(it==config.end())continue;
        auto supplied=json::parse(it->second,nullptr,false);
        if(supplied.is_number_integer())page.wireAc=supplied;
        break;
    }
    page.agreement=page.protocolControl;
    if(!Flag(portal,"UserAgreeSwitch",page.agreement))return L"UnsupportedPortal";
    page.classic=page.classic || html.find("/themes/classic/")!=string::npos;
    return {};
}

wstring Agreement(Client& c,const string& user) {
    json latest=c.Get("/v1/srun_portal_agree_new",{{"agree_type","1"}});
    json history=c.Get("/v1/srun_portal_agrees",{{"user_name",user}});
    if (!Ok(latest)||!Ok(history)||!history["data"].is_array()||!latest["data"].is_object()||
        !latest["data"].contains("id")) return L"AgreementStatusUnknown";
    const json& id=latest["data"]["id"];
    if (!(id.is_number_integer() || (id.is_string()&&!id.get_ref<const string&>().empty()))) return L"AgreementStatusUnknown";
    for (const auto& entry:history["data"]) if (entry==id) return {};
    return L"AgreementRequired";
}
wstring Failure(const json& reply) {
    if (!reply.is_object()) return L"SubmittedUnconfirmed";
    for(const char* name:{"error","ecode","error_msg","ploy_msg","res","suc_msg"}) {
        const string code=Field(reply,name);
        auto starts=[&](const string& k){return code.compare(0,k.size(),k)==0 &&
            (k.size()==code.size() || (!std::isalnum((unsigned char)code[k.size()])&&code[k.size()]!='_'));};
        if (code=="account_locked"||starts("E2533")) return L"AccountLocked";
        if (code=="user_must_modify_password") return L"PasswordChangeRequired";
        if (starts("E2531")||starts("E2553")||starts("E6506")||starts("E7001")||
            code.find("bindUser2:LdapBindError")!=string::npos||code=="E2901:(ThirdParty1)ldapFirstEntryError"||
            code=="E2901:(ThirdParty-200)ldapFirstEntryError") return L"CredentialRejected";
        if (code=="vcode_error") return L"CaptchaRequired";
    }
    if (Field(reply,"error")=="ok"||Field(reply,"error_msg")=="ip_already_online_error"||
        Field(reply,"error")=="ip_already_online_error") return {};
    return L"LoginFailed";
}

wstring Submit(Client& c,const SchoolProfile& school,const string& user,const string& password) {
    auto gate=Gate(c);
    if(!gate.empty()) return gate;
    Page page;
    for (int attempt=1;attempt<=2;++attempt) {
        auto form=c.Fetch(c.campus,Utf8(school.url.substr(school.origin.size())));
        auto classification=form.code==200?PageInfo(form.body,school,c.campus,page):L"LoginHelperError";
        if(classification.empty()) break;
        LogLine(L"diagnostics.log",L"Login page preflight failed, attempt "+std::to_wstring(attempt)+L", HTTP "+std::to_wstring(form.code));
        gate=Gate(c);
        if(!gate.empty()) return gate;
        if(attempt==2 || classification==L"UnsupportedPortal" || classification==L"AcIdMismatch") return classification;
    }
    if (page.agreement) {auto result=Agreement(c,user); if (!result.empty()) return result;}
    if(page.requiredCaptcha) return L"CaptchaRequired";
    string token;
    auto challenge=[&](){
        const json reply=c.Get("/cgi-bin/get_challenge",{{"username",user},{"ip",page.ip}},true);
        token=Field(reply,"challenge");
        const string reported=Field(reply,"client_ip");
        if(page.ip.empty())page.ip=reported;
        else if(!reported.empty() && page.ip!=reported)return false;
        return Field(reply,"error")=="ok" && !token.empty() && token.size()<=256 && IPv4(page.ip);
    };
    if(page.ip.empty() && !challenge()) return L"LoginNotSubmitted";
    DWORD captchaStatus=0;
    auto captcha=c.Get("/v2/srun_portal_captcha_image_info",{{"user_name",user},{"ip",page.ip}},false,&captchaStatus);
    const bool legacyNoCaptcha=page.classic && captchaStatus==404;
    if (!legacyNoCaptcha && !Ok(captcha)) {
        LogLine(L"diagnostics.log",L"CAPTCHA status endpoint returned no usable response.");
        return L"LoginNotSubmitted";
    }
    if (!legacyNoCaptcha && (captcha["data"]=="1" || captcha["data"]==1)) return L"CaptchaRequired";
    if (!legacyNoCaptcha && captcha["data"]!="0" && captcha["data"]!=0) {
        LogLine(L"diagnostics.log",L"CAPTCHA status endpoint returned an unfamiliar status.");
        return L"LoginNotSubmitted";
    }
    if (token.empty() && !challenge()) {
        LogLine(L"diagnostics.log",L"Challenge endpoint returned no usable challenge.");
        return L"LoginNotSubmitted";
    }
    Fields fields=srun::LoginFields(user,password,token,page.ac,page.wireAc,page.ip,page.nas);
    gate=Gate(c); if (!gate.empty()) return gate;
    auto error=Failure(c.Get("/cgi-bin/srun_portal",fields,true));
    // A response and an online session can race. Confirm with a fresh status read even on errors.
    ULONGLONG confirmUntil=GetTickCount64()+18000;
    do {
        auto after=Gate(c);
        if (after==L"AlreadyOnline") return L"Authenticated";
        if (after==L"QuietHours") return after;
        if (!error.empty() && error!=L"SubmittedUnconfirmed") return error;
        if(GetTickCount64()>=confirmUntil) break;
        Sleep(500);
    } while(GetTickCount64()<confirmUntil);
    return L"SubmittedUnconfirmed";
}

string Stamp(const wstring& path) {
    WIN32_FILE_ATTRIBUTE_DATA attr;
    if(GetFileAttributesExW(path.c_str(),GetFileExInfoStandard,&attr) &&
           !(attr.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY))
            return "account.xml:"+std::to_string(attr.ftLastWriteTime.dwHighDateTime)+":"+
                std::to_string(attr.ftLastWriteTime.dwLowDateTime)+":"+std::to_string(attr.nFileSizeLow);
    return {};
}
bool IsPaused(const SchoolProfile& school,const string& stamp) {
    FILE* file=_wfopen(SchoolFile(school,L"login-pause.txt").c_str(),L"rb");
    if (!file) return false;
    char buf[140];size_t n=fread(buf,1,sizeof buf,file);fclose(file);
    return string(buf,n)==stamp;
}
void PauseStamp(const SchoolProfile& school,const string& stamp) {
    wstring path=SchoolFile(school,L"login-pause.txt");if(path.empty())return;
    wstring tmp=path+L"."+std::to_wstring(GetCurrentProcessId())+L".tmp";
    FILE* f=_wfopen(tmp.c_str(),L"wb");
    if (!f) return;
    bool good=fwrite(stamp.data(),1,stamp.size(),f)==stamp.size();
    good=(fclose(f)==0)&&good;
    if (!good || !MoveFileExW(tmp.c_str(),path.c_str(),MOVEFILE_REPLACE_EXISTING|MOVEFILE_WRITE_THROUGH))
        DeleteFileW(tmp.c_str());
}
}

std::wstring CheckNetwork(bool readOnly) {
    try {
        if (IsQuietNow()) return L"QuietHours";
        SchoolList list;
        if(!LoadSchools(list))return L"SchoolConfigInvalid";
        if(list.schools.empty())return L"SchoolSetupNeeded";
        if(list.active>=list.schools.size())return L"SchoolConfigInvalid";
        const SchoolProfile& school=list.schools[list.active];
        const wstring accountPath=readOnly?wstring():SchoolFile(school,L"account.xml");
        const string stamp=readOnly?string():Stamp(accountPath);
        if(!readOnly && stamp.empty())return L"AccountSetupNeeded";
        bool metadataValid=false;
        if(!readOnly) {
            wstring savedUser;
            bool hasPassword=false;
            metadataValid=ReadAccountSettings(school,savedUser,hasPassword);
            if(Stamp(accountPath)!=stamp)return L"AccountChanged";
            if(metadataValid && !hasPassword)return L"PasswordNotSaved";
        }
        Client c(school,accountPath,stamp);
        auto state=Gate(c); if (!state.empty()) return state;
        auto mi=c.Fetch(c.miui,"/generate_204",128);
        if(mi.code==204 && mi.body.empty()) return L"InternetAvailable";
        auto ms=c.Fetch(c.microsoft,"/connecttest.txt",128);
        if(ms.code==200 && ms.body=="Microsoft Connect Test") return L"InternetAvailable";
        if(readOnly) return L"OfflineCheckOnly";
        if(Stamp(accountPath)!=stamp)return L"AccountChanged";
        if(IsPaused(school,stamp)) return L"AccountNeedsAttention";
        if(!metadataValid)return L"AccountUnreadable";
        wstring username,password;
        struct Wipe {wstring& s;~Wipe(){if(!s.empty())SecureZeroMemory(&s[0],s.size()*sizeof(wchar_t));}} wipe{password};
        bool loaded=LoadAccount(school,username,password);
        if(Stamp(accountPath)!=stamp)return L"AccountChanged";
        if(!loaded||username.empty()||password.empty())return L"AccountUnreadable";
        const auto result=Submit(c,school,Utf8(username),Utf8(password));
        if(Stamp(accountPath)!=stamp)return L"AccountChanged";
        if(result==L"CredentialRejected"||result==L"AccountLocked"||result==L"PasswordChangeRequired") PauseStamp(school,stamp);
        return result;
    } catch (const QuietHours&) {return L"QuietHours";}
    catch (const SchoolChanged&) {return L"SchoolChanged";}
    catch (const AccountChanged&) {return L"AccountChanged";}
    catch (...) {return L"LoginHelperError";}
}
