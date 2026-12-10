#include "../app.h"
#include "../settings.h"
#include <algorithm>
#include <chrono>
#include <cstdio>
#include <filesystem>
#include <stdexcept>

// This binary is linked with the loopback-only transport. The Node runner creates
// a new temporary directory and substitutes LOCALAPPDATA before anything is read.
namespace {
std::wstring address;
constexpr wchar_t testName[] = L"Example campus";
constexpr wchar_t user[] = L"sample-user";
constexpr wchar_t password[] = L"sample-pass";

void require(bool ok, const char* reason) {
    if (!ok) { std::fprintf(stderr,"FAIL: %s\n",reason); ExitProcess(2); }
}

void CALLBACK fillAdd(HWND,UINT,UINT_PTR id,DWORD) {
    HWND dialog=FindWindowW(L"#32770",L"新增学校");
    if (!dialog) return;
    KillTimer(nullptr,id);
    SetDlgItemTextW(dialog,IDC_NEW_SCHOOL_NAME,testName);
    SetDlgItemTextW(dialog,IDC_NEW_SCHOOL_URL,address.c_str());
    SendMessageW(dialog,WM_COMMAND,IDOK,0);
}

void CALLBACK fillFirst(HWND,UINT,UINT_PTR id,DWORD) {
    HWND dialog=FindWindowW(L"#32770",L"校园网自动登录设置");
    if (!dialog) return;
    KillTimer(nullptr,id);
    require(IsWindowEnabled(GetDlgItem(dialog,IDC_ADD_SCHOOL))!=FALSE,"fresh Add is enabled");
    require(SendDlgItemMessageW(dialog,IDC_SCHOOL_LIST,CB_GETCOUNT,0,0)==0,"no preconfigured school");
    require(SetTimer(nullptr,0,25,fillAdd)!=0,"add-dialog timer");
    SendMessageW(dialog,WM_COMMAND,IDC_ADD_SCHOOL,0);
    require(SendDlgItemMessageW(dialog,IDC_SCHOOL_LIST,CB_GETCOUNT,0,0)==1,"first school added");
    require(IsWindowEnabled(GetDlgItem(dialog,IDOK))!=FALSE,"Save enabled after adding");
    SetDlgItemTextW(dialog,IDC_ACCOUNT,user);
    SetDlgItemTextW(dialog,IDC_PASSWORD_NEW,password);
    SetDlgItemTextW(dialog,IDC_QUIET_START,L"00:00");
    SetDlgItemTextW(dialog,IDC_QUIET_END,L"00:00");
    SendMessageW(dialog,WM_COMMAND,IDOK,0);
}

// Compare only credential timestamp lookups within one worker. Both cases read
// the same file eight times and validate the same profile when resolving its path.
long long stampBatch(const SchoolProfile& school,bool cache,int jobs,ULONGLONG& checksum) {
    const auto start=std::chrono::steady_clock::now();
    for (int job=0;job<jobs;++job) {
        std::wstring cached=cache?SchoolFile(school,L"account.xml"):L"";
        for (int i=0;i<8;++i) {
            WIN32_FILE_ATTRIBUTE_DATA attr{};
            std::wstring temporary;
            if (!cache) temporary=SchoolFile(school,L"account.xml");
            require(GetFileAttributesExW((cache?cached:temporary).c_str(),GetFileExInfoStandard,&attr)!=FALSE,"read fixture stamp");
            checksum+=attr.ftLastWriteTime.dwLowDateTime+attr.nFileSizeLow;
        }
    }
    return std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now()-start).count();
}
void benchmark(const SchoolProfile& school) {
    constexpr int jobs=500, rounds=7;
    std::vector<long long> original, cached;
    ULONGLONG baselineChecksum=0,cachedChecksum=0;
    for (int i=0;i<rounds;++i) {
        if (i%2==0) original.push_back(stampBatch(school,false,jobs,baselineChecksum));
        cached.push_back(stampBatch(school,true,jobs,cachedChecksum));
        if (i%2!=0) original.push_back(stampBatch(school,false,jobs,baselineChecksum));
    }
    require(baselineChecksum==cachedChecksum,"matched benchmark workload");
    std::sort(original.begin(),original.end());std::sort(cached.begin(),cached.end());
    std::printf("Credential timestamp microbenchmark: %d workers x 8 reads, median of %d rounds; "
                "resolve per read = %lld us, resolve per worker = %lld us.\n",
                jobs,rounds,original[rounds/2],cached[rounds/2]);
}
}

int wmain(int argc,wchar_t** argv) {
    namespace fs=std::filesystem;
    require(argc==4,"expected action, temporary directory and loopback port");
    const fs::path dir=fs::weakly_canonical(argv[2]);
    require(dir.parent_path()==fs::weakly_canonical(fs::temp_directory_path()) &&
            dir.filename().wstring().rfind(L"srun-loopback-",0)==0 && fs::is_directory(dir),"private fixture directory only");
    require(SetEnvironmentVariableW(L"LOCALAPPDATA",dir.c_str())!=FALSE,"set isolated LOCALAPPDATA");
    const std::wstring action=argv[1],port=argv[3];
    require(!port.empty() && port.size()<=5 && port.find_first_not_of(L"0123456789")==port.npos,"numeric loopback port");
    address=L"http://127.0.0.1:"+port+L"/srun_portal_pc?ac_id=7";
    SchoolList list;
    require(LoadSchools(list),"load fixture list");
    if (action==L"first-run") {
        require(list.schools.empty(),"fresh install has empty list");
        HDESK desktop=CreateDesktopW((L"SRunTest"+std::to_wstring(GetCurrentProcessId())).c_str(),nullptr,nullptr,0,GENERIC_ALL,nullptr);
        require(desktop && SetThreadDesktop(desktop),"isolated desktop");
        require(SetTimer(nullptr,0,25,fillFirst)!=0,"settings timer");
        ShowSettings(nullptr);
        require(LoadSchools(list) && list.schools.size()==1 && list.active==0 && list.schools[0].url==address,"saved first school");
        std::wstring name,pw;
        require(LoadAccount(list.schools.front(),name,pw) && name==user && pw==password,"DPAPI round trip");
        return 0;
    }
    require(!list.schools.empty() && list.active<list.schools.size(),"fixture configured");
    const auto& school=list.schools[list.active];
    if (action==L"check" || action==L"read-only") {
        std::wprintf(L"%ls\n",CheckNetwork(action==L"read-only").c_str());return 0;
    }
    if (action==L"forget") return !SaveAccountNameOnly(school,user);
    if (action==L"remember") return !SaveAccount(school,user,password);
    if (action==L"benchmark") {benchmark(school);return 0;}
    if (action==L"allow") return !SaveSettings({0,0});
    if (action==L"quiet") {
        SYSTEMTIME t;GetLocalTime(&t);int now=t.wHour*60+t.wMinute;
        return !SaveSettings({(now+1438)%1440,(now+2)%1440});
    }
    return 2;
}
