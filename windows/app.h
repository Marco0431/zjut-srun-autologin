#pragma once
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <cstddef>
#include <string>
#include <vector>

struct Settings {
    int startMinute;
    int endMinute;
};

struct SchoolProfile {
    std::wstring name, url, origin, path, acId, key;
};

struct SchoolList {
    std::vector<SchoolProfile> schools;
    std::size_t active = 0;
};

bool MakeSchool(const std::wstring& name, const std::wstring& fullUrl, SchoolProfile& school, std::wstring& error);
bool LoadSchools(SchoolList& list);
bool SaveSchools(const SchoolList& list);
std::wstring SchoolFile(const SchoolProfile& school, const wchar_t* filename);
bool ReadAccountSettings(const SchoolProfile& school, std::wstring& username, bool& hasPassword);
bool SaveAccountNameOnly(const SchoolProfile& school, const std::wstring& username);
bool ReadAccountName(const SchoolProfile& school, std::wstring& username);
bool LoadAccount(const SchoolProfile& school, std::wstring& username, std::wstring& password);
bool SaveAccount(const SchoolProfile& school, const std::wstring& username, const std::wstring& newPassword);

constexpr UINT WM_SETTINGS_UPDATED = WM_APP + 7;
Settings LoadSettings();
bool SaveSettings(const Settings& settings);
bool IsQuietNow();
bool GetStartup();
bool SetStartup(bool enabled);
std::wstring DataFile(const wchar_t* name);
void LogLine(const wchar_t* name, const std::wstring& text);
std::wstring CheckNetwork(bool readOnly = false);
void ShowSettings(HWND owner);
