#pragma once

#include "App.h"

#define SECURITY_WIN32
#include <secext.h>
#include <objbase.h>
#include <oleauto.h>

#include <string>

struct ComInit {
    bool on = false;
    ComInit() {
        HRESULT hr = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
        on = SUCCEEDED(hr);
    }
    ~ComInit() {
        if (on) CoUninitialize();
    }
    ComInit(const ComInit&) = delete;
    ComInit& operator=(const ComInit&) = delete;
};

template <class T>
struct ComPtr {
    T* p = nullptr;
    ComPtr() = default;
    ~ComPtr() { Reset(); }
    ComPtr(const ComPtr&) = delete;
    ComPtr& operator=(const ComPtr&) = delete;
    T* operator->() const { return p; }
    explicit operator bool() const { return p != nullptr; }
    T** Put() { Reset(); return &p; }
    void Reset() {
        if (p) {
            p->Release();
            p = nullptr;
        }
    }
};

inline std::wstring Trim(std::wstring s) {
    while (!s.empty() && (s.back() == L'\0' || s.back() == L' ' || s.back() == L'\t' || s.back() == L'\r' || s.back() == L'\n'))
        s.pop_back();
    size_t i = 0;
    while (i < s.size() && (s[i] == L' ' || s[i] == L'\t' || s[i] == L'\r' || s[i] == L'\n'))
        ++i;
    if (i) s.erase(0, i);
    return s;
}

inline std::wstring Unquote(std::wstring s) {
    s = Trim(std::move(s));
    if (s.size() >= 2 && s.front() == L'"' && s.back() == L'"')
        s = s.substr(1, s.size() - 2);
    return s;
}

inline bool EndsWithI(const std::wstring& s, const wchar_t* suffix) {
    size_t n = wcslen(suffix);
    if (s.size() < n) return false;
    return _wcsicmp(s.c_str() + (s.size() - n), suffix) == 0;
}

inline bool StartsWithI(const std::wstring& s, const wchar_t* prefix) {
    size_t n = wcslen(prefix);
    if (s.size() < n) return false;
    return _wcsnicmp(s.c_str(), prefix, n) == 0;
}

inline std::wstring ExpandEnv(const std::wstring& s) {
    if (s.empty()) return s;
    DWORD need = ExpandEnvironmentStringsW(s.c_str(), nullptr, 0);
    if (need == 0) return s;
    std::wstring out(need, L'\0');
    DWORD wrote = ExpandEnvironmentStringsW(s.c_str(), out.data(), need);
    if (wrote == 0 || wrote > need) return s;
    if (!out.empty() && out.back() == L'\0') out.pop_back();
    return out;
}

inline bool FileExists(const std::wstring& path) {
    if (path.empty()) return false;
    DWORD attr = GetFileAttributesW(path.c_str());
    return attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY) == 0;
}

inline std::wstring SystemMessage(HRESULT hr) {
    DWORD code = static_cast<DWORD>(hr);
    if (HRESULT_FACILITY(hr) == FACILITY_WIN32)
        code = HRESULT_CODE(hr);
    wchar_t* buf = nullptr;
    DWORD n = FormatMessageW(
        FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
        nullptr, code, 0, reinterpret_cast<LPWSTR>(&buf), 0, nullptr);
    std::wstring s = (n && buf) ? buf : L"The system returned an error.";
    if (buf) LocalFree(buf);
    return Trim(std::move(s));
}

inline std::wstring CurrentUserSam() {
    wchar_t buf[512];
    ULONG n = 512;
    if (GetUserNameExW(NameSamCompatible, buf, &n))
        return buf;
    DWORD dn = 512;
    if (GetUserNameW(buf, &dn))
        return buf;
    return L"";
}
