#include "Util.h"

#include <bcrypt.h>
#include <knownfolders.h>
#include <shellapi.h>
#include <shlguid.h>
#include <shlobj.h>
#include <shobjidl.h>
#include <softpub.h>
#include <taskschd.h>
#include <wintrust.h>
#include <winsvc.h>

#include <cstring>
#include <cwctype>
#include <map>
#include <vector>

namespace {

struct RegKey {
    HKEY h = nullptr;
    RegKey() = default;
    ~RegKey() {
        if (h) RegCloseKey(h);
    }
    bool Open(HKEY root, const wchar_t* sub, REGSAM sam = KEY_READ) {
        if (h) {
            RegCloseKey(h);
            h = nullptr;
        }
        return RegOpenKeyExW(root, sub, 0, sam, &h) == ERROR_SUCCESS;
    }
    RegKey(const RegKey&) = delete;
    RegKey& operator=(const RegKey&) = delete;
};

void AddLocation(Snapshot& out, const wchar_t* title, const std::wstring& path, const wchar_t* purpose, int count) {
    LocationRow row;
    row.title = title;
    row.path = path;
    row.purpose = purpose;
    row.count = count;
    out.locations.push_back(std::move(row));
}

const wchar_t* HivePrefix(HKEY hive) {
    return hive == HKEY_CURRENT_USER ? L"HKCU\\" : L"HKLM\\";
}

std::wstring PublisherOf(const std::wstring& path) {
    if (!(EndsWithI(path, L".exe") || EndsWithI(path, L".dll") || EndsWithI(path, L".scr")))
        return L"";
    DWORD handle = 0;
    DWORD bytes = GetFileVersionInfoSizeW(path.c_str(), &handle);
    if (bytes == 0) return L"";
    std::vector<BYTE> data(bytes);
    if (!GetFileVersionInfoW(path.c_str(), 0, bytes, data.data())) return L"";

    struct Tr {
        WORD lang;
        WORD cp;
    };
    Tr* tr = nullptr;
    UINT cb = 0;
    std::wstring company;
    auto read = [&](const wchar_t* block) {
        void* value = nullptr;
        UINT n = 0;
        if (!VerQueryValueW(data.data(), block, &value, &n) || !value || n == 0) return;
        company = Trim(static_cast<wchar_t*>(value));
    };
    if (VerQueryValueW(data.data(), L"\\VarFileInfo\\Translation", reinterpret_cast<void**>(&tr), &cb) && tr && cb >= sizeof(Tr)) {
        wchar_t block[80];
        swprintf(block, 80, L"\\StringFileInfo\\%04x%04x\\CompanyName", tr[0].lang, tr[0].cp);
        read(block);
    }
    if (company.empty()) read(L"\\StringFileInfo\\040904b0\\CompanyName");
    if (company.empty()) read(L"\\StringFileInfo\\040904e4\\CompanyName");
    return company;
}

std::map<std::wstring, std::wstring> g_signerCache;
std::map<std::wstring, std::wstring> g_hashCache;

std::wstring Lower(std::wstring s) {
    for (wchar_t& ch : s) ch = static_cast<wchar_t>(towlower(ch));
    return s;
}

std::wstring HexOf(const BYTE* data, DWORD cb) {
    static const wchar_t* digits = L"0123456789ABCDEF";
    std::wstring out;
    out.reserve(cb * 3);
    for (DWORD i = 0; i < cb; ++i) {
        if (i) out.push_back(L' ');
        out.push_back(digits[data[i] >> 4]);
        out.push_back(digits[data[i] & 0x0F]);
    }
    return out;
}

std::wstring FileTimeText(const FILETIME& ft) {
    if (ft.dwLowDateTime == 0 && ft.dwHighDateTime == 0) return L"";
    FILETIME local{};
    SYSTEMTIME st{};
    if (!FileTimeToLocalFileTime(&ft, &local) || !FileTimeToSystemTime(&local, &st)) return L"";
    wchar_t buf[64];
    swprintf(buf, 64, L"%04u-%02u-%02u %02u:%02u", st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute);
    return buf;
}

std::wstring SignerOf(const std::wstring& path) {
    std::wstring key = Lower(path);
    auto found = g_signerCache.find(key);
    if (found != g_signerCache.end()) return found->second;

    std::wstring name = L"Unsigned";
    WINTRUST_FILE_INFO file{};
    file.cbStruct = sizeof(file);
    file.pcwszFilePath = path.c_str();
    WINTRUST_DATA data{};
    data.cbStruct = sizeof(data);
    data.dwUIChoice = WTD_UI_NONE;
    data.fdwRevocationChecks = WTD_REVOKE_NONE;
    data.dwUnionChoice = WTD_CHOICE_FILE;
    data.dwStateAction = WTD_STATEACTION_VERIFY;
    data.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;
    data.pFile = &file;
    GUID policy = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    HWND trustWnd = reinterpret_cast<HWND>(static_cast<ULONG_PTR>(-1));
    LONG status = WinVerifyTrust(trustWnd, &policy, &data);
    if (status != TRUST_E_NOSIGNATURE) {
        CRYPT_PROVIDER_DATA* prov = data.hWVTStateData ? WTHelperProvDataFromStateData(data.hWVTStateData) : nullptr;
        CRYPT_PROVIDER_SGNR* signer = prov ? WTHelperGetProvSignerFromChain(prov, 0, FALSE, 0) : nullptr;
        PCCERT_CONTEXT cert = (signer && signer->csCertChain > 0 && signer->pasCertChain) ? signer->pasCertChain[0].pCert : nullptr;
        if (cert) {
            DWORD n = CertGetNameStringW(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nullptr, nullptr, 0);
            if (n > 1) {
                std::wstring buf(n, L'\0');
                CertGetNameStringW(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nullptr, buf.data(), n);
                name = Trim(buf);
            } else {
                name = L"Signed";
            }
            if (status != ERROR_SUCCESS && !name.empty()) name += L" (not trusted)";
        } else if (status == ERROR_SUCCESS) {
            name = L"Signed";
        } else {
            wchar_t buf[32];
            swprintf(buf, 32, L"0x%08X", static_cast<unsigned>(status));
            name = buf;
        }
    }
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(trustWnd, &policy, &data);
    g_signerCache[key] = name;
    return name;
}

std::wstring Sha256Of(const std::wstring& path) {
    std::wstring key = Lower(path);
    auto found = g_hashCache.find(key);
    if (found != g_hashCache.end()) return found->second;

    std::wstring hex;
    HANDLE file = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                              FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        g_hashCache[key] = L"";
        return L"";
    }
    LARGE_INTEGER size{};
    if (GetFileSizeEx(file, &size) && size.QuadPart > 64LL * 1024 * 1024) {
        CloseHandle(file);
        g_hashCache[key] = L"larger than 64 MB";
        return L"larger than 64 MB";
    }
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    NTSTATUS opened = BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0);
    if (opened < 0 || BCryptCreateHash(alg, &hash, nullptr, 0, nullptr, 0, 0) < 0) {
        if (hash) BCryptDestroyHash(hash);
        if (alg) BCryptCloseAlgorithmProvider(alg, 0);
        CloseHandle(file);
        g_hashCache[key] = L"";
        return L"";
    }
    std::vector<BYTE> buf(256 * 1024);
    DWORD read = 0;
    bool ok = true;
    while (ReadFile(file, buf.data(), static_cast<DWORD>(buf.size()), &read, nullptr) && read > 0) {
        if (BCryptHashData(hash, buf.data(), read, 0) < 0) {
            ok = false;
            break;
        }
    }
    BYTE out[32] = {};
    if (ok && BCryptFinishHash(hash, out, sizeof(out), 0) >= 0) hex = HexOf(out, sizeof(out));
    BCryptDestroyHash(hash);
    BCryptCloseAlgorithmProvider(alg, 0);
    CloseHandle(file);
    g_hashCache[key] = hex;
    return hex;
}

std::wstring ExeFromCommand(const std::wstring& command) {
    std::wstring s = Trim(ExpandEnv(command));
    if (s.empty()) return L"";
    if (s.front() == L'"') {
        auto end = s.find(L'"', 1);
        if (end != std::wstring::npos) return ExpandEnv(s.substr(1, end - 1));
    }
    std::wstring cand = s;
    while (!cand.empty()) {
        if (FileExists(cand)) return cand;
        auto sp = cand.find_last_of(L" \t");
        if (sp == std::wstring::npos) break;
        cand.resize(sp);
        cand = Trim(cand);
    }
    auto sp = s.find_first_of(L" \t");
    return sp == std::wstring::npos ? s : s.substr(0, sp);
}

bool ResolveLink(const std::wstring& lnk, std::wstring& target, std::wstring& args) {
    target.clear();
    args.clear();
    IShellLinkW* link = nullptr;
    HRESULT hr = CoCreateInstance(CLSID_ShellLink, nullptr, CLSCTX_INPROC_SERVER, IID_IShellLinkW, reinterpret_cast<void**>(&link));
    if (FAILED(hr) || !link) return false;
    IPersistFile* file = nullptr;
    hr = link->QueryInterface(IID_IPersistFile, reinterpret_cast<void**>(&file));
    bool ok = false;
    if (SUCCEEDED(hr) && file && SUCCEEDED(file->Load(lnk.c_str(), STGM_READ))) {
        wchar_t path[MAX_PATH * 4] = {};
        if (SUCCEEDED(link->GetPath(path, MAX_PATH * 4, nullptr, SLGP_RAWPATH)) ||
            SUCCEEDED(link->GetPath(path, MAX_PATH * 4, nullptr, SLGP_UNCPRIORITY))) {
            target = path;
        }
        wchar_t arguments[2048] = {};
        if (SUCCEEDED(link->GetArguments(arguments, 2048))) args = arguments;
        ok = !Trim(target).empty();
    }
    if (file) file->Release();
    link->Release();
    target = ExpandEnv(Unquote(target));
    args = Trim(args);
    return ok;
}

std::wstring NormalizeImage(std::wstring path) {
    path = Trim(path);
    if (StartsWithI(path, L"\\??\\")) path = path.substr(4);
    if (StartsWithI(path, L"\\SystemRoot\\")) {
        wchar_t win[MAX_PATH] = {};
        GetWindowsDirectoryW(win, MAX_PATH);
        path = std::wstring(win) + path.substr(11);
    }
    return ExpandEnv(path);
}

void Finish(Item& item) {
    item.command = Trim(item.command);
    item.name = Trim(item.name);
    item.exe = Unquote(NormalizeImage(item.exe));
    if (!item.exe.empty() && item.exe.find(L'\\') == std::wstring::npos) {
        wchar_t sys[MAX_PATH] = {};
        GetSystemDirectoryW(sys, MAX_PATH);
        std::wstring guess = std::wstring(sys) + L"\\" + item.exe;
        if (FileExists(guess)) item.exe = guess;
    }
    bool unc = item.exe.size() >= 2 && item.exe[0] == L'\\' && item.exe[1] == L'\\';
    item.missing = !unc && !item.exe.empty() && !FileExists(item.exe);
    if (item.publisher.empty() && !item.exe.empty() && !item.missing)
        item.publisher = PublisherOf(item.exe);
    if (!item.exe.empty() && !item.missing) {
        item.signer = SignerOf(item.exe);
        item.sha256 = Sha256Of(item.exe);
    } else if (item.missing) {
        item.signer = L"File missing";
    }
    item.details.push_back({L"Trigger", item.trigger});
    item.details.push_back({L"Command", item.command.empty() ? L"(none)" : item.command});
    if (!item.exe.empty()) item.details.push_back({L"Program", item.exe});
    if (!item.link.empty()) item.details.push_back({L"Link", item.link});
    if (!item.packageId.empty()) item.details.push_back({L"Package", item.packageId});
    if (!item.account.empty()) item.details.push_back({L"Account", item.account});
    if (item.kind == Kind::Task) item.details.push_back({L"Runs elevated", item.elevated ? L"Yes" : L"No"});
    if (!item.lastRun.empty()) item.details.push_back({L"Last run", item.lastRun});
    if (!item.lastResult.empty()) item.details.push_back({L"Last result", item.lastResult});
    if (!item.signer.empty()) item.details.push_back({L"Signer", item.signer});
    if (!item.sha256.empty()) item.details.push_back({L"SHA-256", item.sha256});
    if (!item.approved.empty()) item.details.push_back({L"StartupApproved", item.approved});
    if (!item.approvedHex.empty()) item.details.push_back({L"Hex", item.approvedHex});
    item.details.push_back({L"File on disk", item.exe.empty() ? L"No program path" : (item.missing ? L"Missing" : L"Found")});
    if (!item.toggleHint.empty()) item.details.push_back({L"On/off", item.toggleHint});
}

struct Approved {
    bool enabled = true;
    std::wstring text;
    std::wstring hex;
};

Approved ReadApproved(HKEY hive, const wchar_t* approvedSub, const std::wstring& valueName) {
    Approved result;
    if (!approvedSub || valueName.empty()) return result;
    std::wstring path = L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\";
    path += approvedSub;
    HKEY h = nullptr;
    if (RegOpenKeyExW(hive, path.c_str(), 0, KEY_READ, &h) != ERROR_SUCCESS) {
        result.text = L"no record";
        return result;
    }
    BYTE data[32] = {};
    DWORD cb = sizeof(data);
    DWORD type = 0;
    LONG rc = RegGetValueW(h, nullptr, valueName.c_str(), RRF_RT_REG_BINARY, &type, data, &cb);
    RegCloseKey(h);
    if (rc != ERROR_SUCCESS || cb < 1) {
        result.text = L"no record";
        return result;
    }
    result.hex = HexOf(data, cb);
    result.enabled = !(data[0] == 0x01 || data[0] == 0x03);
    wchar_t lead[8];
    swprintf(lead, 8, L"%02X", data[0]);
    std::wstring when;
    if (cb >= 12) {
        FILETIME ft{};
        memcpy(&ft, data + 4, sizeof(ft));
        when = FileTimeText(ft);
    }
    result.text = lead;
    if (data[0] == 0x02 || data[0] == 0x00) result.text += L" on";
    else if (data[0] == 0x03) result.text += L" off";
    else if (data[0] == 0x01) result.text += L" policy off";
    if (!when.empty() && !result.enabled) result.text += L" - " + when;
    return result;
}

int CountValues(HKEY hive, const wchar_t* sub) {
    HKEY h = nullptr;
    if (RegOpenKeyExW(hive, sub, 0, KEY_READ, &h) != ERROR_SUCCESS) return 0;
    DWORD count = 0;
    RegQueryInfoKeyW(h, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, &count, nullptr, nullptr, nullptr, nullptr);
    RegCloseKey(h);
    return static_cast<int>(count);
}

void ScanRunKey(Snapshot& out, HKEY hive, const wchar_t* subkey, const wchar_t* approvedSub, Kind kind, const wchar_t* scope,
                const wchar_t* title, const wchar_t* purpose, const wchar_t* hint) {
    std::wstring full = std::wstring(HivePrefix(hive)) + subkey;
    RegKey key;
    if (!key.Open(hive, subkey)) {
        AddLocation(out, title, full, purpose, 0);
        return;
    }

    std::vector<wchar_t> name(16384);
    std::vector<BYTE> data(65536);
    int count = 0;
    for (DWORD index = 0;;) {
        DWORD nameLen = static_cast<DWORD>(name.size());
        DWORD dataLen = static_cast<DWORD>(data.size());
        DWORD type = 0;
        LONG rc = RegEnumValueW(key.h, index, name.data(), &nameLen, nullptr, &type, data.data(), &dataLen);
        if (rc == ERROR_NO_MORE_ITEMS) break;
        if (rc != ERROR_SUCCESS) break;
        ++index;
        if (type != REG_SZ && type != REG_EXPAND_SZ) continue;
        size_t chars = dataLen / sizeof(wchar_t);
        if (chars > 0 && reinterpret_cast<wchar_t*>(data.data())[chars - 1] == L'\0') --chars;
        std::wstring command(reinterpret_cast<wchar_t*>(data.data()), chars);

        Item item;
        item.kind = kind;
        item.name = nameLen ? std::wstring(name.data(), nameLen) : L"(default)";
        item.command = Trim(command);
        item.exe = ExeFromCommand(item.command);
        item.scope = scope;
        item.location = full;
        item.hive = hive;
        item.valueName = item.name == L"(default)" ? L"" : item.name;
        item.runSubkey = subkey;
        if (kind == Kind::RunOnce) item.trigger = L"Once";
        else if (kind == Kind::Legacy) item.trigger = L"Boot";
        else item.trigger = L"Sign-in";
        if (approvedSub) {
            item.toggle = ToggleKind::Approved;
            item.approvedSub = approvedSub;
            item.canToggle = true;
            Approved approved = ReadApproved(hive, approvedSub, item.valueName);
            item.enabled = approved.enabled;
            item.approved = approved.text;
            item.approvedHex = approved.hex;
            item.toggleHint = hint;
        } else {
            item.toggle = ToggleKind::None;
            item.canToggle = false;
            item.enabled = true;
            item.toggleHint = hint;
        }
        Finish(item);
        out.items.push_back(std::move(item));
        ++count;
    }
    AddLocation(out, title, full, purpose, count);
}

std::wstring DisplayFromFile(std::wstring file) {
    if (EndsWithI(file, L".lnk")) file.resize(file.size() - 4);
    return file;
}

void ScanStartupFolder(Snapshot& out, REFKNOWNFOLDERID id, HKEY hive, const wchar_t* scope, const wchar_t* title, const wchar_t* purpose) {
    PWSTR raw = nullptr;
    std::wstring folder;
    if (SUCCEEDED(SHGetKnownFolderPath(id, 0, nullptr, &raw)) && raw) folder = raw;
    if (raw) CoTaskMemFree(raw);
    if (folder.empty()) {
        AddLocation(out, title, L"(unavailable)", purpose, 0);
        return;
    }

    WIN32_FIND_DATAW fd{};
    std::wstring glob = folder + L"\\*";
    HANDLE find = FindFirstFileW(glob.c_str(), &fd);
    int count = 0;
    if (find != INVALID_HANDLE_VALUE) {
        do {
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
            if (_wcsicmp(fd.cFileName, L"desktop.ini") == 0) continue;
            std::wstring fileName = fd.cFileName;
            std::wstring full = folder + L"\\" + fileName;
            Item item;
            item.kind = Kind::Folder;
            item.toggle = ToggleKind::Approved;
            item.canToggle = true;
            item.approvedSub = L"StartupFolder";
            item.hive = hive;
            item.valueName = fileName;
            item.name = DisplayFromFile(fileName);
            item.scope = scope;
            item.location = full;
            item.runSubkey = folder;
            item.toggleHint = L"Uses StartupApproved\\StartupFolder, the same on/off switch as Task Manager.";
            item.trigger = L"Sign-in";
            std::wstring target;
            std::wstring args;
            if (EndsWithI(fileName, L".lnk") && ResolveLink(full, target, args)) {
                item.link = full;
                item.exe = target;
                item.command = target;
                if (!args.empty()) item.command += L" " + args;
            } else {
                item.exe = full;
                item.command = full;
            }
            Approved approved = ReadApproved(hive, L"StartupFolder", fileName);
            item.enabled = approved.enabled;
            item.approved = approved.text;
            item.approvedHex = approved.hex;
            Finish(item);
            out.items.push_back(std::move(item));
            ++count;
        } while (FindNextFileW(find, &fd));
        FindClose(find);
    }
    AddLocation(out, title, folder, purpose, count);
}

void ScanPackages(Snapshot& out) {
    const wchar_t* root = L"Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\CurrentVersion\\AppModel\\SystemAppData";
    std::wstring shown = std::wstring(L"HKCU\\") + root + L"\\*\\StartupTasks";
    RegKey packages;
    if (!packages.Open(HKEY_CURRENT_USER, root)) {
        AddLocation(out, L"Packaged startup tasks", shown, L"Store and packaged apps that registered a startup task.", 0);
        return;
    }

    int count = 0;
    std::vector<wchar_t> pkg(1024);
    for (DWORD i = 0;;) {
        DWORD pkgLen = static_cast<DWORD>(pkg.size());
        LONG rc = RegEnumKeyExW(packages.h, i, pkg.data(), &pkgLen, nullptr, nullptr, nullptr, nullptr);
        if (rc != ERROR_SUCCESS) break;
        ++i;
        std::wstring tasksPath = std::wstring(root) + L"\\" + pkg.data() + L"\\StartupTasks";
        RegKey tasks;
        if (!tasks.Open(HKEY_CURRENT_USER, tasksPath.c_str())) continue;
        std::vector<wchar_t> task(512);
        for (DWORD j = 0;;) {
            DWORD taskLen = static_cast<DWORD>(task.size());
            LONG tr = RegEnumKeyExW(tasks.h, j, task.data(), &taskLen, nullptr, nullptr, nullptr, nullptr);
            if (tr != ERROR_SUCCESS) break;
            ++j;
            std::wstring itemPath = tasksPath + L"\\" + task.data();
            RegKey itemKey;
            if (!itemKey.Open(HKEY_CURRENT_USER, itemPath.c_str())) continue;
            DWORD state = 2;
            DWORD cb = sizeof(state);
            DWORD type = 0;
            if (RegGetValueW(itemKey.h, nullptr, L"State", RRF_RT_REG_DWORD, &type, &state, &cb) != ERROR_SUCCESS)
                state = 2;

            Item item;
            item.kind = Kind::Package;
            item.toggle = ToggleKind::PackageState;
            item.startupTask = true;
            item.hive = HKEY_CURRENT_USER;
            item.runSubkey = itemPath;
            item.name = task.data();
            item.publisher = pkg.data();
            item.packageId = pkg.data();
            item.scope = L"Current user";
            item.trigger = L"Sign-in";
            item.location = std::wstring(L"HKCU\\") + itemPath;
            item.command = L"Packaged startup task";
            wchar_t stateText[48];
            if (state == 2) swprintf(stateText, 48, L"state 2 on");
            else if (state == 1) swprintf(stateText, 48, L"state 1 off");
            else if (state == 4) swprintf(stateText, 48, L"state 4 policy on");
            else if (state == 3) swprintf(stateText, 48, L"state 3 policy off");
            else swprintf(stateText, 48, L"state %lu", state);
            item.approved = stateText;
            wchar_t stateHex[16];
            swprintf(stateHex, 16, L"%02X", static_cast<unsigned>(state & 0xFF));
            item.approvedHex = stateHex;
            item.enabled = (state == 2 || state == 4);
            item.canToggle = (state == 0 || state == 1 || state == 2);
            if (state == 3 || state == 4)
                item.toggleHint = L"Windows policy controls this packaged startup task.";
            else
                item.toggleHint = L"Store app startup state. Some apps turn themselves back on.";
            Finish(item);
            out.items.push_back(std::move(item));
            ++count;
        }
    }
    AddLocation(out, L"Packaged startup tasks", shown, L"Store and packaged apps that registered a startup task.", count);
}

std::wstring BstrText(BSTR value) {
    std::wstring text = value ? value : L"";
    if (value) SysFreeString(value);
    return text;
}

void ConsiderTask(Snapshot& out, IRegisteredTask* task, int& count) {
    ComPtr<ITaskDefinition> def;
    if (FAILED(task->get_Definition(def.Put())) || !def) return;
    ComPtr<ITriggerCollection> triggers;
    if (FAILED(def->get_Triggers(triggers.Put())) || !triggers) return;

    LONG triggerCount = 0;
    triggers->get_Count(&triggerCount);
    bool logon = false;
    bool boot = false;
    for (LONG i = 1; i <= triggerCount; ++i) {
        ComPtr<ITrigger> trigger;
        HRESULT hr = triggers->get_Item(i, trigger.Put());
        if (FAILED(hr) || !trigger) continue;
        TASK_TRIGGER_TYPE2 type = TASK_TRIGGER_EVENT;
        trigger->get_Type(&type);
        if (type == TASK_TRIGGER_LOGON) logon = true;
        if (type == TASK_TRIGGER_BOOT) boot = true;
    }
    if (!logon && !boot) return;

    BSTR rawPath = nullptr;
    task->get_Path(&rawPath);
    std::wstring full = BstrText(rawPath);
    if (full.empty()) return;

    Item item;
    item.kind = Kind::Task;
    item.toggle = ToggleKind::Task;
    item.canToggle = true;
    item.startupTask = true;
    item.atBoot = boot;
    item.location = full;
    auto slash = full.find_last_of(L'\\');
    if (slash == std::wstring::npos) {
        item.taskName = full;
        item.taskFolder = L"\\";
    } else {
        item.taskName = full.substr(slash + 1);
        item.taskFolder = slash == 0 ? L"\\" : full.substr(0, slash);
    }
    item.name = item.taskName;
    if (boot && logon) {
        item.scope = L"Sign-in and startup";
        item.trigger = L"Sign-in and boot";
    } else if (boot) {
        item.scope = L"At startup";
        item.trigger = L"Boot";
    } else {
        item.scope = L"At sign-in";
        item.trigger = L"Sign-in";
    }
    item.toggleHint = L"Scheduled task on/off switch. Windows tasks often need WindowsL to run as administrator.";

    VARIANT_BOOL enabled = VARIANT_TRUE;
    if (SUCCEEDED(task->get_Enabled(&enabled))) item.enabled = enabled == VARIANT_TRUE;
    item.approved = item.enabled ? L"task on" : L"task off";

    DATE lastRun = 0;
    if (SUCCEEDED(task->get_LastRunTime(&lastRun)) && lastRun > 1.0) {
        SYSTEMTIME st{};
        if (VariantTimeToSystemTime(lastRun, &st)) {
            wchar_t buf[64];
            swprintf(buf, 64, L"%04u-%02u-%02u %02u:%02u", st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute);
            item.lastRun = buf;
        }
    }
    if (item.lastRun.empty()) item.lastRun = L"Never";
    LONG lastResult = 0;
    if (SUCCEEDED(task->get_LastTaskResult(&lastResult))) {
        if (lastResult == 0) item.lastResult = L"0 success";
        else if (static_cast<unsigned long>(lastResult) == 0x00041303) item.lastResult = L"has not run";
        else {
            wchar_t buf[32];
            swprintf(buf, 32, L"0x%08X", static_cast<unsigned>(lastResult));
            item.lastResult = buf;
        }
    }

    ComPtr<IPrincipal> principal;
    if (SUCCEEDED(def->get_Principal(principal.Put())) && principal) {
        BSTR user = nullptr;
        if (SUCCEEDED(principal->get_UserId(&user))) item.account = Trim(BstrText(user));
        TASK_RUNLEVEL_TYPE level = TASK_RUNLEVEL_LUA;
        if (SUCCEEDED(principal->get_RunLevel(&level))) item.elevated = level == TASK_RUNLEVEL_HIGHEST;
    }

    ComPtr<IRegistrationInfo> info;
    if (SUCCEEDED(def->get_RegistrationInfo(info.Put())) && info) {
        BSTR author = nullptr;
        if (SUCCEEDED(info->get_Author(&author))) item.publisher = Trim(BstrText(author));
    }

    ComPtr<IActionCollection> actions;
    if (SUCCEEDED(def->get_Actions(actions.Put())) && actions) {
        LONG actionCount = 0;
        actions->get_Count(&actionCount);
        for (LONG i = 1; i <= actionCount; ++i) {
            ComPtr<IAction> action;
            HRESULT hr = actions->get_Item(i, action.Put());
            if (FAILED(hr) || !action) continue;
            TASK_ACTION_TYPE actionType = TASK_ACTION_COM_HANDLER;
            action->get_Type(&actionType);
            if (actionType != TASK_ACTION_EXEC) continue;
            ComPtr<IExecAction> exec;
            if (FAILED(action->QueryInterface(IID_IExecAction, reinterpret_cast<void**>(exec.Put())))) continue;
            BSTR path = nullptr;
            BSTR args = nullptr;
            exec->get_Path(&path);
            exec->get_Arguments(&args);
            item.exe = Unquote(BstrText(path));
            item.command = item.exe;
            std::wstring arguments = BstrText(args);
            if (!arguments.empty()) item.command += L" " + arguments;
            break;
        }
    }
    if (item.command.empty()) item.command = L"(no program)";
    Finish(item);
    out.items.push_back(std::move(item));
    ++count;
}

void WalkTasks(Snapshot& out, ITaskFolder* folder, int depth, int& count) {
    if (!folder || depth > 40) return;
    ComPtr<IRegisteredTaskCollection> tasks;
    if (SUCCEEDED(folder->GetTasks(TASK_ENUM_HIDDEN, tasks.Put())) && tasks) {
        LONG n = 0;
        tasks->get_Count(&n);
        for (LONG i = 1; i <= n; ++i) {
            VARIANT index;
            VariantInit(&index);
            index.vt = VT_I4;
            index.lVal = i;
            ComPtr<IRegisteredTask> task;
            HRESULT hr = tasks->get_Item(index, task.Put());
            VariantClear(&index);
            if (SUCCEEDED(hr) && task) ConsiderTask(out, task.p, count);
        }
    }
    ComPtr<ITaskFolderCollection> subs;
    if (SUCCEEDED(folder->GetFolders(0, subs.Put())) && subs) {
        LONG n = 0;
        subs->get_Count(&n);
        for (LONG i = 1; i <= n; ++i) {
            VARIANT index;
            VariantInit(&index);
            index.vt = VT_I4;
            index.lVal = i;
            ComPtr<ITaskFolder> sub;
            HRESULT hr = subs->get_Item(index, sub.Put());
            VariantClear(&index);
            if (SUCCEEDED(hr) && sub) WalkTasks(out, sub.p, depth + 1, count);
        }
    }
}

void ScanTasks(Snapshot& out) {
    ComPtr<ITaskService> service;
    HRESULT hr = CoCreateInstance(CLSID_TaskScheduler, nullptr, CLSCTX_INPROC_SERVER, IID_ITaskService, reinterpret_cast<void**>(service.Put()));
    if (FAILED(hr) || !service) {
        out.warning = L"Task Scheduler could not be opened, so sign-in and startup tasks are missing from this list.";
        AddLocation(out, L"Task Scheduler", L"Logon and boot tasks", L"Scheduled tasks that run at sign-in or at startup.", 0);
        return;
    }
    VARIANT empty;
    VariantInit(&empty);
    hr = service->Connect(empty, empty, empty, empty);
    if (FAILED(hr)) {
        out.warning = L"Task Scheduler refused the connection. Sign-in and startup tasks are missing from this list.";
        AddLocation(out, L"Task Scheduler", L"Logon and boot tasks", L"Scheduled tasks that run at sign-in or at startup.", 0);
        return;
    }
    ComPtr<ITaskFolder> root;
    BSTR rootName = SysAllocString(L"\\");
    hr = service->GetFolder(rootName, root.Put());
    SysFreeString(rootName);
    if (FAILED(hr) || !root) {
        out.warning = L"Task Scheduler folders could not be read.";
        AddLocation(out, L"Task Scheduler", L"Logon and boot tasks", L"Scheduled tasks that run at sign-in or at startup.", 0);
        return;
    }
    int count = 0;
    WalkTasks(out, root.p, 0, count);
    AddLocation(out, L"Task Scheduler", L"Logon and boot tasks", L"Scheduled tasks that run at sign-in or at startup. Windows component tasks can be shown from the toolbar.", count);
}

struct ServiceMark {
    std::wstring name;
    bool delayed = false;
};

std::vector<ServiceMark> ReadServiceBook() {
    std::vector<ServiceMark> marks;
    HKEY key = nullptr;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\WindowsL\\Services", 0, KEY_READ, &key) != ERROR_SUCCESS) return marks;
    wchar_t name[256];
    for (DWORD index = 0;;) {
        DWORD nameLen = 256;
        DWORD type = 0;
        DWORD value = 0;
        DWORD cb = sizeof(value);
        LONG rc = RegEnumValueW(key, index, name, &nameLen, nullptr, &type, reinterpret_cast<BYTE*>(&value), &cb);
        if (rc != ERROR_SUCCESS) break;
        ++index;
        if (type != REG_DWORD || nameLen == 0) continue;
        ServiceMark mark;
        mark.name = name;
        mark.delayed = value != 0;
        marks.push_back(std::move(mark));
    }
    RegCloseKey(key);
    return marks;
}

bool ServiceSeen(const std::vector<std::wstring>& seen, const std::wstring& name) {
    for (const std::wstring& item : seen)
        if (_wcsicmp(item.c_str(), name.c_str()) == 0) return true;
    return false;
}

bool QueryService(SC_HANDLE scm, const wchar_t* name, std::vector<BYTE>& cfg, bool& delayed) {
    delayed = false;
    cfg.clear();
    SC_HANDLE svc = OpenServiceW(scm, name, SERVICE_QUERY_CONFIG);
    if (!svc) return false;
    DWORD need = 0;
    QueryServiceConfigW(svc, nullptr, 0, &need);
    if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || need < sizeof(QUERY_SERVICE_CONFIGW)) {
        CloseServiceHandle(svc);
        return false;
    }
    cfg.resize(need);
    if (!QueryServiceConfigW(svc, reinterpret_cast<QUERY_SERVICE_CONFIGW*>(cfg.data()), need, &need)) {
        CloseServiceHandle(svc);
        return false;
    }
    SERVICE_DELAYED_AUTO_START_INFO info{};
    DWORD got = 0;
    if (QueryServiceConfig2W(svc, SERVICE_CONFIG_DELAYED_AUTO_START_INFO, reinterpret_cast<BYTE*>(&info), sizeof(info), &got))
        delayed = info.fDelayedAutostart != FALSE;
    CloseServiceHandle(svc);
    return true;
}

void AddServiceItem(Snapshot& out, const wchar_t* serviceName, const wchar_t* displayName, const QUERY_SERVICE_CONFIGW* cfg, bool delayed) {
    Item item;
    item.kind = Kind::Service;
    item.toggle = ToggleKind::Service;
    item.canToggle = true;
    item.valueName = serviceName;
    item.name = (displayName && displayName[0]) ? displayName : serviceName;
    item.enabled = cfg->dwStartType == SERVICE_AUTO_START;
    item.delayed = delayed;
    if (item.enabled) item.trigger = delayed ? L"Automatic, delayed" : L"Automatic";
    else if (cfg->dwStartType == SERVICE_DISABLED) item.trigger = L"Disabled";
    else item.trigger = L"Manual";
    item.account = cfg->lpServiceStartName ? cfg->lpServiceStartName : L"";
    item.scope = item.account.empty() ? L"Service" : item.account;
    item.command = cfg->lpBinaryPathName ? cfg->lpBinaryPathName : L"";
    item.exe = ExeFromCommand(NormalizeImage(item.command));
    item.location = std::wstring(L"HKLM\\SYSTEM\\CurrentControlSet\\Services\\") + serviceName;
    item.approved = item.enabled ? L"auto" : L"manual";
    item.toggleHint = L"Automatic service. Turning it off sets the start type to Manual so it no longer starts with Windows. Turning it back on restores Automatic. This often requires administrator rights.";
    Finish(item);
    out.items.push_back(std::move(item));
}

void ScanServices(Snapshot& out) {
    const wchar_t* title = L"Automatic services";
    const wchar_t* purpose = L"Windows services set to start automatically. Shown from the Services switch.";
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE);
    if (!scm) {
        if (!out.warning.empty()) out.warning += L" ";
        out.warning += L"Services could not be opened.";
        AddLocation(out, title, L"HKLM\\SYSTEM\\CurrentControlSet\\Services", purpose, 0);
        return;
    }

    std::vector<ServiceMark> book = ReadServiceBook();
    std::vector<std::wstring> seen;
    std::vector<BYTE> buf(64 * 1024);
    DWORD resume = 0;
    int count = 0;
    for (;;) {
        DWORD bytes = 0;
        DWORD n = 0;
        BOOL ok = EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL, buf.data(), static_cast<DWORD>(buf.size()),
                                        &bytes, &n, &resume, nullptr);
        DWORD err = ok ? ERROR_SUCCESS : GetLastError();
        if (!ok && err == ERROR_MORE_DATA && n == 0 && bytes > buf.size()) {
            buf.resize(bytes + 4096);
            resume = 0;
            continue;
        }
        auto* rows = reinterpret_cast<ENUM_SERVICE_STATUS_PROCESSW*>(buf.data());
        for (DWORD i = 0; i < n; ++i) {
            bool delayed = false;
            std::vector<BYTE> cfg;
            if (!QueryService(scm, rows[i].lpServiceName, cfg, delayed)) continue;
            auto* q = reinterpret_cast<QUERY_SERVICE_CONFIGW*>(cfg.data());
            seen.emplace_back(rows[i].lpServiceName);
            bool tracked = false;
            bool bookDelayed = false;
            for (const ServiceMark& mark : book) {
                if (_wcsicmp(mark.name.c_str(), rows[i].lpServiceName) == 0) {
                    tracked = true;
                    bookDelayed = mark.delayed;
                    break;
                }
            }
            if (q->dwStartType != SERVICE_AUTO_START && !tracked) continue;
            if (q->dwStartType != SERVICE_AUTO_START) delayed = bookDelayed;
            AddServiceItem(out, rows[i].lpServiceName, rows[i].lpDisplayName, q, delayed);
            ++count;
        }
        if (ok || err != ERROR_MORE_DATA) break;
    }

    for (const ServiceMark& mark : book) {
        if (ServiceSeen(seen, mark.name)) continue;
        bool delayed = false;
        std::vector<BYTE> cfg;
        if (!QueryService(scm, mark.name.c_str(), cfg, delayed)) continue;
        auto* q = reinterpret_cast<QUERY_SERVICE_CONFIGW*>(cfg.data());
        if (q->dwStartType == SERVICE_AUTO_START) continue;
        AddServiceItem(out, mark.name.c_str(), mark.name.c_str(), q, mark.delayed);
        ++count;
    }

    CloseServiceHandle(scm);
    AddLocation(out, title, L"HKLM\\SYSTEM\\CurrentControlSet\\Services", purpose, count);
}

void AddApprovedLocation(Snapshot& out, HKEY hive, const wchar_t* sub, const wchar_t* title) {
    std::wstring path = std::wstring(L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\") + sub;
    int count = CountValues(hive, path.c_str());
    AddLocation(out, title, std::wstring(HivePrefix(hive)) + path,
                L"Where Windows stores the on/off switch for startup entries.", count);
}

}  // namespace

void ScanStartup(Snapshot& out) {
    out.items.clear();
    out.locations.clear();
    out.summary.clear();
    out.warning.clear();
    g_signerCache.clear();
    g_hashCache.clear();
    ComInit com;

    const wchar_t* runHint = L"Uses StartupApproved, the same on/off switch as Task Manager.";
    const wchar_t* onceHint = L"RunOnce runs a single time and then Windows removes it. WindowsL does not switch it.";
    const wchar_t* policyHint = L"Policy entries are enforced for this PC. WindowsL does not switch them.";
    const wchar_t* legacyHint = L"Old RunServices entries are only listed. WindowsL does not switch them.";

    ScanRunKey(out, HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Run", L"Run", Kind::Run, L"Current user",
               L"Current user Run", L"Programs that start when you sign in.", runHint);
    ScanRunKey(out, HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce", nullptr, Kind::RunOnce, L"Current user",
               L"Current user RunOnce", L"Programs that run once at the next sign-in.", onceHint);
    ScanRunKey(out, HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\Run", nullptr, Kind::Policy,
               L"Current user", L"Current user policy Run", L"Sign-in programs enforced by policy.", policyHint);
    ScanRunKey(out, HKEY_LOCAL_MACHINE, L"Software\\Microsoft\\Windows\\CurrentVersion\\Run", L"Run", Kind::Run, L"All users",
               L"All users Run", L"Programs that start for every user at sign-in.", runHint);
    ScanRunKey(out, HKEY_LOCAL_MACHINE, L"Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce", nullptr, Kind::RunOnce, L"All users",
               L"All users RunOnce", L"Programs that run once at the next sign-in for this PC.", onceHint);
    ScanRunKey(out, HKEY_LOCAL_MACHINE, L"Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run", L"Run32", Kind::Run, L"All users, 32-bit",
               L"32-bit Run", L"32-bit programs that start for every user at sign-in.", runHint);
    ScanRunKey(out, HKEY_LOCAL_MACHINE, L"Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\RunOnce", nullptr, Kind::RunOnce,
               L"All users, 32-bit", L"32-bit RunOnce", L"32-bit programs that run once at the next sign-in.", onceHint);
    ScanRunKey(out, HKEY_LOCAL_MACHINE, L"Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\Run", nullptr, Kind::Policy,
               L"All users", L"All users policy Run", L"Sign-in programs enforced for every user.", policyHint);
    ScanRunKey(out, HKEY_LOCAL_MACHINE, L"Software\\Microsoft\\Windows\\CurrentVersion\\RunServices", nullptr, Kind::Legacy, L"All users",
               L"RunServices", L"Legacy service-start entries from older Windows.", legacyHint);
    ScanRunKey(out, HKEY_LOCAL_MACHINE, L"Software\\Microsoft\\Windows\\CurrentVersion\\RunServicesOnce", nullptr, Kind::Legacy, L"All users",
               L"RunServicesOnce", L"Legacy one-time service-start entries.", legacyHint);

    AddApprovedLocation(out, HKEY_CURRENT_USER, L"Run", L"Your StartupApproved Run");
    AddApprovedLocation(out, HKEY_CURRENT_USER, L"Run32", L"Your StartupApproved Run32");
    AddApprovedLocation(out, HKEY_CURRENT_USER, L"StartupFolder", L"Your StartupApproved folder");
    AddApprovedLocation(out, HKEY_LOCAL_MACHINE, L"Run", L"Machine StartupApproved Run");
    AddApprovedLocation(out, HKEY_LOCAL_MACHINE, L"Run32", L"Machine StartupApproved Run32");
    AddApprovedLocation(out, HKEY_LOCAL_MACHINE, L"StartupFolder", L"Machine StartupApproved folder");

    ScanStartupFolder(out, FOLDERID_Startup, HKEY_CURRENT_USER, L"Current user", L"Your Startup folder",
                      L"Shortcuts and programs in your personal Startup folder.");
    ScanStartupFolder(out, FOLDERID_CommonStartup, HKEY_LOCAL_MACHINE, L"All users", L"Common Startup folder",
                      L"Shortcuts and programs that start for every user.");
    ScanPackages(out);
    ScanTasks(out);
    ScanServices(out);

    int on = 0;
    int off = 0;
    int missing = 0;
    int services = 0;
    for (const Item& item : out.items) {
        if (item.kind == Kind::Service) ++services;
        if (item.enabled) ++on;
        else ++off;
        if (item.missing) ++missing;
    }
    int startup = static_cast<int>(out.items.size()) - services;
    out.summary = std::to_wstring(startup) + L" startup entries, " + std::to_wstring(services) + L" services, " +
                  std::to_wstring(on) + L" on, " + std::to_wstring(off) + L" off, " + std::to_wstring(missing) + L" missing a file";
}
