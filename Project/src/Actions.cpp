#include "Util.h"

#include <taskschd.h>
#include <winsvc.h>

#include <algorithm>
#include <cstring>

namespace {

struct Bstr {
    BSTR p = nullptr;
    explicit Bstr(const wchar_t* text) : p(SysAllocString(text ? text : L"")) {}
    explicit Bstr(const std::wstring& text) : p(SysAllocString(text.c_str())) {}
    ~Bstr() {
        if (p) SysFreeString(p);
    }
    Bstr(const Bstr&) = delete;
    Bstr& operator=(const Bstr&) = delete;
    operator BSTR() const { return p; }
};

VARIANT EmptyVar() {
    VARIANT value;
    VariantInit(&value);
    return value;
}

bool Denied(HRESULT hr) {
    return hr == E_ACCESSDENIED || hr == HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED);
}

std::wstring DenyOr(HRESULT hr, const wchar_t* prefix) {
    std::wstring text = prefix;
    if (Denied(hr)) text += L" Run WindowsL as administrator and try again.";
    text += L" ";
    text += SystemMessage(hr);
    return text;
}

HRESULT SetApproved(Item& item, bool enabled, std::wstring& error) {
    if (item.approvedSub.empty()) {
        error = L"This entry has no StartupApproved switch.";
        return E_INVALIDARG;
    }
    std::wstring path = L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\" + item.approvedSub;
    HKEY key = nullptr;
    LONG rc = RegCreateKeyExW(item.hive, path.c_str(), 0, nullptr, 0, KEY_SET_VALUE, nullptr, &key, nullptr);
    if (rc != ERROR_SUCCESS) {
        error = DenyOr(HRESULT_FROM_WIN32(rc), L"Windows did not open the on/off switch.");
        return HRESULT_FROM_WIN32(rc);
    }
    BYTE blob[12] = {};
    DWORD state = enabled ? 2u : 3u;
    memcpy(blob, &state, sizeof(state));
    if (!enabled) {
        FILETIME now{};
        GetSystemTimeAsFileTime(&now);
        memcpy(blob + 4, &now, sizeof(now));
    }
    rc = RegSetValueExW(key, item.valueName.c_str(), 0, REG_BINARY, blob, sizeof(blob));
    RegCloseKey(key);
    if (rc != ERROR_SUCCESS) {
        error = DenyOr(HRESULT_FROM_WIN32(rc), L"Windows did not save the on/off switch.");
        return HRESULT_FROM_WIN32(rc);
    }
    item.enabled = enabled;
    item.approved = enabled ? L"02 on" : L"03 off";
    static const wchar_t* digits = L"0123456789ABCDEF";
    item.approvedHex.clear();
    for (BYTE byte : blob) {
        if (!item.approvedHex.empty()) item.approvedHex.push_back(L' ');
        item.approvedHex.push_back(digits[byte >> 4]);
        item.approvedHex.push_back(digits[byte & 0x0F]);
    }
    if (!enabled) {
        FILETIME ft{};
        memcpy(&ft, blob + 4, sizeof(ft));
        FILETIME local{};
        SYSTEMTIME st{};
        if (FileTimeToLocalFileTime(&ft, &local) && FileTimeToSystemTime(&local, &st)) {
            wchar_t buf[64];
            swprintf(buf, 64, L"%04u-%02u-%02u %02u:%02u", st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute);
            item.approved += L" - ";
            item.approved += buf;
        }
    }
    return S_OK;
}

HRESULT SetPackage(Item& item, bool enabled, std::wstring& error) {
    if (item.runSubkey.empty()) {
        error = L"This packaged startup task has no state key.";
        return E_INVALIDARG;
    }
    HKEY key = nullptr;
    LONG rc = RegOpenKeyExW(HKEY_CURRENT_USER, item.runSubkey.c_str(), 0, KEY_SET_VALUE, &key);
    if (rc != ERROR_SUCCESS) {
        error = DenyOr(HRESULT_FROM_WIN32(rc), L"Windows did not open the packaged startup task.");
        return HRESULT_FROM_WIN32(rc);
    }
    DWORD state = enabled ? 2u : 1u;
    rc = RegSetValueExW(key, L"State", 0, REG_DWORD, reinterpret_cast<const BYTE*>(&state), sizeof(state));
    RegCloseKey(key);
    if (rc != ERROR_SUCCESS) {
        error = DenyOr(HRESULT_FROM_WIN32(rc), L"Windows did not save the packaged startup task.");
        return HRESULT_FROM_WIN32(rc);
    }
    item.enabled = enabled;
    item.approved = enabled ? L"state 2 on" : L"state 1 off";
    item.approvedHex = enabled ? L"02" : L"01";
    return S_OK;
}

const wchar_t* kServiceBook = L"Software\\WindowsL\\Services";

void WriteServiceBook(const std::wstring& name, bool delayed) {
    HKEY key = nullptr;
    if (RegCreateKeyExW(HKEY_CURRENT_USER, kServiceBook, 0, nullptr, 0, KEY_SET_VALUE, nullptr, &key, nullptr) != ERROR_SUCCESS) return;
    DWORD value = delayed ? 1u : 0u;
    RegSetValueExW(key, name.c_str(), 0, REG_DWORD, reinterpret_cast<const BYTE*>(&value), sizeof(value));
    RegCloseKey(key);
}

void DeleteServiceBook(const std::wstring& name) {
    HKEY key = nullptr;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, kServiceBook, 0, KEY_SET_VALUE, &key) != ERROR_SUCCESS) return;
    RegDeleteValueW(key, name.c_str());
    RegCloseKey(key);
}

HRESULT SetService(Item& item, bool enabled, std::wstring& error) {
    if (item.valueName.empty()) {
        error = L"This service has no service name.";
        return E_INVALIDARG;
    }
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) {
        DWORD err = GetLastError();
        error = DenyOr(HRESULT_FROM_WIN32(err), L"The service list could not be opened.");
        return HRESULT_FROM_WIN32(err);
    }
    SC_HANDLE svc = OpenServiceW(scm, item.valueName.c_str(), SERVICE_CHANGE_CONFIG | SERVICE_QUERY_CONFIG);
    if (!svc) {
        DWORD err = GetLastError();
        CloseServiceHandle(scm);
        error = DenyOr(HRESULT_FROM_WIN32(err), L"The service could not be opened.");
        return HRESULT_FROM_WIN32(err);
    }
    if (!enabled) WriteServiceBook(item.valueName, item.delayed);
    BOOL ok = ChangeServiceConfigW(svc, SERVICE_NO_CHANGE, enabled ? SERVICE_AUTO_START : SERVICE_DEMAND_START, SERVICE_NO_CHANGE, nullptr,
                                   nullptr, nullptr, nullptr, nullptr, nullptr, nullptr);
    if (!ok) {
        DWORD err = GetLastError();
        if (!enabled) DeleteServiceBook(item.valueName);
        CloseServiceHandle(svc);
        CloseServiceHandle(scm);
        error = DenyOr(HRESULT_FROM_WIN32(err), L"The service start type was not changed.");
        return HRESULT_FROM_WIN32(err);
    }
    if (enabled && item.delayed) {
        SERVICE_DELAYED_AUTO_START_INFO info{};
        info.fDelayedAutostart = TRUE;
        if (!ChangeServiceConfig2W(svc, SERVICE_CONFIG_DELAYED_AUTO_START_INFO, &info)) item.delayed = false;
    }
    if (enabled) DeleteServiceBook(item.valueName);
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    item.enabled = enabled;
    item.trigger = enabled ? (item.delayed ? L"Automatic, delayed" : L"Automatic") : L"Manual";
    item.approved = enabled ? L"auto" : L"manual";
    return S_OK;
}

HRESULT SetTask(const Item& item, bool enabled, std::wstring& error) {
    ComInit com;
    ComPtr<ITaskService> service;
    HRESULT hr = CoCreateInstance(CLSID_TaskScheduler, nullptr, CLSCTX_INPROC_SERVER, IID_ITaskService, reinterpret_cast<void**>(service.Put()));
    if (FAILED(hr) || !service) {
        error = DenyOr(hr, L"Task Scheduler did not open.");
        return FAILED(hr) ? hr : E_FAIL;
    }
    VARIANT empty = EmptyVar();
    hr = service->Connect(empty, empty, empty, empty);
    if (FAILED(hr)) {
        error = DenyOr(hr, L"Task Scheduler refused the connection.");
        return hr;
    }
    std::wstring folderPath = item.taskFolder.empty() ? L"\\" : item.taskFolder;
    ComPtr<ITaskFolder> folder;
    hr = service->GetFolder(Bstr(folderPath), folder.Put());
    if (FAILED(hr) || !folder) {
        error = DenyOr(hr, L"The task folder could not be opened.");
        return FAILED(hr) ? hr : E_FAIL;
    }
    ComPtr<IRegisteredTask> task;
    hr = folder->GetTask(Bstr(item.taskName), task.Put());
    if (FAILED(hr) || !task) {
        error = DenyOr(hr, L"The scheduled task could not be opened.");
        return FAILED(hr) ? hr : E_FAIL;
    }
    hr = task->put_Enabled(enabled ? VARIANT_TRUE : VARIANT_FALSE);
    if (FAILED(hr)) {
        error = DenyOr(hr, L"The scheduled task was not changed.");
        return hr;
    }
    return S_OK;
}

bool BadTaskName(const std::wstring& name) {
    if (name.empty() || name.size() > 200) return true;
    if (name == L"." || name == L"..") return true;
    return name.find_first_of(L"\\/:*?\"<>|") != std::wstring::npos;
}

HRESULT RegisterCreated(ITaskFolder* folder, ITaskDefinition* def, const std::wstring& name, bool atBoot, std::wstring& error) {
    VARIANT empty = EmptyVar();
    VARIANT user = EmptyVar();
    if (atBoot) {
        user.vt = VT_BSTR;
        user.bstrVal = SysAllocString(L"SYSTEM");
    }
    ComPtr<IRegisteredTask> registered;
    TASK_LOGON_TYPE logon = atBoot ? TASK_LOGON_SERVICE_ACCOUNT : TASK_LOGON_INTERACTIVE_TOKEN;
    HRESULT hr = folder->RegisterTaskDefinition(Bstr(name), def, TASK_CREATE_OR_UPDATE, user, empty, logon, empty, registered.Put());
    VariantClear(&user);
    if (FAILED(hr)) error = DenyOr(hr, atBoot ? L"The startup task was not created." : L"The sign-in task was not created.");
    return hr;
}

}  // namespace

HRESULT SetItemEnabled(Item& item, bool enabled, std::wstring& error) {
    error.clear();
    if (!item.canToggle) {
        error = item.toggleHint.empty() ? L"This entry cannot be switched." : item.toggleHint;
        return E_ACCESSDENIED;
    }
    switch (item.toggle) {
    case ToggleKind::Approved:
        return SetApproved(item, enabled, error);
    case ToggleKind::PackageState:
        return SetPackage(item, enabled, error);
    case ToggleKind::Task:
        return SetTask(item, enabled, error);
    case ToggleKind::Service:
        return SetService(item, enabled, error);
    default:
        error = L"This entry cannot be switched.";
        return E_NOTIMPL;
    }
}

HRESULT CreateStartupTask(const std::wstring& name, const std::wstring& exe, const std::wstring& args, bool atBoot, std::wstring& error) {
    error.clear();
    std::wstring taskName = Trim(name);
    std::wstring program = Unquote(Trim(exe));
    std::wstring arguments = Trim(args);
    if (BadTaskName(taskName)) {
        error = L"Use a name without \\ / : * ? \" < > |.";
        return E_INVALIDARG;
    }
    if (program.empty() || !FileExists(program)) {
        error = L"Choose a program that is on this PC.";
        return E_INVALIDARG;
    }

    ComInit com;
    ComPtr<ITaskService> service;
    HRESULT hr = CoCreateInstance(CLSID_TaskScheduler, nullptr, CLSCTX_INPROC_SERVER, IID_ITaskService, reinterpret_cast<void**>(service.Put()));
    if (FAILED(hr) || !service) {
        error = DenyOr(FAILED(hr) ? hr : E_FAIL, L"Task Scheduler did not open.");
        return FAILED(hr) ? hr : E_FAIL;
    }
    VARIANT empty = EmptyVar();
    hr = service->Connect(empty, empty, empty, empty);
    if (FAILED(hr)) {
        error = DenyOr(hr, L"Task Scheduler refused the connection.");
        return hr;
    }

    ComPtr<ITaskFolder> root;
    hr = service->GetFolder(Bstr(L"\\"), root.Put());
    if (FAILED(hr) || !root) {
        error = DenyOr(FAILED(hr) ? hr : E_FAIL, L"The task folder could not be opened.");
        return FAILED(hr) ? hr : E_FAIL;
    }
    ComPtr<ITaskFolder> folder;
    hr = root->GetFolder(Bstr(L"\\WindowsL"), folder.Put());
    if (FAILED(hr)) hr = root->CreateFolder(Bstr(L"WindowsL"), empty, folder.Put());
    if (FAILED(hr) || !folder) {
        error = DenyOr(FAILED(hr) ? hr : E_FAIL, L"The WindowsL task folder was not created.");
        return FAILED(hr) ? hr : E_FAIL;
    }

    ComPtr<ITaskDefinition> def;
    hr = service->NewTask(0, def.Put());
    if (FAILED(hr) || !def) {
        error = DenyOr(FAILED(hr) ? hr : E_FAIL, L"A new task could not be started.");
        return FAILED(hr) ? hr : E_FAIL;
    }

    ComPtr<IRegistrationInfo> info;
    if (SUCCEEDED(def->get_RegistrationInfo(info.Put())) && info) {
        info->put_Author(Bstr(L"WindowsL"));
        info->put_Description(Bstr(L"Created from WindowsL"));
    }

    ComPtr<IPrincipal> principal;
    if (SUCCEEDED(def->get_Principal(principal.Put())) && principal) {
        if (atBoot) {
            principal->put_UserId(Bstr(L"SYSTEM"));
            principal->put_LogonType(TASK_LOGON_SERVICE_ACCOUNT);
            principal->put_RunLevel(TASK_RUNLEVEL_HIGHEST);
        } else {
            principal->put_UserId(Bstr(CurrentUserSam()));
            principal->put_LogonType(TASK_LOGON_INTERACTIVE_TOKEN);
            principal->put_RunLevel(TASK_RUNLEVEL_LUA);
        }
    }

    ComPtr<ITaskSettings> settings;
    if (SUCCEEDED(def->get_Settings(settings.Put())) && settings) {
        settings->put_Enabled(VARIANT_TRUE);
        settings->put_AllowDemandStart(VARIANT_TRUE);
        settings->put_DisallowStartIfOnBatteries(VARIANT_FALSE);
        settings->put_StopIfGoingOnBatteries(VARIANT_FALSE);
        settings->put_StartWhenAvailable(VARIANT_TRUE);
        settings->put_ExecutionTimeLimit(Bstr(L"PT0S"));
        settings->put_MultipleInstances(TASK_INSTANCES_IGNORE_NEW);
    }

    ComPtr<ITriggerCollection> triggers;
    hr = def->get_Triggers(triggers.Put());
    if (FAILED(hr) || !triggers) {
        error = L"The task trigger could not be set.";
        return FAILED(hr) ? hr : E_FAIL;
    }
    ComPtr<ITrigger> trigger;
    hr = triggers->Create(atBoot ? TASK_TRIGGER_BOOT : TASK_TRIGGER_LOGON, trigger.Put());
    if (FAILED(hr) || !trigger) {
        error = L"The task trigger could not be created.";
        return FAILED(hr) ? hr : E_FAIL;
    }
    if (!atBoot) {
        ComPtr<ILogonTrigger> logon;
        if (SUCCEEDED(trigger->QueryInterface(IID_ILogonTrigger, reinterpret_cast<void**>(logon.Put()))) && logon)
            logon->put_UserId(Bstr(CurrentUserSam()));
    }

    ComPtr<IActionCollection> actions;
    hr = def->get_Actions(actions.Put());
    if (FAILED(hr) || !actions) {
        error = L"The program action could not be set.";
        return FAILED(hr) ? hr : E_FAIL;
    }
    ComPtr<IAction> action;
    hr = actions->Create(TASK_ACTION_EXEC, action.Put());
    if (FAILED(hr) || !action) {
        error = L"The program action could not be created.";
        return FAILED(hr) ? hr : E_FAIL;
    }
    ComPtr<IExecAction> exec;
    hr = action->QueryInterface(IID_IExecAction, reinterpret_cast<void**>(exec.Put()));
    if (FAILED(hr) || !exec) {
        error = L"The program action could not be prepared.";
        return FAILED(hr) ? hr : E_FAIL;
    }
    exec->put_Path(Bstr(program));
    if (!arguments.empty()) exec->put_Arguments(Bstr(arguments));

    return RegisterCreated(folder.p, def.p, taskName, atBoot, error);
}

namespace {

const wchar_t* kRunKey = L"Software\\Microsoft\\Windows\\CurrentVersion\\Run";
const wchar_t* kApprovedKey = L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\Run";
const wchar_t* kBookKey = L"Software\\WindowsL\\Injected";

bool AlreadyInSettings(const Item& item) {
    return item.kind == Kind::Run || item.kind == Kind::Folder || item.kind == Kind::Package;
}

bool IsInjectedName(const std::wstring& name) {
    return name.find(L"  [ON · ") != std::wstring::npos || name.find(L"  [OFF · ") != std::wstring::npos;
}

const wchar_t* KindTag(Kind kind) {
    switch (kind) {
    case Kind::Task: return L"task";
    case Kind::RunOnce: return L"run once";
    case Kind::Policy: return L"policy";
    case Kind::Legacy: return L"legacy";
    case Kind::Service: return L"service";
    default: return L"startup";
    }
}

std::wstring SanitizeName(std::wstring name) {
    if (name.empty()) name = L"entry";
    for (wchar_t& ch : name) {
        if (ch < 32 || ch == L'\\') ch = L' ';
    }
    name = Trim(name);
    if (name.size() > 160) name.resize(160);
    if (name.empty()) name = L"entry";
    return name;
}

std::wstring ItemCommand(const Item& item) {
    std::wstring command = Trim(item.command);
    if (command == L"(no program)" || command == L"Packaged startup task") command.clear();
    if (command.empty()) command = Trim(item.exe);
    return command;
}

std::vector<std::wstring> ReadNameList(HKEY key) {
    DWORD bytes = 0;
    if (RegGetValueW(key, nullptr, L"Names", RRF_RT_REG_MULTI_SZ, nullptr, nullptr, &bytes) != ERROR_SUCCESS || bytes < sizeof(wchar_t))
        return {};
    std::vector<wchar_t> buffer(bytes / sizeof(wchar_t) + 2);
    if (RegGetValueW(key, nullptr, L"Names", RRF_RT_REG_MULTI_SZ, nullptr, buffer.data(), &bytes) != ERROR_SUCCESS)
        return {};
    std::vector<std::wstring> names;
    for (const wchar_t* cursor = buffer.data(); cursor && *cursor; cursor += wcslen(cursor) + 1)
        names.emplace_back(cursor);
    return names;
}

void WriteDisabled(HKEY approved, const std::wstring& name) {
    BYTE blob[12] = {};
    DWORD state = 3;
    memcpy(blob, &state, sizeof(state));
    FILETIME now{};
    GetSystemTimeAsFileTime(&now);
    memcpy(blob + 4, &now, sizeof(now));
    RegSetValueExW(approved, name.c_str(), 0, REG_BINARY, blob, sizeof(blob));
}

}  // namespace

HRESULT InjectNativeStartup(const Snapshot& snap, int& written, int& already, int& skipped, std::wstring& error) {
    written = 0;
    already = 0;
    skipped = 0;
    error.clear();

    HKEY book = nullptr;
    if (RegCreateKeyExW(HKEY_CURRENT_USER, kBookKey, 0, nullptr, 0, KEY_READ | KEY_SET_VALUE, nullptr, &book, nullptr) != ERROR_SUCCESS)
        book = nullptr;
    std::vector<std::wstring> previous;
    if (book) previous = ReadNameList(book);

    HKEY run = nullptr;
    LONG rc = RegCreateKeyExW(HKEY_CURRENT_USER, kRunKey, 0, nullptr, 0, KEY_SET_VALUE | KEY_QUERY_VALUE, nullptr, &run, nullptr);
    if (rc != ERROR_SUCCESS) {
        if (book) RegCloseKey(book);
        error = L"Windows did not open the startup list that Settings uses.";
        return HRESULT_FROM_WIN32(rc);
    }
    HKEY approved = nullptr;
    rc = RegCreateKeyExW(HKEY_CURRENT_USER, kApprovedKey, 0, nullptr, 0, KEY_SET_VALUE, nullptr, &approved, nullptr);
    if (rc != ERROR_SUCCESS) {
        RegCloseKey(run);
        if (book) RegCloseKey(book);
        error = L"Windows did not open the startup on/off list.";
        return HRESULT_FROM_WIN32(rc);
    }

    for (const std::wstring& name : previous) {
        RegDeleteValueW(run, name.c_str());
        RegDeleteValueW(approved, name.c_str());
    }

    std::vector<std::wstring> created;
    for (const Item& item : snap.items) {
        if (IsInjectedName(item.name)) continue;
        if (item.kind == Kind::Service) continue;
        if (AlreadyInSettings(item)) {
            ++already;
            continue;
        }
        std::wstring command = ItemCommand(item);
        if (command.empty()) {
            ++skipped;
            continue;
        }
        std::wstring label = SanitizeName(item.name) + L"  [" + (item.enabled ? L"ON" : L"OFF") + L" · " + KindTag(item.kind) + L"]";
        std::wstring unique = label;
        int suffix = 2;
        while (std::find(created.begin(), created.end(), unique) != created.end())
            unique = label + L" #" + std::to_wstring(suffix++);
        rc = RegSetValueExW(run, unique.c_str(), 0, REG_SZ, reinterpret_cast<const BYTE*>(command.c_str()),
                            static_cast<DWORD>((command.size() + 1) * sizeof(wchar_t)));
        if (rc != ERROR_SUCCESS) {
            ++skipped;
            continue;
        }
        WriteDisabled(approved, unique);
        created.push_back(std::move(unique));
        ++written;
    }

    if (book) {
        std::wstring packed;
        for (const std::wstring& name : created) {
            packed += name;
            packed.push_back(L'\0');
        }
        packed.push_back(L'\0');
        RegSetValueExW(book, L"Names", 0, REG_MULTI_SZ, reinterpret_cast<const BYTE*>(packed.c_str()),
                       static_cast<DWORD>(packed.size() * sizeof(wchar_t)));
        RegCloseKey(book);
    }
    RegCloseKey(approved);
    RegCloseKey(run);
    return S_OK;
}
