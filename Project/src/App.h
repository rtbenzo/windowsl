#pragma once

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef _WIN32_IE
#define _WIN32_IE 0x0600
#endif
#include <windows.h>
#ifdef small
#undef small
#endif

#include <string>
#include <utility>
#include <vector>

// Registry locations WindowsL reads on purpose:
//   HKCU\Software\Microsoft\Windows\CurrentVersion\Run
//   HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce
//   HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run
//   HKLM\Software\Microsoft\Windows\CurrentVersion\Run
//   HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce
//   HKLM\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run
//   HKLM\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce
//   HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run
//   HKLM\Software\Microsoft\Windows\CurrentVersion\RunServices
//   HKLM\Software\Microsoft\Windows\CurrentVersion\RunServicesOnce
//   HKCU and HKLM \...\Explorer\StartupApproved\Run, Run32, and StartupFolder
//   Per-user and common Startup folders
//   Packaged startup tasks under AppModel\SystemAppData\*\StartupTasks
//   Task Scheduler, through ITaskService (logon and boot tasks are part of Startup)

enum class Kind { Run, RunOnce, Policy, Folder, Task, Package, Legacy, Service };

enum class ToggleKind { None, Approved, PackageState, Task, Service };

struct Detail {
    std::wstring label;
    std::wstring value;
};

struct Item {
    Kind kind = Kind::Run;
    ToggleKind toggle = ToggleKind::None;
    std::wstring name;
    std::wstring publisher;
    std::wstring location;
    std::wstring command;
    std::wstring exe;
    std::wstring scope;
    std::wstring trigger;
    std::wstring link;
    std::wstring signer;
    std::wstring sha256;
    std::wstring approved;
    std::wstring approvedHex;
    std::wstring account;
    std::wstring lastRun;
    std::wstring lastResult;
    std::wstring packageId;
    std::wstring toggleHint;
    bool enabled = true;
    bool canToggle = false;
    bool startupTask = false;
    bool atBoot = false;
    bool missing = false;
    bool expanded = false;
    bool elevated = false;
    bool delayed = false;
    HKEY hive = nullptr;
    std::wstring valueName;
    std::wstring approvedSub;
    std::wstring runSubkey;
    std::wstring taskFolder;
    std::wstring taskName;
    std::vector<Detail> details;
};

struct LocationRow {
    std::wstring title;
    std::wstring path;
    std::wstring purpose;
    int count = 0;
};

struct Snapshot {
    std::vector<Item> items;
    std::vector<LocationRow> locations;
    std::wstring summary;
    std::wstring warning;
};

void ScanStartup(Snapshot& out);
HRESULT SetItemEnabled(Item& item, bool enabled, std::wstring& error);
HRESULT CreateStartupTask(const std::wstring& name, const std::wstring& exe, const std::wstring& args, bool atBoot, std::wstring& error);
HRESULT InjectNativeStartup(const Snapshot& snap, int& written, int& already, int& skipped, std::wstring& error);
