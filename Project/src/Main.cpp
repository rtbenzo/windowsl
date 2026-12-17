#include "Util.h"

#include <commctrl.h>
#include <commdlg.h>
#include <shellapi.h>
#include <vector>

namespace {

constexpr COLORREF kBg = RGB(10, 14, 18);
constexpr COLORREF kPanel = RGB(16, 22, 30);
constexpr COLORREF kHeader = RGB(8, 12, 16);
constexpr COLORREF kText = RGB(220, 228, 236);
constexpr COLORREF kDim = RGB(137, 156, 173);
constexpr COLORREF kAccent = RGB(80, 196, 214);
constexpr COLORREF kOn = RGB(72, 201, 138);
constexpr COLORREF kOff = RGB(150, 160, 170);
constexpr COLORREF kMiss = RGB(224, 176, 72);
constexpr COLORREF kSelect = RGB(24, 58, 84);
constexpr COLORREF kEdit = RGB(14, 20, 28);

enum {
    ID_LIST = 1001,
    ID_REFRESH,
    ID_ENABLE,
    ID_DISABLE,
    ID_OPEN,
    ID_NEW,
    ID_SOURCES,
    ID_ADMIN,
    ID_INJECT,
    ID_WINDOWS,
    ID_SERVICES,
    ID_DETAIL,
    ID_STATUS,
    NT_NAME = 301,
    NT_EXE,
    NT_BROWSE,
    NT_ARGS,
    NT_BOOT,
    NT_OK,
    NT_CANCEL,
    NT_HINT
};

struct ToolBtn {
    int id;
    const wchar_t* text;
    int width;
    bool check;
    bool on;
    HWND hwnd;
};

struct NewState {
    bool ok = false;
};

HINSTANCE g_inst = nullptr;
HWND g_hwnd = nullptr;
HICON g_icon = nullptr;
HICON g_iconSm = nullptr;
HWND g_list = nullptr;
HWND g_detail = nullptr;
HWND g_status = nullptr;
HFONT g_ui = nullptr;
HFONT g_uiBold = nullptr;
HFONT g_title = nullptr;
HFONT g_small = nullptr;
HFONT g_mono = nullptr;
HBRUSH g_bg = nullptr;
HBRUSH g_panel = nullptr;
HBRUSH g_header = nullptr;
HBRUSH g_edit = nullptr;
HBRUSH g_accent = nullptr;
Snapshot g_snap;
std::wstring g_statusText;
bool g_suppress = false;
bool g_scanning = false;
bool g_showWindows = true;
bool g_showServices = true;

ToolBtn g_tools[] = {
    {ID_REFRESH, L"Refresh", 88, false, false, nullptr},
    {ID_ENABLE, L"Enable", 80, false, false, nullptr},
    {ID_DISABLE, L"Disable", 88, false, false, nullptr},
    {ID_OPEN, L"Locate", 80, false, false, nullptr},
    {ID_NEW, L"New task", 100, false, false, nullptr},
    {ID_SOURCES, L"Sources", 88, false, false, nullptr},
    {ID_INJECT, L"Inject native", 136, false, false, nullptr},
    {ID_ADMIN, L"As admin", 96, false, false, nullptr},
    {ID_WINDOWS, L"Win tasks", 108, true, true, nullptr},
    {ID_SERVICES, L"Services", 108, true, true, nullptr},
};

int S(HWND hwnd, int px) {
    UINT dpi = 96;
    auto fn = reinterpret_cast<UINT(WINAPI*)(HWND)>(GetProcAddress(GetModuleHandleW(L"user32.dll"), "GetDpiForWindow"));
    if (fn && hwnd) dpi = fn(hwnd);
    if (dpi == 0) dpi = 96;
    return MulDiv(px, static_cast<int>(dpi), 96);
}

void UseDarkTitle(HWND hwnd) {
    HMODULE dwm = LoadLibraryW(L"dwmapi.dll");
    if (!dwm) return;
    auto fn = reinterpret_cast<HRESULT(WINAPI*)(HWND, DWORD, LPCVOID, DWORD)>(GetProcAddress(dwm, "DwmSetWindowAttribute"));
    if (fn) {
        BOOL dark = TRUE;
        if (FAILED(fn(hwnd, 20, &dark, sizeof(dark)))) fn(hwnd, 19, &dark, sizeof(dark));
    }
    FreeLibrary(dwm);
}

void DarkScroll(HWND hwnd) {
    HMODULE ux = LoadLibraryW(L"uxtheme.dll");
    if (!ux) return;
    auto fn = reinterpret_cast<HRESULT(WINAPI*)(HWND, LPCWSTR, LPCWSTR)>(GetProcAddress(ux, "SetWindowTheme"));
    if (fn) fn(hwnd, L"DarkMode_Explorer", nullptr);
    FreeLibrary(ux);
}

HFONT MakeFont(HWND hwnd, int px, int weight, const wchar_t* face) {
    return CreateFontW(-S(hwnd, px), 0, 0, 0, weight, FALSE, FALSE, FALSE, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS,
                       CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_DONTCARE, face);
}

void TrashFont(HFONT& font) {
    if (font) {
        DeleteObject(font);
        font = nullptr;
    }
}

void RebuildFonts(HWND hwnd) {
    TrashFont(g_ui);
    TrashFont(g_uiBold);
    TrashFont(g_title);
    TrashFont(g_small);
    TrashFont(g_mono);
    g_ui = MakeFont(hwnd, 15, FW_NORMAL, L"Segoe UI");
    g_uiBold = MakeFont(hwnd, 15, FW_SEMIBOLD, L"Segoe UI");
    g_title = MakeFont(hwnd, 22, FW_SEMIBOLD, L"Segoe UI");
    g_small = MakeFont(hwnd, 12, FW_NORMAL, L"Segoe UI");
    g_mono = MakeFont(hwnd, 14, FW_NORMAL, L"Consolas");
    if (g_list) SendMessageW(g_list, WM_SETFONT, reinterpret_cast<WPARAM>(g_ui), TRUE);
    if (g_detail) SendMessageW(g_detail, WM_SETFONT, reinterpret_cast<WPARAM>(g_mono), TRUE);
    for (ToolBtn& button : g_tools) {
        if (button.hwnd) SendMessageW(button.hwnd, WM_SETFONT, reinterpret_cast<WPARAM>(g_ui), TRUE);
    }
}

void SetStatus(const std::wstring& text) {
    g_statusText = text;
    if (g_status) SendMessageW(g_status, SB_SETTEXT, SBT_OWNERDRAW, reinterpret_cast<LPARAM>(g_statusText.c_str()));
}

const wchar_t* KindText(Kind kind) {
    switch (kind) {
    case Kind::Run: return L"RUN";
    case Kind::RunOnce: return L"RUNONCE";
    case Kind::Policy: return L"POLICY";
    case Kind::Folder: return L"FOLDER";
    case Kind::Task: return L"TASK";
    case Kind::Package: return L"PACKAGE";
    case Kind::Legacy: return L"LEGACY";
    case Kind::Service: return L"SERVICE";
    }
    return L"ITEM";
}

std::wstring StateText(const Item& item) {
    if (item.missing && item.enabled) return L"MISSING";
    if (item.missing) return L"OFF MISSING";
    return item.enabled ? L"ON" : L"OFF";
}

bool IsWindowsTask(const Item& item) {
    if (item.kind != Kind::Task) return false;
    return StartsWithI(item.taskFolder, L"\\Microsoft\\") || _wcsicmp(item.taskFolder.c_str(), L"\\Microsoft") == 0;
}

void UpdateStatus() {
    int hiddenTasks = 0;
    int hiddenServices = 0;
    for (const Item& item : g_snap.items) {
        if (IsWindowsTask(item)) ++hiddenTasks;
        if (item.kind == Kind::Service) ++hiddenServices;
    }
    std::wstring text = g_snap.summary.empty() ? L"READY" : g_snap.summary;
    if (!g_showWindows && hiddenTasks) text += L"    " + std::to_wstring(hiddenTasks) + L" WINDOWS TASKS HIDDEN";
    if (!g_showServices && hiddenServices) text += L"    " + std::to_wstring(hiddenServices) + L" SERVICES HIDDEN";
    text += L"    " + std::to_wstring(ListView_GetItemCount(g_list)) + L" SHOWN";
    if (!g_snap.warning.empty()) text += L"    " + g_snap.warning;
    SetStatus(text);
}

void Layout(HWND hwnd) {
    if (!g_list || !g_status) return;
    RECT rc{};
    GetClientRect(hwnd, &rc);
    SendMessageW(g_status, WM_SIZE, 0, 0);
    RECT sr{};
    GetWindowRect(g_status, &sr);
    int statusH = sr.bottom - sr.top;
    int headerH = S(hwnd, 64);
    int bh = S(hwnd, 28);
    int gap = S(hwnd, 6);
    int margin = S(hwnd, 10);
    int x = margin;
    int y = headerH + S(hwnd, 8);
    int maxX = rc.right - margin;
    if (maxX < margin) maxX = margin;
    for (ToolBtn& button : g_tools) {
        int bw = S(hwnd, button.width);
        if (x > margin && x + bw > maxX) {
            x = margin;
            y += bh + gap;
        }
        if (button.hwnd) MoveWindow(button.hwnd, x, y, bw, bh, TRUE);
        x += bw + gap;
    }
    int top = y + bh + S(hwnd, 8);
    int detailH = S(hwnd, 132);
    int bodyH = rc.bottom - top - statusH;
    if (bodyH < S(hwnd, 220)) bodyH = S(hwnd, 220);
    int listH = bodyH - detailH;
    if (listH < S(hwnd, 120)) listH = S(hwnd, 120);
    MoveWindow(g_list, 0, top, rc.right, listH, TRUE);
    if (g_detail) MoveWindow(g_detail, margin, top + listH + gap, rc.right - margin * 2, detailH - gap * 2, TRUE);
    SetStatus(g_statusText);
}

int ItemIndexFromRow(int row) {
    if (row < 0) return -1;
    LVITEMW item{};
    item.mask = LVIF_PARAM;
    item.iItem = row;
    if (!ListView_GetItem(g_list, &item)) return -1;
    int idx = static_cast<int>(item.lParam);
    if (idx < 0 || idx >= static_cast<int>(g_snap.items.size())) return -1;
    return idx;
}

std::wstring ProgramText(const Item& item) {
    if (item.exe.empty()) return L"";
    if (item.missing) return item.exe + L"  (missing)";
    return item.exe;
}

std::wstring LinkText(const Item& item) {
    if (!item.link.empty()) return item.link;
    return item.packageId;
}

void AddLine(std::wstring& text, const wchar_t* label, const std::wstring& value) {
    if (value.empty()) return;
    text += label;
    text += L":  ";
    text += value;
    text += L"\r\n";
}

std::wstring DetailText(const Item& item) {
    std::wstring text;
    AddLine(text, L"Trigger", item.trigger);
    AddLine(text, L"Command", item.command);
    AddLine(text, L"Program", item.exe);
    AddLine(text, L"Link", item.link);
    AddLine(text, L"Package", item.packageId);
    AddLine(text, L"Account", item.account);
    if (item.kind == Kind::Task) AddLine(text, L"Runs elevated", item.elevated ? L"Yes" : L"No");
    AddLine(text, L"Last run", item.lastRun);
    AddLine(text, L"Last result", item.lastResult);
    AddLine(text, L"Signer", item.signer);
    AddLine(text, L"SHA-256", item.sha256);
    AddLine(text, L"StartupApproved", item.approved);
    AddLine(text, L"Hex", item.approvedHex);
    if (!item.exe.empty()) AddLine(text, L"File", item.missing ? L"Missing" : L"Found");
    AddLine(text, L"Switch", item.toggleHint);
    if (text.empty()) text = L"Select an entry.";
    return text;
}

void ShowDetail(int row) {
    if (!g_detail) return;
    int idx = ItemIndexFromRow(row);
    if (idx < 0) {
        SetWindowTextW(g_detail, L"Select an entry.");
        return;
    }
    std::wstring text = DetailText(g_snap.items[static_cast<size_t>(idx)]);
    SetWindowTextW(g_detail, text.c_str());
}

void FillRow(int row, const Item& item) {
    auto set = [&](int col, const std::wstring& text) {
        ListView_SetItemText(g_list, row, col, const_cast<LPWSTR>(text.c_str()));
    };
    set(0, StateText(item));
    set(1, item.name);
    set(2, KindText(item.kind));
    set(3, item.trigger);
    set(4, ProgramText(item));
    set(5, item.command);
    set(6, LinkText(item));
    set(7, item.signer);
    set(8, item.approved);
    set(9, item.scope);
    set(10, item.publisher);
    set(11, item.location);
}

void Bind() {
    g_suppress = true;
    ListView_DeleteAllItems(g_list);
    int row = 0;
    for (int i = 0; i < static_cast<int>(g_snap.items.size()); ++i) {
        const Item& item = g_snap.items[static_cast<size_t>(i)];
        if (!g_showWindows && IsWindowsTask(item)) continue;
        if (!g_showServices && item.kind == Kind::Service) continue;
        LVITEMW entry{};
        entry.mask = LVIF_TEXT | LVIF_PARAM;
        entry.iItem = row;
        entry.pszText = const_cast<LPWSTR>(L"");
        entry.lParam = i;
        ListView_InsertItem(g_list, &entry);
        FillRow(row, item);
        ListView_SetCheckState(g_list, row, item.enabled ? TRUE : FALSE);
        ++row;
    }
    g_suppress = false;
    if (row > 0) {
        ListView_SetItemState(g_list, 0, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
        ShowDetail(0);
    } else if (g_detail) {
        SetWindowTextW(g_detail, L"Select an entry.");
    }
    UpdateStatus();
    if (g_hwnd) {
        RECT rc{};
        GetClientRect(g_hwnd, &rc);
        rc.bottom = S(g_hwnd, 64);
        InvalidateRect(g_hwnd, &rc, TRUE);
    }
}

void Rescan() {
    if (g_scanning || !g_hwnd) return;
    g_scanning = true;
    SetCursor(LoadCursor(nullptr, IDC_WAIT));
    SetStatus(L"READING STARTUP ENTRIES");
    UpdateWindow(g_hwnd);
    Snapshot fresh;
    ScanStartup(fresh);
    g_snap = std::move(fresh);
    Bind();
    SetCursor(LoadCursor(nullptr, IDC_ARROW));
    g_scanning = false;
}

void ToggleRow(int row, bool enabled) {
    int idx = ItemIndexFromRow(row);
    if (idx < 0) return;
    Item& item = g_snap.items[static_cast<size_t>(idx)];
    if (item.enabled == enabled) return;
    if (!item.canToggle) {
        g_suppress = true;
        ListView_SetCheckState(g_list, row, item.enabled ? TRUE : FALSE);
        g_suppress = false;
        MessageBoxW(g_hwnd, item.toggleHint.empty() ? L"This entry cannot be switched." : item.toggleHint.c_str(), L"WindowsL",
                    MB_OK | MB_ICONINFORMATION);
        return;
    }
    std::wstring error;
    HRESULT hr = SetItemEnabled(item, enabled, error);
    if (FAILED(hr)) {
        g_suppress = true;
        ListView_SetCheckState(g_list, row, item.enabled ? TRUE : FALSE);
        g_suppress = false;
        if (error.empty()) error = SystemMessage(hr);
        MessageBoxW(g_hwnd, error.c_str(), L"WindowsL", MB_OK | MB_ICONWARNING);
        return;
    }
    item.enabled = enabled;
    FillRow(row, item);
    if (ListView_GetItemState(g_list, row, LVIS_SELECTED)) ShowDetail(row);
    UpdateStatus();
}

int PrimaryRow() {
    int row = ListView_GetNextItem(g_list, -1, LVNI_FOCUSED);
    if (row >= 0 && ListView_GetItemState(g_list, row, LVIS_SELECTED)) return row;
    return ListView_GetNextItem(g_list, -1, LVNI_SELECTED);
}

void SetSelectedChecked(bool enabled) {
    int row = ListView_GetNextItem(g_list, -1, LVNI_SELECTED);
    if (row < 0) {
        MessageBoxW(g_hwnd, L"Select an entry first.", L"WindowsL", MB_OK | MB_ICONINFORMATION);
        return;
    }
    while (row != -1) {
        ListView_SetCheckState(g_list, row, enabled ? TRUE : FALSE);
        row = ListView_GetNextItem(g_list, row, LVNI_SELECTED);
    }
}

void LocateSelected() {
    int row = PrimaryRow();
    if (row < 0) {
        MessageBoxW(g_hwnd, L"Select an entry first.", L"WindowsL", MB_OK | MB_ICONINFORMATION);
        return;
    }
    int idx = ItemIndexFromRow(row);
    if (idx < 0) return;
    const Item& item = g_snap.items[static_cast<size_t>(idx)];
    std::wstring target = FileExists(item.exe) ? item.exe : (FileExists(item.location) ? item.location : L"");
    if (target.empty()) {
        MessageBoxW(g_hwnd, L"There is no file on disk for this entry.", L"WindowsL", MB_OK | MB_ICONINFORMATION);
        return;
    }
    std::wstring args = L"/select,\"" + target + L"\"";
    ShellExecuteW(nullptr, L"open", L"explorer.exe", args.c_str(), nullptr, SW_SHOWNORMAL);
}

void RelaunchAdmin() {
    wchar_t path[MAX_PATH];
    GetModuleFileNameW(nullptr, path, MAX_PATH);
    HINSTANCE launched = ShellExecuteW(nullptr, L"runas", path, nullptr, nullptr, SW_SHOWNORMAL);
    if (reinterpret_cast<INT_PTR>(launched) > 32) PostQuitMessage(0);
}

bool DrawToolButton(const DRAWITEMSTRUCT* dis) {
    bool down = (dis->itemState & ODS_SELECTED) != 0;
    bool checked = (dis->itemState & ODS_CHECKED) != 0;
    bool check = (GetWindowLongW(dis->hwndItem, GWL_STYLE) & BS_AUTOCHECKBOX) != 0;
    COLORREF bg = checked ? RGB(18, 52, 64) : (down ? RGB(30, 40, 52) : RGB(18, 24, 32));
    COLORREF border = checked ? kAccent : RGB(54, 68, 84);
    HBRUSH brush = CreateSolidBrush(bg);
    FillRect(dis->hDC, &dis->rcItem, brush);
    DeleteObject(brush);
    HPEN pen = CreatePen(PS_SOLID, 1, border);
    HGDIOBJ oldPen = SelectObject(dis->hDC, pen);
    HGDIOBJ oldBrush = SelectObject(dis->hDC, GetStockObject(HOLLOW_BRUSH));
    Rectangle(dis->hDC, dis->rcItem.left, dis->rcItem.top, dis->rcItem.right, dis->rcItem.bottom);
    SelectObject(dis->hDC, oldBrush);
    SelectObject(dis->hDC, oldPen);
    DeleteObject(pen);
    wchar_t text[128] = {};
    GetWindowTextW(dis->hwndItem, text, 128);
    std::wstring label = text;
    if (check) label = std::wstring(checked ? L"[X] " : L"[ ] ") + text;
    SetBkMode(dis->hDC, TRANSPARENT);
    SetTextColor(dis->hDC, checked ? RGB(150, 230, 242) : kText);
    HFONT old = static_cast<HFONT>(SelectObject(dis->hDC, g_ui ? g_ui : static_cast<HFONT>(GetStockObject(DEFAULT_GUI_FONT))));
    RECT tr = dis->rcItem;
    DrawTextW(dis->hDC, label.c_str(), -1, &tr, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    SelectObject(dis->hDC, old);
    if (dis->itemState & ODS_FOCUS) DrawFocusRect(dis->hDC, &dis->rcItem);
    return true;
}

bool DrawStatus(const DRAWITEMSTRUCT* dis) {
    FillRect(dis->hDC, &dis->rcItem, g_header);
    SetBkMode(dis->hDC, TRANSPARENT);
    SetTextColor(dis->hDC, kDim);
    HFONT old = static_cast<HFONT>(SelectObject(dis->hDC, g_small ? g_small : static_cast<HFONT>(GetStockObject(DEFAULT_GUI_FONT))));
    RECT tr = dis->rcItem;
    tr.left += 10;
    DrawTextW(dis->hDC, g_statusText.c_str(), -1, &tr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
    SelectObject(dis->hDC, old);
    return true;
}

void PaintHeader(HWND hwnd) {
    PAINTSTRUCT ps{};
    HDC hdc = BeginPaint(hwnd, &ps);
    RECT rc{};
    GetClientRect(hwnd, &rc);
    int headerH = S(hwnd, 64);
    RECT hr{0, 0, rc.right, headerH};
    FillRect(hdc, &hr, g_header);
    RECT accent{0, headerH - S(hwnd, 2), rc.right, headerH};
    FillRect(hdc, &accent, g_accent);
    SetBkMode(hdc, TRANSPARENT);
    HFONT old = static_cast<HFONT>(SelectObject(hdc, g_title ? g_title : static_cast<HFONT>(GetStockObject(DEFAULT_GUI_FONT))));
    SetTextColor(hdc, kText);
    RECT title{S(hwnd, 16), S(hwnd, 6), rc.right - S(hwnd, 16), S(hwnd, 36)};
    DrawTextW(hdc, L"WINDOWSL", -1, &title, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
    SelectObject(hdc, g_small ? g_small : old);
    SetTextColor(hdc, kAccent);
    RECT sub{S(hwnd, 16), S(hwnd, 34), rc.right - S(hwnd, 16), headerH - S(hwnd, 6)};
    DrawTextW(hdc, L"STARTUP INVENTORY", -1, &sub, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
    SelectObject(hdc, old);
    EndPaint(hwnd, &ps);
}

LRESULT OnNotify(NMHDR* hdr) {
    HWND header = g_list ? ListView_GetHeader(g_list) : nullptr;
    if (header && hdr->hwndFrom == header && hdr->code == NM_CUSTOMDRAW) {
        auto* cd = reinterpret_cast<NMCUSTOMDRAW*>(hdr);
        if (cd->dwDrawStage == CDDS_PREPAINT) return CDRF_NOTIFYITEMDRAW;
        if (cd->dwDrawStage == CDDS_ITEMPREPAINT) {
            FillRect(cd->hdc, &cd->rc, g_panel);
            SetBkMode(cd->hdc, TRANSPARENT);
            SetTextColor(cd->hdc, kDim);
            HFONT old = static_cast<HFONT>(SelectObject(cd->hdc, g_small ? g_small : static_cast<HFONT>(GetStockObject(DEFAULT_GUI_FONT))));
            wchar_t text[64] = {};
            HDITEMW column{};
            column.mask = HDI_TEXT;
            column.pszText = text;
            column.cchTextMax = 64;
            Header_GetItem(header, static_cast<int>(cd->dwItemSpec), &column);
            RECT tr = cd->rc;
            tr.left += 8;
            DrawTextW(cd->hdc, text, -1, &tr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
            SelectObject(cd->hdc, old);
            return CDRF_SKIPDEFAULT;
        }
    }
    if (hdr->hwndFrom == g_list && hdr->code == NM_CUSTOMDRAW) {
        auto* cd = reinterpret_cast<NMLVCUSTOMDRAW*>(hdr);
        if (cd->nmcd.dwDrawStage == CDDS_PREPAINT) return CDRF_NOTIFYITEMDRAW;
        if (cd->nmcd.dwDrawStage == CDDS_ITEMPREPAINT) return CDRF_NOTIFYSUBITEMDRAW;
        if (cd->nmcd.dwDrawStage == (CDDS_ITEMPREPAINT | CDDS_SUBITEM)) {
            int idx = static_cast<int>(cd->nmcd.lItemlParam);
            bool selected = (cd->nmcd.uItemState & CDIS_SELECTED) != 0;
            if (selected) {
                cd->clrText = RGB(236, 244, 250);
                cd->clrTextBk = kSelect;
            } else {
                cd->clrText = kText;
                cd->clrTextBk = (cd->nmcd.dwItemSpec % 2) == 0 ? kBg : kPanel;
                if (cd->iSubItem == 0 && idx >= 0 && idx < static_cast<int>(g_snap.items.size())) {
                    const Item& item = g_snap.items[static_cast<size_t>(idx)];
                    if (item.missing) cd->clrText = kMiss;
                    else if (item.enabled) cd->clrText = kOn;
                    else cd->clrText = kOff;
                }
            }
            return CDRF_NEWFONT;
        }
        return CDRF_DODEFAULT;
    }
    if (g_suppress) return 0;
    if (hdr->code == LVN_ITEMCHANGED && hdr->hwndFrom == g_list) {
        auto* nm = reinterpret_cast<NMLISTVIEW*>(hdr);
        int oldImg = (nm->uOldState & LVIS_STATEIMAGEMASK) >> 12;
        int newImg = (nm->uNewState & LVIS_STATEIMAGEMASK) >> 12;
        if ((oldImg == 1 || oldImg == 2) && (newImg == 1 || newImg == 2) && oldImg != newImg) ToggleRow(nm->iItem, newImg == 2);
        if ((nm->uNewState & LVIS_SELECTED) && !(nm->uOldState & LVIS_SELECTED)) ShowDetail(nm->iItem);
    } else if (hdr->code == NM_DBLCLK && hdr->hwndFrom == g_list) {
        auto* act = reinterpret_cast<NMITEMACTIVATE*>(hdr);
        if (act->iItem >= 0) {
            BOOL checked = ListView_GetCheckState(g_list, act->iItem);
            ListView_SetCheckState(g_list, act->iItem, checked ? FALSE : TRUE);
        }
    }
    return 0;
}

void RunModal(HWND owner, HWND dlg) {
    if (!dlg) return;
    EnableWindow(owner, FALSE);
    ShowWindow(dlg, SW_SHOW);
    MSG msg{};
    while (IsWindow(dlg)) {
        BOOL got = GetMessageW(&msg, nullptr, 0, 0);
        if (got == 0) {
            PostQuitMessage(0);
            break;
        }
        if (got < 0) break;
        if (!IsDialogMessageW(dlg, &msg)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    EnableWindow(owner, TRUE);
    SetForegroundWindow(owner);
}

void SetChildFont(HWND parent, HFONT font) {
    for (HWND child = GetWindow(parent, GW_CHILD); child; child = GetWindow(child, GW_HWNDNEXT))
        SendMessageW(child, WM_SETFONT, reinterpret_cast<WPARAM>(font), TRUE);
}

std::wstring GetText(HWND hwnd) {
    int n = GetWindowTextLengthW(hwnd);
    std::wstring text(static_cast<size_t>(n), L'\0');
    if (n) GetWindowTextW(hwnd, text.data(), n + 1);
    return Trim(text);
}

void LayoutNew(HWND hwnd) {
    RECT rc{};
    GetClientRect(hwnd, &rc);
    int m = 16;
    int w = rc.right - m * 2;
    int y = 14;
    auto place = [&](int id, int x, int yy, int ww, int hh) {
        HWND child = GetDlgItem(hwnd, id);
        if (child) MoveWindow(child, x, yy, ww, hh, TRUE);
    };
    place(NT_HINT, m, y, w, 32);
    y += 36;
    place(NT_NAME, m, y, w, 24);
    y += 32;
    place(NT_EXE, m, y, w - 96, 24);
    place(NT_BROWSE, m + w - 88, y, 88, 24);
    y += 32;
    place(NT_ARGS, m, y, w, 24);
    y += 32;
    place(NT_BOOT, m, y, w, 22);
    place(NT_OK, rc.right - m - 180, rc.bottom - 40, 84, 28);
    place(NT_CANCEL, rc.right - m - 88, rc.bottom - 40, 88, 28);
}

LRESULT CALLBACK NewProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    auto* state = reinterpret_cast<NewState*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    switch (msg) {
    case WM_CREATE: {
        auto* cs = reinterpret_cast<CREATESTRUCTW*>(lp);
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(cs->lpCreateParams));
        CreateWindowExW(0, L"STATIC", L"Adds a scheduled task under \\WindowsL. Sign-in runs as you. Before sign-in runs as SYSTEM.",
                        WS_CHILD | WS_VISIBLE, 0, 0, 10, 10, hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(NT_HINT)), g_inst, nullptr);
        CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"", WS_CHILD | WS_VISIBLE | ES_AUTOHSCROLL, 0, 0, 10, 10, hwnd,
                        reinterpret_cast<HMENU>(static_cast<INT_PTR>(NT_NAME)), g_inst, nullptr);
        CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"", WS_CHILD | WS_VISIBLE | ES_AUTOHSCROLL, 0, 0, 10, 10, hwnd,
                        reinterpret_cast<HMENU>(static_cast<INT_PTR>(NT_EXE)), g_inst, nullptr);
        CreateWindowExW(0, L"BUTTON", L"BROWSE", WS_CHILD | WS_VISIBLE | BS_OWNERDRAW, 0, 0, 10, 10, hwnd,
                        reinterpret_cast<HMENU>(static_cast<INT_PTR>(NT_BROWSE)), g_inst, nullptr);
        CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"", WS_CHILD | WS_VISIBLE | ES_AUTOHSCROLL, 0, 0, 10, 10, hwnd,
                        reinterpret_cast<HMENU>(static_cast<INT_PTR>(NT_ARGS)), g_inst, nullptr);
        CreateWindowExW(0, L"BUTTON", L"BEFORE SIGN-IN", WS_CHILD | WS_VISIBLE | BS_AUTOCHECKBOX | BS_OWNERDRAW, 0, 0, 10, 10, hwnd,
                        reinterpret_cast<HMENU>(static_cast<INT_PTR>(NT_BOOT)), g_inst, nullptr);
        CreateWindowExW(0, L"BUTTON", L"CREATE", WS_CHILD | WS_VISIBLE | BS_OWNERDRAW, 0, 0, 10, 10, hwnd,
                        reinterpret_cast<HMENU>(static_cast<INT_PTR>(NT_OK)), g_inst, nullptr);
        CreateWindowExW(0, L"BUTTON", L"CANCEL", WS_CHILD | WS_VISIBLE | BS_OWNERDRAW, 0, 0, 10, 10, hwnd,
                        reinterpret_cast<HMENU>(static_cast<INT_PTR>(NT_CANCEL)), g_inst, nullptr);
        SendMessageW(GetDlgItem(hwnd, NT_NAME), EM_SETLIMITTEXT, 200, 0);
        SetWindowTextW(GetDlgItem(hwnd, NT_NAME), L"Name");
        SetChildFont(hwnd, g_ui);
        LayoutNew(hwnd);
        return 0;
    }
    case WM_SIZE:
        LayoutNew(hwnd);
        return 0;
    case WM_ERASEBKGND: {
        RECT rc{};
        GetClientRect(hwnd, &rc);
        FillRect(reinterpret_cast<HDC>(wp), &rc, g_bg);
        return 1;
    }
    case WM_CTLCOLORSTATIC:
    case WM_CTLCOLOREDIT:
        SetTextColor(reinterpret_cast<HDC>(wp), kText);
        SetBkColor(reinterpret_cast<HDC>(wp), kEdit);
        return reinterpret_cast<LRESULT>(g_edit);
    case WM_DRAWITEM:
        DrawToolButton(reinterpret_cast<DRAWITEMSTRUCT*>(lp));
        return TRUE;
    case WM_COMMAND:
        switch (LOWORD(wp)) {
        case NT_BROWSE: {
            wchar_t file[MAX_PATH] = {};
            OPENFILENAMEW ofn{};
            ofn.lStructSize = sizeof(ofn);
            ofn.hwndOwner = hwnd;
            ofn.lpstrFilter = L"Programs\0*.exe\0All files\0*.*\0";
            ofn.lpstrFile = file;
            ofn.nMaxFile = MAX_PATH;
            ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_EXPLORER;
            ofn.lpstrTitle = L"Program to run";
            if (GetOpenFileNameW(&ofn)) SetWindowTextW(GetDlgItem(hwnd, NT_EXE), file);
            return 0;
        }
        case NT_OK: {
            std::wstring error;
            bool boot = SendMessageW(GetDlgItem(hwnd, NT_BOOT), BM_GETCHECK, 0, 0) == BST_CHECKED;
            HRESULT hr = CreateStartupTask(GetText(GetDlgItem(hwnd, NT_NAME)), GetText(GetDlgItem(hwnd, NT_EXE)),
                                           GetText(GetDlgItem(hwnd, NT_ARGS)), boot, error);
            if (FAILED(hr)) {
                if (error.empty()) error = SystemMessage(hr);
                MessageBoxW(hwnd, error.c_str(), L"WindowsL", MB_OK | MB_ICONWARNING);
                return 0;
            }
            if (state) state->ok = true;
            DestroyWindow(hwnd);
            return 0;
        }
        case NT_CANCEL:
            DestroyWindow(hwnd);
            return 0;
        }
        break;
    case WM_CLOSE:
        DestroyWindow(hwnd);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

std::wstring SourcesText() {
    std::wstring text = L"SOURCES READ\r\n\r\n";
    for (const LocationRow& row : g_snap.locations) {
        text += std::to_wstring(row.count);
        text += L"  ";
        text += row.title;
        text += L"\r\n";
        text += row.path;
        text += L"\r\n";
        text += row.purpose;
        text += L"\r\n\r\n";
    }
    if (g_snap.locations.empty()) text += L"The inventory has not been read yet.\r\n";
    return text;
}

LRESULT CALLBACK SourcesProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_CREATE: {
        auto* cs = reinterpret_cast<CREATESTRUCTW*>(lp);
        auto* text = static_cast<const std::wstring*>(cs->lpCreateParams);
        HWND edit = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", text ? text->c_str() : L"",
                                    WS_CHILD | WS_VISIBLE | WS_VSCROLL | ES_MULTILINE | ES_AUTOVSCROLL | ES_READONLY, 0, 0, 10, 10, hwnd,
                                    reinterpret_cast<HMENU>(static_cast<INT_PTR>(ID_DETAIL)), g_inst, nullptr);
        CreateWindowExW(0, L"BUTTON", L"CLOSE", WS_CHILD | WS_VISIBLE | BS_OWNERDRAW, 0, 0, 10, 10, hwnd,
                        reinterpret_cast<HMENU>(static_cast<INT_PTR>(NT_CANCEL)), g_inst, nullptr);
        SendMessageW(edit, WM_SETFONT, reinterpret_cast<WPARAM>(g_mono), TRUE);
        SendMessageW(GetDlgItem(hwnd, NT_CANCEL), WM_SETFONT, reinterpret_cast<WPARAM>(g_ui), TRUE);
        return 0;
    }
    case WM_SIZE: {
        RECT rc{};
        GetClientRect(hwnd, &rc);
        MoveWindow(GetDlgItem(hwnd, ID_DETAIL), 12, 12, rc.right - 24, rc.bottom - 64, TRUE);
        MoveWindow(GetDlgItem(hwnd, NT_CANCEL), rc.right - 100, rc.bottom - 40, 84, 28, TRUE);
        return 0;
    }
    case WM_ERASEBKGND: {
        RECT rc{};
        GetClientRect(hwnd, &rc);
        FillRect(reinterpret_cast<HDC>(wp), &rc, g_bg);
        return 1;
    }
    case WM_CTLCOLOREDIT:
        SetTextColor(reinterpret_cast<HDC>(wp), kText);
        SetBkColor(reinterpret_cast<HDC>(wp), kEdit);
        return reinterpret_cast<LRESULT>(g_edit);
    case WM_DRAWITEM:
        DrawToolButton(reinterpret_cast<DRAWITEMSTRUCT*>(lp));
        return TRUE;
    case WM_COMMAND:
        if (LOWORD(wp) == NT_CANCEL) DestroyWindow(hwnd);
        return 0;
    case WM_CLOSE:
        DestroyWindow(hwnd);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

void InjectNative() {
    if (g_snap.items.empty()) {
        MessageBoxW(g_hwnd, L"The list is still empty. Wait for the read to finish.", L"WindowsL", MB_OK | MB_ICONINFORMATION);
        return;
    }
    int written = 0;
    int already = 0;
    int skipped = 0;
    std::wstring error;
    HRESULT hr = InjectNativeStartup(g_snap, written, already, skipped, error);
    if (FAILED(hr)) {
        if (error.empty()) error = SystemMessage(hr);
        MessageBoxW(g_hwnd, error.c_str(), L"WindowsL", MB_OK | MB_ICONWARNING);
        return;
    }
    std::wstring msg = L"Settings > Apps > Startup now includes entries that page normally hides.\r\n\r\n";
    msg += std::to_wstring(written) + L" added\r\n";
    msg += std::to_wstring(already) + L" were already on that page (Run, Startup folder, Store apps)\r\n";
    msg += std::to_wstring(skipped) + L" skipped because they have no program file\r\n\r\n";
    msg += L"Added rows are switched Off so Windows does not start them a second time. The name shows the real state, for example Widget  [ON Â· task].";
    MessageBoxW(g_hwnd, msg.c_str(), L"WindowsL", MB_OK | MB_ICONINFORMATION);
    ShellExecuteW(nullptr, L"open", L"ms-settings:startupapps", nullptr, nullptr, SW_SHOWNORMAL);
}
void ShowNewTask(HWND owner) {
    NewState state;
    RECT rc{};
    GetWindowRect(owner, &rc);
    int w = S(owner, 520);
    int h = S(owner, 300);
    int x = rc.left + (rc.right - rc.left - w) / 2;
    int y = rc.top + (rc.bottom - rc.top - h) / 2;
    HWND dlg = CreateWindowExW(WS_EX_DLGMODALFRAME, L"WindowsLNewTask", L"New startup task", WS_POPUP | WS_CAPTION | WS_SYSMENU, x, y, w, h,
                               owner, nullptr, g_inst, &state);
    UseDarkTitle(dlg);
    RunModal(owner, dlg);
    if (state.ok) Rescan();
}

void ShowSources(HWND owner) {
    std::wstring text = SourcesText();
    RECT rc{};
    GetWindowRect(owner, &rc);
    int w = S(owner, 720);
    int h = S(owner, 560);
    int x = rc.left + (rc.right - rc.left - w) / 2;
    int y = rc.top + (rc.bottom - rc.top - h) / 2;
    HWND dlg = CreateWindowExW(WS_EX_DLGMODALFRAME, L"WindowsLSources", L"Sources", WS_POPUP | WS_CAPTION | WS_SYSMENU | WS_THICKFRAME, x, y,
                               w, h, owner, nullptr, g_inst, &text);
    UseDarkTitle(dlg);
    RunModal(owner, dlg);
}

HWND ToolHwnd(int id) {
    for (const ToolBtn& button : g_tools)
        if (button.id == id) return button.hwnd;
    return nullptr;
}

LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_CREATE: {
        g_hwnd = hwnd;
        if (g_icon) SendMessageW(hwnd, WM_SETICON, ICON_BIG, reinterpret_cast<LPARAM>(g_icon));
        if (g_iconSm) SendMessageW(hwnd, WM_SETICON, ICON_SMALL, reinterpret_cast<LPARAM>(g_iconSm));
        g_status = CreateWindowExW(0, STATUSCLASSNAMEW, L"", WS_CHILD | WS_VISIBLE, 0, 0, 0, 0, hwnd,
                                   reinterpret_cast<HMENU>(static_cast<INT_PTR>(ID_STATUS)), g_inst, nullptr);
        int parts[] = {-1};
        SendMessageW(g_status, SB_SETPARTS, 1, reinterpret_cast<LPARAM>(parts));
        for (ToolBtn& button : g_tools) {
            DWORD style = WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON;
            if (button.check) style = WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX | BS_PUSHLIKE;
            button.hwnd = CreateWindowExW(0, L"BUTTON", button.text, style, 0, 0, 10, 10, hwnd,
                                          reinterpret_cast<HMENU>(static_cast<INT_PTR>(button.id)), g_inst, nullptr);
            if (button.check) SendMessageW(button.hwnd, BM_SETCHECK, button.on ? BST_CHECKED : BST_UNCHECKED, 0);
        }
        g_list = CreateWindowExW(0, WC_LISTVIEWW, L"", WS_CHILD | WS_VISIBLE | WS_TABSTOP | LVS_REPORT | LVS_SHOWSELALWAYS, 0, 0, 10, 10,
                                 hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(ID_LIST)), g_inst, nullptr);
        ListView_SetExtendedListViewStyle(g_list, LVS_EX_FULLROWSELECT | LVS_EX_CHECKBOXES | LVS_EX_DOUBLEBUFFER | LVS_EX_LABELTIP);
        ListView_SetBkColor(g_list, kBg);
        ListView_SetTextBkColor(g_list, kBg);
        ListView_SetTextColor(g_list, kText);
        DarkScroll(g_list);
        g_detail = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"Select an entry.",
                                   WS_CHILD | WS_VISIBLE | WS_VSCROLL | ES_MULTILINE | ES_AUTOVSCROLL | ES_READONLY, 0, 0, 10, 10, hwnd,
                                   reinterpret_cast<HMENU>(static_cast<INT_PTR>(ID_DETAIL)), g_inst, nullptr);
        DarkScroll(g_detail);
        auto addCol = [&](int i, int width, const wchar_t* title) {
            LVCOLUMNW column{};
            column.mask = LVCF_TEXT | LVCF_WIDTH | LVCF_SUBITEM;
            column.cx = S(hwnd, width);
            column.pszText = const_cast<LPWSTR>(title);
            column.iSubItem = i;
            ListView_InsertColumn(g_list, i, &column);
        };
        addCol(0, 100, L"STATE");
        addCol(1, 180, L"NAME");
        addCol(2, 84, L"KIND");
        addCol(3, 130, L"TRIGGER");
        addCol(4, 240, L"PROGRAM");
        addCol(5, 280, L"COMMAND");
        addCol(6, 220, L"LINK");
        addCol(7, 160, L"SIGNER");
        addCol(8, 170, L"APPROVED");
        addCol(9, 140, L"SCOPE");
        addCol(10, 150, L"PUBLISHER");
        addCol(11, 280, L"LOCATION");
        RebuildFonts(hwnd);
        Layout(hwnd);
        UseDarkTitle(hwnd);
        SetStatus(L"READING STARTUP ENTRIES");
        SetTimer(hwnd, 1, 30, nullptr);
        return 0;
    }
    case WM_TIMER:
        if (wp == 1) {
            KillTimer(hwnd, 1);
            Rescan();
        }
        return 0;
    case WM_SIZE:
        Layout(hwnd);
        return 0;
    case WM_DPICHANGED: {
        auto* suggested = reinterpret_cast<RECT*>(lp);
        SetWindowPos(hwnd, nullptr, suggested->left, suggested->top, suggested->right - suggested->left, suggested->bottom - suggested->top,
                     SWP_NOZORDER | SWP_NOACTIVATE);
        RebuildFonts(hwnd);
        Layout(hwnd);
        InvalidateRect(hwnd, nullptr, TRUE);
        return 0;
    }
    case WM_GETMINMAXINFO: {
        auto* info = reinterpret_cast<MINMAXINFO*>(lp);
        info->ptMinTrackSize.x = S(hwnd, 1120);
        info->ptMinTrackSize.y = S(hwnd, 640);
        return 0;
    }
    case WM_ERASEBKGND: {
        RECT rc{};
        GetClientRect(hwnd, &rc);
        FillRect(reinterpret_cast<HDC>(wp), &rc, g_bg);
        return 1;
    }
    case WM_PAINT:
        PaintHeader(hwnd);
        return 0;
    case WM_CTLCOLORSTATIC:
        SetTextColor(reinterpret_cast<HDC>(wp), kAccent);
        SetBkColor(reinterpret_cast<HDC>(wp), kBg);
        return reinterpret_cast<LRESULT>(g_bg);
    case WM_CTLCOLOREDIT:
        SetTextColor(reinterpret_cast<HDC>(wp), kText);
        SetBkColor(reinterpret_cast<HDC>(wp), kEdit);
        return reinterpret_cast<LRESULT>(g_edit);
    case WM_DRAWITEM: {
        auto* dis = reinterpret_cast<DRAWITEMSTRUCT*>(lp);
        if (dis->hwndItem == g_status) {
            DrawStatus(dis);
            return TRUE;
        }
        if (dis->CtlType == ODT_BUTTON) {
            DrawToolButton(dis);
            return TRUE;
        }
        break;
    }
    case WM_COMMAND: {
        int code = HIWORD(wp);
        if (code != 0 && code != 1) break;
        switch (LOWORD(wp)) {
        case ID_REFRESH: Rescan(); break;
        case ID_ENABLE: SetSelectedChecked(true); break;
        case ID_DISABLE: SetSelectedChecked(false); break;
        case ID_OPEN: LocateSelected(); break;
        case ID_NEW: ShowNewTask(hwnd); break;
        case ID_SOURCES: ShowSources(hwnd); break;
        case ID_INJECT: InjectNative(); break;
        case ID_ADMIN: RelaunchAdmin(); break;
        case ID_WINDOWS:
            g_showWindows = SendMessageW(ToolHwnd(ID_WINDOWS), BM_GETCHECK, 0, 0) == BST_CHECKED;
            Bind();
            break;
        case ID_SERVICES:
            g_showServices = SendMessageW(ToolHwnd(ID_SERVICES), BM_GETCHECK, 0, 0) == BST_CHECKED;
            Bind();
            break;
        }
        return 0;
    }
    case WM_NOTIFY:
        return OnNotify(reinterpret_cast<NMHDR*>(lp));
    case WM_DESTROY:
        TrashFont(g_ui);
        TrashFont(g_uiBold);
        TrashFont(g_title);
        TrashFont(g_small);
        TrashFont(g_mono);
            PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

HICON LoadAppIcon(int px) {
    return static_cast<HICON>(LoadImageW(g_inst, MAKEINTRESOURCEW(1), IMAGE_ICON, px, px, LR_DEFAULTCOLOR));
}

void RegisterClasses() {
    g_icon = LoadAppIcon(32);
    g_iconSm = LoadAppIcon(16);
    HICON fallback = LoadIcon(nullptr, IDI_APPLICATION);
    WNDCLASSEXW main{};
    main.cbSize = sizeof(main);
    main.lpfnWndProc = WndProc;
    main.hInstance = g_inst;
    main.lpszClassName = L"WindowsLMain";
    main.hCursor = LoadCursor(nullptr, IDC_ARROW);
    main.hbrBackground = g_bg;
    main.hIcon = g_icon ? g_icon : fallback;
    main.hIconSm = g_iconSm ? g_iconSm : main.hIcon;
    RegisterClassExW(&main);

    WNDCLASSW dialog{};
    dialog.style = CS_HREDRAW | CS_VREDRAW;
    dialog.lpfnWndProc = NewProc;
    dialog.hInstance = g_inst;
    dialog.lpszClassName = L"WindowsLNewTask";
    dialog.hCursor = LoadCursor(nullptr, IDC_ARROW);
    dialog.hbrBackground = g_bg;
    dialog.hIcon = main.hIcon;
    RegisterClassW(&dialog);

    dialog.lpfnWndProc = SourcesProc;
    dialog.lpszClassName = L"WindowsLSources";
    RegisterClassW(&dialog);
}

}  // namespace

int WINAPI wWinMain(HINSTANCE inst, HINSTANCE, PWSTR, int show) {
    g_inst = inst;
    auto setDpi = reinterpret_cast<BOOL(WINAPI*)(HANDLE)>(GetProcAddress(GetModuleHandleW(L"user32.dll"), "SetProcessDpiAwarenessContext"));
    if (setDpi) setDpi(reinterpret_cast<HANDLE>(-4));
    ComInit com;
    INITCOMMONCONTROLSEX icc{sizeof(icc), ICC_LISTVIEW_CLASSES | ICC_BAR_CLASSES | ICC_STANDARD_CLASSES};
    InitCommonControlsEx(&icc);
    g_bg = CreateSolidBrush(kBg);
    g_panel = CreateSolidBrush(kPanel);
    g_header = CreateSolidBrush(kHeader);
    g_edit = CreateSolidBrush(kEdit);
    g_accent = CreateSolidBrush(kAccent);
    RegisterClasses();

    RECT work{};
    SystemParametersInfoW(SPI_GETWORKAREA, 0, &work, 0);
    int w = 1180;
    int h = 780;
    int x = work.left + (work.right - work.left - w) / 2;
    int y = work.top + (work.bottom - work.top - h) / 2;
    HWND hwnd = CreateWindowExW(0, L"WindowsLMain", L"WindowsL", WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN, x, y, w, h, nullptr, nullptr, inst, nullptr);
    if (!hwnd) return 1;
    ShowWindow(hwnd, show);
    UpdateWindow(hwnd);

    ACCEL accel{FVIRTKEY, VK_F5, ID_REFRESH};
    HACCEL table = CreateAcceleratorTableW(&accel, 1);
    MSG msg{};
    while (GetMessageW(&msg, nullptr, 0, 0)) {
        if (table && TranslateAcceleratorW(hwnd, table, &msg)) continue;
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    if (table) DestroyAcceleratorTable(table);
    DeleteObject(g_bg);
    DeleteObject(g_panel);
    DeleteObject(g_header);
    DeleteObject(g_edit);
    DeleteObject(g_accent);
    return static_cast<int>(msg.wParam);
}
