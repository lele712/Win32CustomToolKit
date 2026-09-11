#include "WinToolKit.h"

namespace wintoolkit
{
    void UpdateRestartExplorerButtonState(HWND hwnd)
    {
        HWND button = GetDlgItem(hwnd, IDC_RESTART_EXPLORER);
        if (!button || !IsWindow(button))
            return;

        if (InterlockedCompareExchange(&g.explorerRestartInProgress, 0, 0) != 0)
        {
            EnableWindow(button, FALSE);
            return;
        }

        SetWindowTextW(button, L"重启资源管理器");

        bool desktopStarted = IsCurrentExplorerDesktopStarted();
        bool hasExplorerProcess = HasExplorerProcessInCurrentSession();
        EnableWindow(button, desktopStarted || hasExplorerProcess);
    }

    void CreateInitialControls()
    {
        MakeControl(WC_BUTTONW, L"清空剪贴板", BS_PUSHBUTTON, 20, 16, 142, 26, IDC_CLEAR_CLIPBOARD);
        MakeControl(WC_BUTTONW, L"清空 DNS 缓存", BS_PUSHBUTTON, 172, 16, 142, 26, IDC_FLUSH_DNS);
        MakeControl(WC_BUTTONW, L"重启资源管理器", BS_PUSHBUTTON, 324, 16, 142, 26, IDC_RESTART_EXPLORER);
        MakeControl(WC_BUTTONW, L"清空图标缓存", BS_PUSHBUTTON, 476, 16, 144, 26, IDC_CLEAR_ICON_CACHE);

        MakeControl(WC_BUTTONW, L"BitLocker 驱动器锁定", BS_GROUPBOX, 20, 58, 600, 76, 2001);
        MakeControl(WC_STATICW, L"目标驱动器：", SS_LEFT, 45, 90, 90, 22, 2002);
        g.bitlockerCombo = MakeControl(WC_COMBOBOXW, L"", CBS_DROPDOWNLIST | WS_VSCROLL, 135, 89, 300, 140, IDC_BITLOCKER_DRIVES);
        MakeControl(WC_BUTTONW, L"刷新", BS_PUSHBUTTON, 445, 87, 70, 26, IDC_REFRESH_BITLOCKER);
        g.lockButton = MakeControl(WC_BUTTONW, L"锁定", BS_PUSHBUTTON, 525, 87, 70, 26, IDC_LOCK_BITLOCKER);

        MakeControl(WC_BUTTONW, L"运行", BS_GROUPBOX, 20, 148, 600, 190, 2003);
        g.modeLowIntegrity = MakeControl(WC_BUTTONW, L"低完整性级别", BS_AUTORADIOBUTTON | WS_GROUP, 45, 180, 120, 22, IDC_MODE_LOW_INTEGRITY);
        g.modeRestricted = MakeControl(WC_BUTTONW, L"受限令牌", BS_AUTORADIOBUTTON, 175, 180, 90, 22, IDC_MODE_RESTRICTED);
        g.modeCurrent = MakeControl(WC_BUTTONW, L"当前用户", BS_AUTORADIOBUTTON, 275, 180, 90, 22, IDC_MODE_CURRENT);
        g.modeSystem = MakeControl(WC_BUTTONW, L"System", BS_AUTORADIOBUTTON, 375, 180, 80, 22, IDC_MODE_SYSTEM);
        g.modeTi = MakeControl(WC_BUTTONW, L"TrustedInstaller", BS_AUTORADIOBUTTON, 465, 180, 130, 22, IDC_MODE_TI);
        g.allPrivs = MakeControl(WC_BUTTONW, L"启用全部特权", BS_AUTOCHECKBOX, 45, 212, 550, 22, IDC_ALL_PRIVS);
        MakeControl(WC_STATICW, L"打开：", SS_LEFT, 45, 252, 45, 22, 2004);
        g.openCombo = MakeControl(WC_COMBOBOXW, L"", CBS_DROPDOWN | WS_VSCROLL | CBS_AUTOHSCROLL, 90, 250, 385, 150, IDC_OPEN_COMBO);
        MakeControl(WC_BUTTONW, L"浏览...", BS_PUSHBUTTON, 485, 248, 110, 26, IDC_BROWSE);
        MakeControl(WC_BUTTONW, L"启动", BS_DEFPUSHBUTTON, 485, 288, 110, 26, IDC_RUN);

        g.status = CreateWindowExW(0, STATUSCLASSNAMEW, READY_STATUS_TEXT, WS_CHILD | WS_VISIBLE,
            0, 0, 0, 0, g.hwnd, nullptr, g.instance, nullptr);
        if (g.status && g.font)
            SendMessageW(g.status, WM_SETFONT, reinterpret_cast<WPARAM>(g.font), TRUE);

        CheckRadioButton(g.hwnd, IDC_MODE_LOW_INTEGRITY, IDC_MODE_TI, IDC_MODE_CURRENT);
        if (g.allPrivs)
        {
            SetWindowTextW(g.allPrivs, L"禁用全部特权");
            SendMessageW(g.allPrivs, BM_SETCHECK, BST_UNCHECKED, 0);
            EnableWindow(g.allPrivs, TRUE);
        }
        if (g.openCombo && IsWindow(g.openCombo))
        {
            const wchar_t* presets[] = { L"cmd.exe", L"powershell.exe", L"notepad.exe", L"regedit.exe" };
            for (const wchar_t* item : presets)
                SendMessageW(g.openCombo, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(item));
            SetWindowTextW(g.openCombo, L"cmd.exe");
        }

        UpdateRestartExplorerButtonState(g.hwnd);
        PopulateBitLockerDrives();
    }

    int GetSelectedRunMode(HWND hwnd)
    {
        if (IsDlgButtonChecked(hwnd, IDC_MODE_LOW_INTEGRITY) == BST_CHECKED)
            return IDC_MODE_LOW_INTEGRITY;
        if (IsDlgButtonChecked(hwnd, IDC_MODE_RESTRICTED) == BST_CHECKED)
            return IDC_MODE_RESTRICTED;
        if (IsDlgButtonChecked(hwnd, IDC_MODE_SYSTEM) == BST_CHECKED)
            return IDC_MODE_SYSTEM;
        if (IsDlgButtonChecked(hwnd, IDC_MODE_TI) == BST_CHECKED)
            return IDC_MODE_TI;
        return IDC_MODE_CURRENT;
    }

    void UpdateAllPrivilegesOption(HWND hwnd)
    {
        if (!g.allPrivs || !IsWindow(g.allPrivs))
            return;

        int mode = GetSelectedRunMode(hwnd);
        const wchar_t* newText = IsCurrentUserBasedRunMode(mode) ? L"禁用全部特权" : L"启用全部特权";

        wchar_t currentText[64]{};
        GetWindowTextW(g.allPrivs, currentText, ARRAYSIZE(currentText));
        if (lstrcmpW(currentText, newText) != 0)
        {
            SetWindowTextW(g.allPrivs, newText);
            SendMessageW(g.allPrivs, BM_SETCHECK, BST_UNCHECKED, 0);
        }

        EnableWindow(g.allPrivs, TRUE);
    }

    void OnCommand(HWND hwnd, int id)
    {
        DebugLog(L"收到命令：" + std::to_wstring(id));
        std::wstring message;
        switch (id)
        {
        case IDC_MODE_LOW_INTEGRITY:
        case IDC_MODE_RESTRICTED:
        case IDC_MODE_CURRENT:
        case IDC_MODE_SYSTEM:
        case IDC_MODE_TI:
            UpdateAllPrivilegesOption(hwnd);
            break;
        case IDC_CLEAR_CLIPBOARD:
            if (ClearClipboard(hwnd, message)) ShowInfo(hwnd, L"完成", message); else ShowError(hwnd, L"失败", message);
            break;
        case IDC_FLUSH_DNS:
            if (FlushDnsCache(message)) ShowInfo(hwnd, L"完成", message); else ShowError(hwnd, L"失败", message);
            break;
        case IDC_RESTART_EXPLORER:
        {
            bool force = (GetAsyncKeyState(VK_SHIFT) & 0x8000) != 0 || (GetKeyState(VK_SHIFT) & 0x8000) != 0;
            BeginRestartExplorer(hwnd, force);
            break;
        }
        case IDC_CLEAR_ICON_CACHE:
            if (ClearIconCache(message)) ShowInfo(hwnd, L"完成", message); else ShowError(hwnd, L"部分失败", message);
            break;
        case IDC_REFRESH_BITLOCKER:
            PopulateBitLockerDrives();
            break;
        case IDC_LOCK_BITLOCKER:
        {
            std::wstring item = GetComboText(g.bitlockerCombo);
            std::wstring drive = item.size() >= 2 ? item.substr(0, 2) : L"";
            if (LockBitLockerDrive(drive, message))
            {
                ShowInfo(hwnd, L"完成", message);
                PopulateBitLockerDrives();
            }
            else
                ShowError(hwnd, L"失败", message);
            break;
        }
        case IDC_BROWSE:
            BrowseExecutable(hwnd);
            break;
        case IDC_RUN:
        {
            std::wstring cmd = GetComboText(g.openCombo);
            std::wstring normalizedCmd;
            if (!NormalizeExecutableInput(cmd, normalizedCmd, message))
            {
                if (g.openCombo && IsWindow(g.openCombo))
                    SetFocus(g.openCombo);
                ShowError(hwnd, L"失败", message.empty() ? std::wstring(INVALID_INPUT_TEXT) : message);
                break;
            }

            if (g.openCombo && IsWindow(g.openCombo))
                SetWindowTextW(g.openCombo, normalizedCmd.c_str());

            int mode = GetSelectedRunMode(hwnd);
            bool allPrivs = IsDlgButtonChecked(hwnd, IDC_ALL_PRIVS) == BST_CHECKED;

            if (!ConfirmExplorerAdvancedLaunch(hwnd, normalizedCmd, mode))
                break;

            if (RunAsAdvancedUser(normalizedCmd, mode, allPrivs, message))
                ShowInfo(hwnd, L"完成", message);
            else
                ShowError(hwnd, L"失败", message);
            break;
        }
        default:
            break;
        }
    }

    void PrepareExplorerManualLaunch()
    {
        if (g.openCombo && IsWindow(g.openCombo))
            SetWindowTextW(g.openCombo, L"explorer");

        if (g.hwnd && IsWindow(g.hwnd))
            CheckRadioButton(g.hwnd, IDC_MODE_LOW_INTEGRITY, IDC_MODE_TI, IDC_MODE_CURRENT);

        if (g.allPrivs && IsWindow(g.allPrivs))
        {
            SetWindowTextW(g.allPrivs, L"禁用全部特权");
            SendMessageW(g.allPrivs, BM_SETCHECK, BST_UNCHECKED, 0);
            EnableWindow(g.allPrivs, TRUE);
        }
    }

    void OnAsyncCommandResult(HWND hwnd, AsyncCommandResult* result)
    {
        if (!result)
            return;

        if (result->commandId == IDC_RESTART_EXPLORER)
        {
            InterlockedExchange(&g.explorerRestartInProgress, 0);
            UpdateRestartExplorerButtonState(hwnd);
            if (!result->success && result->prepareExplorerManualLaunch)
            {
                PrepareExplorerManualLaunch();
                result->message += L" 已将下方打开框设为explorer.exe。";
            }
        }

        if (result->success)
            ShowInfo(hwnd, L"完成", result->message);
        else
            ShowError(hwnd, L"失败", result->message);

        delete result;
    }


    bool IsMessageFromAppWindow(HWND hwnd)
    {
        return g.hwnd && hwnd && (hwnd == g.hwnd || IsChild(g.hwnd, hwnd));
    }

    bool IsOpenComboFocused()
    {
        HWND focus = GetFocus();
        return g.openCombo && focus && (focus == g.openCombo || IsChild(g.openCombo, focus));
    }

    bool IsPlainKeyboardMessage(UINT message)
    {
        return message == WM_KEYDOWN || message == WM_KEYUP || message == WM_CHAR || message == WM_DEADCHAR;
    }

    bool FilterAppKeyboardMessage(const MSG& msg)
    {
        if (!IsPlainKeyboardMessage(msg.message) || !IsMessageFromAppWindow(msg.hwnd))
            return false;

        if (!IsOpenComboFocused())
            return true;

        if (msg.message == WM_KEYDOWN && msg.wParam == VK_RETURN)
        {
            SendMessageW(g.hwnd, WM_COMMAND, MAKEWPARAM(IDC_RUN, BN_CLICKED), reinterpret_cast<LPARAM>(GetDlgItem(g.hwnd, IDC_RUN)));
            return true;
        }

        return false;
    }

    LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam)
    {
        try
        {
            switch (msg)
            {
            case WM_CREATE:
                g.hwnd = hwnd;
                InterlockedExchange(&g.mainWindowAlive, 1);
                if (!SetPropW(hwnd, MAIN_WINDOW_ALIVE_PROP, reinterpret_cast<HANDLE>(static_cast<INT_PTR>(1))))
                    DebugLog(L"设置主窗口活动标记失败：" + ErrorFromLastError(GetLastError()));
                g.backgroundBrush = GetSysColorBrush(COLOR_WINDOW);
                g.dpi = GetWindowDpi(hwnd);
                g.font = CreateUiFont(g.dpi);
                CreateInitialControls();
                SetTimer(hwnd, IDT_EXPLORER_STATE, EXPLORER_STATE_REFRESH_MS, nullptr);
                ResizeFixedWindow(hwnd);
                CenterWindowOnPrimaryMonitor(hwnd);
                return 0;

            case WM_DPICHANGED:
            {
                g.dpi = HIWORD(wParam);
                if (g.font)
                    DeleteObject(g.font);
                g.font = CreateUiFont(g.dpi);
                SetChildFonts(hwnd);

                RECT* suggested = reinterpret_cast<RECT*>(lParam);
                if (suggested)
                {
                    SetWindowPos(hwnd, nullptr, suggested->left, suggested->top,
                        suggested->right - suggested->left, suggested->bottom - suggested->top,
                        SWP_NOZORDER | SWP_NOACTIVATE);
                }

                ResizeFixedWindow(hwnd);
                LayoutControls();
                return 0;
            }

            case WM_SIZE:
                if (g.status && IsWindow(g.status))
                    SendMessageW(g.status, WM_SIZE, 0, 0);
                return 0;

#ifdef _DEBUG
            case WM_ACTIVATE:
                if (LOWORD(wParam) != WA_INACTIVE)
                    BringLinkedAppWindowToFront(hwnd);
                return 0;
#endif

            case WM_TIMER:
                if (wParam == IDT_STATUS_READY)
                {
                    SetReadyStatus();
                    return 0;
                }
                if (wParam == IDT_EXPLORER_STATE)
                {
                    UpdateRestartExplorerButtonState(hwnd);
                    return 0;
                }
                break;

            case WM_COMMAND:
                if (HIWORD(wParam) == BN_CLICKED || HIWORD(wParam) == 0)
                    OnCommand(hwnd, LOWORD(wParam));
                return 0;

            case WM_CLOSE:
                if (InterlockedCompareExchange(&g.explorerRestartInProgress, 0, 0) != 0)
                {
                    SetStatus(L"资源管理器重启正在进行，操作完成后再关闭程序。");
                    return 0;
                }
                DestroyWindow(hwnd);
                return 0;

            case WM_CTLCOLORSTATIC:
            case WM_CTLCOLORBTN:
            {
                HDC hdc = reinterpret_cast<HDC>(wParam);
                if (hdc)
                {
                    SetBkMode(hdc, TRANSPARENT);
                    SetTextColor(hdc, GetSysColor(COLOR_WINDOWTEXT));
                }
                return reinterpret_cast<LRESULT>(g.backgroundBrush ? g.backgroundBrush : GetSysColorBrush(COLOR_WINDOW));
            }

            case WM_APP_ASYNC_RESULT:
                OnAsyncCommandResult(hwnd, reinterpret_cast<AsyncCommandResult*>(lParam));
                return 0;

            case WM_DESTROY:
                InterlockedExchange(&g.mainWindowAlive, 0);
                RemovePropW(hwnd, MAIN_WINDOW_ALIVE_PROP);
                KillTimer(hwnd, IDT_STATUS_READY);
                KillTimer(hwnd, IDT_EXPLORER_STATE);
                if (g.font)
                {
                    DeleteObject(g.font);
                    g.font = nullptr;
                }
                PostQuitMessage(0);
                return 0;

            case WM_NCDESTROY:
                RemovePropW(hwnd, MAIN_WINDOW_ALIVE_PROP);
                if (g.hwnd == hwnd)
                    g.hwnd = nullptr;
                InterlockedExchange(&g.mainWindowAlive, 0);
                return DefWindowProcW(hwnd, msg, wParam, lParam);

            default:
                return DefWindowProcW(hwnd, msg, wParam, lParam);
            }
        }
        catch (const std::bad_alloc&)
        {
            InterlockedExchange(&g.explorerRestartInProgress, 0);
            if (msg == WM_CREATE)
                return -1;

            MessageBoxW(hwnd, L"内存不足，当前操作已停止。", L"失败", MB_ICONERROR | MB_OK);
            return 0;
        }
        catch (...)
        {
            InterlockedExchange(&g.explorerRestartInProgress, 0);
            if (msg == WM_CREATE)
                return -1;

            MessageBoxW(hwnd, L"程序捕获到异常，当前操作已停止。", L"失败", MB_ICONERROR | MB_OK);
            return 0;
        }

        return DefWindowProcW(hwnd, msg, wParam, lParam);
    }
}
