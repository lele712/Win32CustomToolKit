#include "WinToolKit.h"

namespace wintoolkit
{
    bool IsRunningAsAdmin()
    {
        BOOL isAdmin = FALSE;
        PSID adminGroup = nullptr;
        SID_IDENTIFIER_AUTHORITY ntAuthority = SECURITY_NT_AUTHORITY;
        if (AllocateAndInitializeSid(&ntAuthority, 2,
            SECURITY_BUILTIN_DOMAIN_RID,
            DOMAIN_ALIAS_RID_ADMINS,
            0, 0, 0, 0, 0, 0,
            &adminGroup))
        {
            CheckTokenMembership(nullptr, adminGroup, &isAdmin);
            FreeSid(adminGroup);
        }
        return isAdmin == TRUE;
    }

    std::wstring QuoteArgument(const std::wstring& arg)
    {
        if (arg.empty())
            return L"\"\"";
        bool needQuote = arg.find_first_of(L" \t\n\v\"") != std::wstring::npos;
        if (!needQuote)
            return arg;

        std::wstring result = L"\"";
        size_t backslashes = 0;
        for (wchar_t ch : arg)
        {
            if (ch == L'\\')
            {
                ++backslashes;
            }
            else if (ch == L'\"')
            {
                result.append(backslashes * 2 + 1, L'\\');
                result.push_back(ch);
                backslashes = 0;
            }
            else
            {
                result.append(backslashes, L'\\');
                backslashes = 0;
                result.push_back(ch);
            }
        }
        result.append(backslashes * 2, L'\\');
        result.push_back(L'\"');
        return result;
    }

    std::wstring BuildRelaunchParameters()
    {
        int argc = 0;
        LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);
        if (!argv)
            return L"";

        std::wstring params;
        for (int i = 1; i < argc; ++i)
        {
            if (!params.empty())
                params.push_back(L' ');
            params += QuoteArgument(argv[i]);
        }
        LocalFree(argv);
        return params;
    }

    bool RelaunchElevated()
    {
        wchar_t exePath[MAX_PATH]{};
        if (!GetModuleFileNameW(nullptr, exePath, MAX_PATH))
            return false;

        std::wstring params = BuildRelaunchParameters();
        SHELLEXECUTEINFOW sei{};
        sei.cbSize = sizeof(sei);
        sei.fMask = SEE_MASK_NOCLOSEPROCESS;
        sei.lpVerb = L"runas";
        sei.lpFile = exePath;
        sei.lpParameters = params.empty() ? nullptr : params.c_str();
        sei.nShow = SW_SHOWNORMAL;

        DebugLog(L"请求管理员权限启动。路径：" + std::wstring(exePath));
        if (!ShellExecuteExW(&sei))
            return false;
        if (sei.hProcess)
            CloseHandle(sei.hProcess);
        return true;
    }

    int Scale(int value)
    {
        return MulDiv(value, static_cast<int>(g.dpi), 96);
    }

    std::wstring FormatHex(DWORD value)
    {
        wchar_t buf[32]{};
        wsprintfW(buf, L"0x%08lX", value);
        return buf;
    }

    std::wstring ErrorFromLastError(DWORD err)
    {
        wchar_t* text = nullptr;
        DWORD flags = FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS;
        DWORD len = FormatMessageW(flags, nullptr, err, MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT), reinterpret_cast<LPWSTR>(&text), 0, nullptr);
        std::wstring result;
        if (len && text)
            result.assign(text, len);
        if (text)
            LocalFree(text);
        while (!result.empty() && (result.back() == L'\r' || result.back() == L'\n' || result.back() == L' '))
            result.pop_back();
        if (result.empty())
            result = L"错误码 " + std::to_wstring(err);
        return result;
    }

    std::wstring ErrorFromHresult(HRESULT hr)
    {
        if (HRESULT_FACILITY(hr) == FACILITY_WIN32)
            return ErrorFromLastError(HRESULT_CODE(hr));
        wchar_t* text = nullptr;
        DWORD flags = FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS;
        DWORD len = FormatMessageW(flags, nullptr, static_cast<DWORD>(hr), MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT), reinterpret_cast<LPWSTR>(&text), 0, nullptr);
        std::wstring result;
        if (len && text)
            result.assign(text, len);
        if (text)
            LocalFree(text);
        while (!result.empty() && (result.back() == L'\r' || result.back() == L'\n' || result.back() == L' '))
            result.pop_back();
        if (result.empty())
            result = L"HRESULT " + FormatHex(static_cast<DWORD>(hr));
        return result;
    }

    std::wstring Trim(std::wstring s)
    {
        auto is_space = [](wchar_t ch) { return std::iswspace(ch) != 0; };
        while (!s.empty() && is_space(s.front()))
            s.erase(s.begin());
        while (!s.empty() && is_space(s.back()))
            s.pop_back();
        return s;
    }

    void SetStatus(const std::wstring& text, bool autoReset)
    {
        DebugLog(text);
        if (g.status && IsWindow(g.status))
            SendMessageW(g.status, SB_SETTEXTW, 0, reinterpret_cast<LPARAM>(text.c_str()));

        if (g.hwnd)
        {
            KillTimer(g.hwnd, IDT_STATUS_READY);
            if (autoReset && text != READY_STATUS_TEXT)
                SetTimer(g.hwnd, IDT_STATUS_READY, STATUS_DISPLAY_MS, nullptr);
        }
    }

    void SetReadyStatus()
    {
        SetStatus(READY_STATUS_TEXT, false);
    }

    void ShowInfo(HWND hwnd, const wchar_t* title, const std::wstring& text)
    {
        (void)hwnd;
        (void)title;
        SetStatus(text);
    }

    void ShowError(HWND hwnd, const wchar_t* title, const std::wstring& text)
    {
        MessageBoxW(hwnd, text.c_str(), title, MB_ICONERROR | MB_OK);
        try
        {
            SetStatus(text);
        }
        catch (...)
        {
            DebugLog(L"显示错误状态时发生异常。");
        }
    }

    UINT GetWindowDpi(HWND hwnd)
    {
        HMODULE user32 = GetModuleHandleW(L"user32.dll");
        if (!user32)
            return 96;

        using GetDpiForWindowT = UINT(WINAPI*)(HWND);
        auto fn = reinterpret_cast<GetDpiForWindowT>(GetProcAddress(user32, "GetDpiForWindow"));
        return fn ? fn(hwnd) : 96;
    }

    void EnablePerMonitorDpi()
    {
        HMODULE user32 = GetModuleHandleW(L"user32.dll");
        if (user32)
        {
            using SetProcessDpiAwarenessContextT = BOOL(WINAPI*)(DPI_AWARENESS_CONTEXT);
            auto fn = reinterpret_cast<SetProcessDpiAwarenessContextT>(GetProcAddress(user32, "SetProcessDpiAwarenessContext"));
            if (fn && fn(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2))
                return;
        }

        HMODULE shcore = LoadLibraryW(L"shcore.dll");
        if (shcore)
        {
            using SetProcessDpiAwarenessT = HRESULT(WINAPI*)(int);
            auto fn = reinterpret_cast<SetProcessDpiAwarenessT>(GetProcAddress(shcore, "SetProcessDpiAwareness"));
            if (fn)
            {
                constexpr int PROCESS_PER_MONITOR_DPI_AWARE_VALUE = 2;
                HRESULT hr = fn(PROCESS_PER_MONITOR_DPI_AWARE_VALUE);
                FreeLibrary(shcore);
                if (SUCCEEDED(hr) || hr == E_ACCESSDENIED)
                    return;
            }
            else
            {
                FreeLibrary(shcore);
            }
        }

        if (user32)
        {
            using SetProcessDPIAwareT = BOOL(WINAPI*)();
            auto fn = reinterpret_cast<SetProcessDPIAwareT>(GetProcAddress(user32, "SetProcessDPIAware"));
            if (fn)
                fn();
        }
    }

    HFONT CreateUiFont(UINT dpi)
    {
        return CreateFontW(-MulDiv(9, static_cast<int>(dpi), 72), 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
            DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
            DEFAULT_PITCH | FF_DONTCARE, L"Segoe UI");
    }

    void SetChildFonts(HWND parent)
    {
        if (!g.font)
            return;
        EnumChildWindows(parent, [](HWND child, LPARAM lParam) -> BOOL
            {
                SendMessageW(child, WM_SETFONT, lParam, TRUE);
                return TRUE;
            }, reinterpret_cast<LPARAM>(g.font));
    }

    RECT GetFixedWindowRect()
    {
        RECT rc{ 0, 0, Scale(APP_W), Scale(APP_H) };
        DWORD style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX;
        DWORD exStyle = WS_EX_APPWINDOW;
        HMODULE user32 = GetModuleHandleW(L"user32.dll");
        using AdjustWindowRectExForDpiT = BOOL(WINAPI*)(LPRECT, DWORD, BOOL, DWORD, UINT);
        auto fn = user32
            ? reinterpret_cast<AdjustWindowRectExForDpiT>(GetProcAddress(user32, "AdjustWindowRectExForDpi"))
            : nullptr;
        if (fn)
            fn(&rc, style, FALSE, exStyle, g.dpi);
        else
            AdjustWindowRectEx(&rc, style, FALSE, exStyle);
        return rc;
    }

    void ResizeFixedWindow(HWND hwnd)
    {
        RECT rc = GetFixedWindowRect();
        SetWindowPos(hwnd, nullptr, 0, 0, rc.right - rc.left, rc.bottom - rc.top, SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE);
    }

    void CenterWindowOnPrimaryMonitor(HWND hwnd)
    {
        RECT windowRect{};
        if (!GetWindowRect(hwnd, &windowRect))
            return;

        POINT primaryPoint{};
        HMONITOR monitor = MonitorFromPoint(primaryPoint, MONITOR_DEFAULTTOPRIMARY);

        MONITORINFO mi{};
        mi.cbSize = sizeof(mi);
        if (!GetMonitorInfoW(monitor, &mi))
            return;

        int width = windowRect.right - windowRect.left;
        int height = windowRect.bottom - windowRect.top;
        int x = mi.rcWork.left + ((mi.rcWork.right - mi.rcWork.left) - width) / 2;
        int y = mi.rcWork.top + ((mi.rcWork.bottom - mi.rcWork.top) - height) / 2;

        SetWindowPos(hwnd, nullptr, x, y, 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);
    }

    HWND MakeControl(const wchar_t* cls, const wchar_t* text, DWORD style, int x, int y, int w, int h, int id)
    {
        HWND child = CreateWindowExW(0, cls, text, WS_CHILD | WS_VISIBLE | style,
            Scale(x), Scale(y), Scale(w), Scale(h), g.hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), g.instance, nullptr);
        if (child && g.font)
            SendMessageW(child, WM_SETFONT, reinterpret_cast<WPARAM>(g.font), TRUE);
        return child;
    }

    void LayoutControls()
    {
        constexpr int outerX = 20;
        constexpr int outerW = 600;
        constexpr int innerX = 45;
        constexpr int innerRight = 595;
        constexpr int gap = 10;

        constexpr int topY = 16;
        constexpr int topH = 26;
        constexpr int topW = 142;
        constexpr int topLastW = outerW - 3 * topW - 3 * gap;

        MoveWindow(GetDlgItem(g.hwnd, IDC_CLEAR_CLIPBOARD), Scale(outerX), Scale(topY), Scale(topW), Scale(topH), TRUE);
        MoveWindow(GetDlgItem(g.hwnd, IDC_FLUSH_DNS), Scale(outerX + topW + gap), Scale(topY), Scale(topW), Scale(topH), TRUE);
        MoveWindow(GetDlgItem(g.hwnd, IDC_RESTART_EXPLORER), Scale(outerX + 2 * (topW + gap)), Scale(topY), Scale(topW), Scale(topH), TRUE);
        MoveWindow(GetDlgItem(g.hwnd, IDC_CLEAR_ICON_CACHE), Scale(outerX + 3 * (topW + gap)), Scale(topY), Scale(topLastW), Scale(topH), TRUE);

        MoveWindow(GetDlgItem(g.hwnd, 2001), Scale(outerX), Scale(58), Scale(outerW), Scale(76), TRUE);
        MoveWindow(GetDlgItem(g.hwnd, 2002), Scale(innerX), Scale(90), Scale(90), Scale(22), TRUE);
        MoveWindow(g.bitlockerCombo, Scale(135), Scale(89), Scale(300), Scale(140), TRUE);
        MoveWindow(GetDlgItem(g.hwnd, IDC_REFRESH_BITLOCKER), Scale(445), Scale(87), Scale(70), Scale(26), TRUE);
        MoveWindow(g.lockButton, Scale(525), Scale(87), Scale(70), Scale(26), TRUE);

        MoveWindow(GetDlgItem(g.hwnd, 2003), Scale(outerX), Scale(148), Scale(outerW), Scale(190), TRUE);
        MoveWindow(g.modeLowIntegrity, Scale(45), Scale(180), Scale(120), Scale(22), TRUE);
        MoveWindow(g.modeRestricted, Scale(175), Scale(180), Scale(90), Scale(22), TRUE);
        MoveWindow(g.modeCurrent, Scale(275), Scale(180), Scale(90), Scale(22), TRUE);
        MoveWindow(g.modeSystem, Scale(375), Scale(180), Scale(80), Scale(22), TRUE);
        MoveWindow(g.modeTi, Scale(465), Scale(180), Scale(130), Scale(22), TRUE);
        MoveWindow(g.allPrivs, Scale(innerX), Scale(212), Scale(innerRight - innerX), Scale(22), TRUE);
        MoveWindow(GetDlgItem(g.hwnd, 2004), Scale(innerX), Scale(252), Scale(45), Scale(22), TRUE);
        MoveWindow(g.openCombo, Scale(90), Scale(250), Scale(385), Scale(150), TRUE);
        MoveWindow(GetDlgItem(g.hwnd, IDC_BROWSE), Scale(485), Scale(248), Scale(110), Scale(26), TRUE);
        MoveWindow(GetDlgItem(g.hwnd, IDC_RUN), Scale(485), Scale(288), Scale(110), Scale(26), TRUE);

        if (g.status)
            SendMessageW(g.status, WM_SIZE, 0, 0);
    }

}
