#include "WinToolKit.h"

namespace wintoolkit
{
#ifdef _DEBUG
    void AppendDebugLogText(const std::wstring& line)
    {
        if (!g.debugLogEdit || !IsWindow(g.debugLogEdit))
            return;

        int length = GetWindowTextLengthW(g.debugLogEdit);
        SendMessageW(g.debugLogEdit, EM_SETSEL, length, length);
        SendMessageW(g.debugLogEdit, EM_REPLACESEL, FALSE, reinterpret_cast<LPARAM>(line.c_str()));
        SendMessageW(g.debugLogEdit, EM_SCROLLCARET, 0, 0);
    }

    void BringLinkedWindowToFront(HWND activatedWindow, HWND linkedWindow)
    {
        if (!activatedWindow || !linkedWindow || activatedWindow == linkedWindow ||
            !IsWindow(activatedWindow) || !IsWindow(linkedWindow))
            return;

        if (InterlockedCompareExchange(&g.linkedWindowActivationInProgress, 1, 0) != 0)
            return;

        if (IsIconic(linkedWindow) || !IsWindowVisible(linkedWindow))
            ShowWindow(linkedWindow, SW_SHOWNOACTIVATE);

        SetWindowPos(linkedWindow, activatedWindow, 0, 0, 0, 0,
            SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_SHOWWINDOW);

        InterlockedExchange(&g.linkedWindowActivationInProgress, 0);
    }

    void BringLinkedAppWindowToFront(HWND activatedWindow)
    {
        HWND linkedWindow = nullptr;
        if (activatedWindow == g.hwnd)
            linkedWindow = g.debugLogWindow;
        else if (activatedWindow == g.debugLogWindow)
            linkedWindow = g.hwnd;

        BringLinkedWindowToFront(activatedWindow, linkedWindow);
    }

    LRESULT CALLBACK DebugLogWndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam)
    {
        switch (msg)
        {
        case WM_CREATE:
            g.debugLogWindow = hwnd;
            if (HMENU systemMenu = GetSystemMenu(hwnd, FALSE))
                EnableMenuItem(systemMenu, SC_CLOSE, MF_BYCOMMAND | MF_GRAYED);

            g.debugLogFont = CreateFontW(-MulDiv(9, static_cast<int>(GetWindowDpi(hwnd)), 72), 0, 0, 0,
                FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS,
                CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_DONTCARE, L"Microsoft Yahei UI");

            g.debugLogEdit = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
                WS_CHILD | WS_VISIBLE | WS_VSCROLL | WS_HSCROLL |
                ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL | ES_AUTOHSCROLL | ES_NOHIDESEL,
                0, 0, 0, 0, hwnd, nullptr, g.instance, nullptr);
            if (g.debugLogEdit)
            {
                HFONT font = g.debugLogFont ? g.debugLogFont : reinterpret_cast<HFONT>(GetStockObject(DEFAULT_GUI_FONT));
                SendMessageW(g.debugLogEdit, WM_SETFONT, reinterpret_cast<WPARAM>(font), TRUE);
                SendMessageW(g.debugLogEdit, EM_SETLIMITTEXT, 0, 0);
            }
            return 0;

        case WM_ACTIVATE:
            if (LOWORD(wParam) != WA_INACTIVE)
                BringLinkedAppWindowToFront(hwnd);
            return 0;

        case WM_CLOSE:
            return 0;

        case WM_SYSCOMMAND:
            if ((wParam & 0xFFF0) == SC_CLOSE)
                return 0;
            return DefWindowProcW(hwnd, msg, wParam, lParam);

        case WM_SIZE:
            if (g.debugLogEdit)
                MoveWindow(g.debugLogEdit, 0, 0, LOWORD(lParam), HIWORD(lParam), TRUE);
            return 0;

        case WM_APP_DEBUG_LOG:
        {
            std::wstring* line = reinterpret_cast<std::wstring*>(lParam);
            if (line)
            {
                AppendDebugLogText(*line);
                delete line;
            }
            return 0;
        }

        case WM_DESTROY:
            if (hwnd == g.debugLogWindow)
            {
                g.debugLogWindow = nullptr;
                g.debugLogEdit = nullptr;
                if (g.debugLogFont)
                {
                    DeleteObject(g.debugLogFont);
                    g.debugLogFont = nullptr;
                }
            }
            return 0;

        default:
            return DefWindowProcW(hwnd, msg, wParam, lParam);
        }
    }
#endif

    void DebugLog(const std::wstring& text)
    {
#ifdef _DEBUG
        try
        {
            std::wstring line = L"[WinToolKit] " + text + L"\r\n";
            OutputDebugStringW(line.c_str());

            HWND debugWindow = g.debugLogWindow;
            if (debugWindow && IsWindow(debugWindow))
            {
                if (GetCurrentThreadId() == g.debugLogThreadId)
                {
                    AppendDebugLogText(line);
                }
                else
                {
                    std::wstring* heapLine = nullptr;
                    try
                    {
                        heapLine = new std::wstring(line);
                    }
                    catch (...)
                    {
                        return;
                    }

                    if (!PostMessageW(debugWindow, WM_APP_DEBUG_LOG, 0, reinterpret_cast<LPARAM>(heapLine)))
                        delete heapLine;
                }
            }
        }
        catch (...)
        {
            OutputDebugStringW(L"[WinToolKit] 写入调试日志时发生异常。\r\n");
        }
#else
        (void)text;
#endif
    }

    void InitDebugConsole()
    {
#ifdef _DEBUG
        g.debugLogThreadId = GetCurrentThreadId();

        const wchar_t* clsName = L"WinToolKitDebugLogWindow";
        WNDCLASSEXW wc{};
        wc.cbSize = sizeof(wc);
        wc.hInstance = g.instance;
        wc.lpfnWndProc = DebugLogWndProc;
        wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
        wc.hIcon = LoadIconW(nullptr, IDI_INFORMATION);
        wc.hIconSm = LoadIconW(nullptr, IDI_INFORMATION);
        wc.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_WINDOW + 1);
        wc.lpszClassName = clsName;

        if (!RegisterClassExW(&wc) && GetLastError() != ERROR_CLASS_ALREADY_EXISTS)
        {
            OutputDebugStringW(L"[WinToolKit] 注册调试日志窗口失败。\r\n");
            return;
        }

        constexpr DWORD debugLogExStyle = WS_EX_TOOLWINDOW;
        constexpr DWORD debugLogStyle = WS_OVERLAPPED | WS_CAPTION | WS_VISIBLE;

        HWND hwnd = CreateWindowExW(debugLogExStyle, clsName, L"调试日志",
            debugLogStyle,
            CW_USEDEFAULT, CW_USEDEFAULT, 1400, 460,
            nullptr, nullptr, g.instance, nullptr);
        if (!hwnd)
        {
            OutputDebugStringW(L"[WinToolKit] 创建调试日志窗口失败。\r\n");
            return;
        }

        ShowWindow(hwnd, SW_SHOWNORMAL);
        UpdateWindow(hwnd);
        DebugLog(L"调试日志窗口已启用；管理员进程内的日志会显示在这里，同时仍写入 OutputDebugString。");
#endif
    }

}
