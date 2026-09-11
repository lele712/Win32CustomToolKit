#include "WinToolKit.h"

using namespace wintoolkit;

int WINAPI wWinMain(_In_ HINSTANCE hInstance, _In_opt_ HINSTANCE, _In_ PWSTR, _In_ int nCmdShow)
{
    try
    {
        g.instance = hInstance;
        EnablePerMonitorDpi();

        if (!IsRunningAsAdmin())
        {
            if (!RelaunchElevated())
            {
                DWORD err = GetLastError();
                std::wstring msg = err == ERROR_CANCELLED ? L"已取消管理员权限请求。" : L"请求管理员权限失败：" + ErrorFromLastError(err);
                MessageBoxW(nullptr, msg.c_str(), L"需要管理员权限", MB_ICONERROR | MB_OK);
                DebugLog(msg);
                return 1;
            }
            return 0;
        }

        InitDebugConsole();
        DebugLog(L"当前进程已具有管理员权限。");

        INITCOMMONCONTROLSEX icc{};
        icc.dwSize = sizeof(icc);
        icc.dwICC = ICC_STANDARD_CLASSES | ICC_WIN95_CLASSES | ICC_BAR_CLASSES;
        InitCommonControlsEx(&icc);
        DebugLog(L"Common Controls 已初始化，清单已声明使用 v6 视觉样式。");

        const wchar_t* clsName = L"WinToolKitMainWindow";
        WNDCLASSEXW wc{};
        wc.cbSize = sizeof(wc);
        wc.hInstance = hInstance;
        wc.lpfnWndProc = WndProc;
        wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
        wc.hIcon = LoadIconW(nullptr, IDI_APPLICATION);
        wc.hIconSm = LoadIconW(nullptr, IDI_APPLICATION);
        wc.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_WINDOW + 1);
        wc.lpszClassName = clsName;
        if (!RegisterClassExW(&wc))
            return 1;

        g.dpi = 96;
        RECT rc = GetFixedWindowRect();
        HWND hwnd = CreateWindowExW(WS_EX_APPWINDOW, clsName, L"Win32CustomToolKit", WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX,
            CW_USEDEFAULT, CW_USEDEFAULT, rc.right - rc.left, rc.bottom - rc.top, nullptr, nullptr, hInstance, nullptr);
        if (!hwnd)
            return 1;

        ShowWindow(hwnd, nCmdShow);
        UpdateWindow(hwnd);

        MSG msg{};
        while (GetMessageW(&msg, nullptr, 0, 0) > 0)
        {
            if (FilterAppKeyboardMessage(msg))
                continue;

            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        return static_cast<int>(msg.wParam);
    }
    catch (const std::bad_alloc&)
    {
        MessageBoxW(nullptr, L"内存不足，程序无法继续运行。", L"Win32CustomToolKit", MB_ICONERROR | MB_OK);
        return 1;
    }
    catch (...)
    {
        MessageBoxW(nullptr, L"程序发生未处理异常，已安全退出。", L"Win32CustomToolKit", MB_ICONERROR | MB_OK);
        return 1;
    }
}
