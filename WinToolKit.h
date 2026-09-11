#pragma once

#include <windows.h>
#include <commctrl.h>
#include <commdlg.h>
#include <shellapi.h>
#include <shlobj.h>
#include <cstdio>
#include <tlhelp32.h>
#include <wbemidl.h>
#include <objbase.h>
#include <algorithm>
#include <cwctype>
#include <string>
#include <vector>
#include <utility>
#include <thread>
#include <new>
#include <userenv.h>
#include <wtsapi32.h>

#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "userenv.lib")
#pragma comment(lib, "wtsapi32.lib")
#pragma comment(lib, "comctl32.lib")
#pragma comment(lib, "comdlg32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")
#pragma comment(lib, "wbemuuid.lib")
#pragma comment(linker, "\"/manifestdependency:type='win32' name='Microsoft.Windows.Common-Controls' version='6.0.0.0' processorArchitecture='*' publicKeyToken='6595b64144ccf1df' language='*'\"")

#ifndef PROCESS_QUERY_LIMITED_INFORMATION
#define PROCESS_QUERY_LIMITED_INFORMATION 0x1000
#endif

#ifndef DOMAIN_ALIAS_RID_SYSTEM_OPS
#define DOMAIN_ALIAS_RID_SYSTEM_OPS 0x00000225L
#endif

#ifndef DISABLE_MAX_PRIVILEGE
#define DISABLE_MAX_PRIVILEGE 0x00000001
#endif

#ifndef WRITE_RESTRICTED
#define WRITE_RESTRICTED 0x00000008
#endif

#ifndef SECURITY_MANDATORY_LOW_RID
#define SECURITY_MANDATORY_LOW_RID 0x00001000L
#endif

#ifndef SECURITY_MANDATORY_LABEL_AUTHORITY
#define SECURITY_MANDATORY_LABEL_AUTHORITY {0,0,0,0,0,16}
#endif

#ifndef SE_GROUP_INTEGRITY
#define SE_GROUP_INTEGRITY 0x00000020L
#endif

#ifndef SE_GROUP_LOGON_ID
#define SE_GROUP_LOGON_ID 0xC0000000L
#endif

namespace wintoolkit
{
    inline constexpr int APP_W = 640;
    inline constexpr int APP_H = 390;

    inline constexpr int IDC_CLEAR_CLIPBOARD = 1001;
    inline constexpr int IDC_FLUSH_DNS = 1002;
    inline constexpr int IDC_RESTART_EXPLORER = 1003;
    inline constexpr int IDC_CLEAR_ICON_CACHE = 1004;
    inline constexpr int IDC_BITLOCKER_DRIVES = 1005;
    inline constexpr int IDC_REFRESH_BITLOCKER = 1006;
    inline constexpr int IDC_LOCK_BITLOCKER = 1007;
    inline constexpr int IDC_MODE_LOW_INTEGRITY = 1008;
    inline constexpr int IDC_MODE_RESTRICTED = 1009;
    inline constexpr int IDC_MODE_CURRENT = 1010;
    inline constexpr int IDC_MODE_SYSTEM = 1011;
    inline constexpr int IDC_MODE_TI = 1012;
    inline constexpr int IDC_ALL_PRIVS = 1013;
    inline constexpr int IDC_OPEN_COMBO = 1014;
    inline constexpr int IDC_BROWSE = 1015;
    inline constexpr int IDC_RUN = 1016;

    inline constexpr UINT_PTR IDT_STATUS_READY = 3001;
    inline constexpr UINT_PTR IDT_EXPLORER_STATE = 3002;
    inline constexpr UINT STATUS_DISPLAY_MS = 10000;
    inline constexpr UINT EXPLORER_STATE_REFRESH_MS = 1500;
    inline constexpr UINT WM_APP_ASYNC_RESULT = WM_APP + 1;
    inline constexpr UINT WM_APP_DEBUG_LOG = WM_APP + 2;
    inline constexpr const wchar_t* READY_STATUS_TEXT = L"\x5C31\x7EEA\x3002";
    inline constexpr const wchar_t* INVALID_INPUT_TEXT = L"\x975E\x6CD5\x8F93\x5165\xFF0C\x53EA\x63A5\x53D7\x7EDD\x5BF9\x8DEF\x5F84\x3002";
    inline constexpr const wchar_t* MAIN_WINDOW_ALIVE_PROP = L"WinToolKitMainWindowAlive";

    struct AppState
    {
        HINSTANCE instance{};
        HWND hwnd{};
        HWND status{};
        HWND bitlockerCombo{};
        HWND lockButton{};
        HWND openCombo{};
        HWND modeRestricted{};
        HWND modeLowIntegrity{};
        HWND modeCurrent{};
        HWND modeSystem{};
        HWND modeTi{};
        HWND allPrivs{};
        HFONT font{};
        HBRUSH backgroundBrush{};
#ifdef _DEBUG
        HWND debugLogWindow{};
        HWND debugLogEdit{};
        HFONT debugLogFont{};
        DWORD debugLogThreadId = 0;
        LONG linkedWindowActivationInProgress = 0;
#endif
        UINT dpi = 96;
        LONG explorerRestartInProgress = 0;
        LONG mainWindowAlive = 0;
    };

    struct BitLockerVolume
    {
        std::wstring drive;
        DWORD protectionStatus = 0;
        DWORD lockStatus = 0;
    };

    struct AsyncCommandResult
    {
        int commandId = 0;
        bool success = false;
        bool prepareExplorerManualLaunch = false;
        std::wstring message;
    };

    extern AppState g;

    void AppendDebugLogText(const std::wstring& line);
    void BringLinkedAppWindowToFront(HWND activatedWindow);
    void DebugLog(const std::wstring& text);
    void InitDebugConsole();

    bool IsRunningAsAdmin();
    std::wstring QuoteArgument(const std::wstring& arg);
    std::wstring BuildRelaunchParameters();
    bool RelaunchElevated();
    int Scale(int value);
    std::wstring FormatHex(DWORD value);
    std::wstring ErrorFromLastError(DWORD err);
    std::wstring ErrorFromHresult(HRESULT hr);
    std::wstring Trim(std::wstring s);
    void SetStatus(const std::wstring& text, bool autoReset = true);
    void SetReadyStatus();
    void ShowInfo(HWND hwnd, const wchar_t* title, const std::wstring& text);
    void ShowError(HWND hwnd, const wchar_t* title, const std::wstring& text);
    UINT GetWindowDpi(HWND hwnd);
    void EnablePerMonitorDpi();
    HFONT CreateUiFont(UINT dpi);
    void SetChildFonts(HWND parent);
    RECT GetFixedWindowRect();
    void ResizeFixedWindow(HWND hwnd);
    void CenterWindowOnPrimaryMonitor(HWND hwnd);
    HWND MakeControl(const wchar_t* cls, const wchar_t* text, DWORD style, int x, int y, int w, int h, int id);
    void LayoutControls();

    bool ClearClipboard(HWND hwnd, std::wstring& message);
    bool FlushDnsCache(std::wstring& message);
    bool IsCurrentExplorerDesktopStarted();
    bool DuplicateShellExplorerToken(HWND tray, HANDLE& duplicatedToken, DWORD& processId, std::wstring& message);
    bool TryEnableCurrentProcessPrivilegeForExplorer(const wchar_t* privilegeName);
    bool ReadTokenUser(HANDLE token, std::vector<BYTE>& buffer);
    bool GetCurrentProcessSessionId(DWORD& sessionId);
    bool HasExplorerProcessInCurrentSession();
    bool StartExplorer(std::wstring& message);
    bool RestartExplorer(std::wstring& message);
    bool ForceRestartExplorer(std::wstring& message);
    void PostAsyncCommandResult(HWND hwnd, AsyncCommandResult* result);
    void BeginRestartExplorer(HWND hwnd, bool force);
    bool ClearIconCache(std::wstring& message);

    std::wstring DescribeProtection(DWORD status);
    std::wstring DescribeLock(DWORD status);
    std::wstring DescribeBitLockerReturn(DWORD code);
    bool LockBitLockerDrive(const std::wstring& drive, std::wstring& message);
    void PopulateBitLockerDrives();
    std::wstring GetComboText(HWND combo);

    std::wstring ExpandEnvironmentStringsSafe(const std::wstring& text);
    bool ValidateExecutableInput(const std::wstring& input, std::wstring& executablePath, std::wstring& message);
    bool NormalizeExecutableInput(const std::wstring& input, std::wstring& normalizedCommand, std::wstring& message);
    bool IsExplorerCommand(const std::wstring& command);
    bool ConfirmExplorerAdvancedLaunch(HWND hwnd, const std::wstring& command, int mode);
    bool BrowseExecutable(HWND hwnd);

    bool IsCurrentUserBasedRunMode(int mode);
    const wchar_t* CurrentUserRunModeName(int mode);
    bool RunAsCurrentUserMode(const std::wstring& command, int mode, bool disableAllPrivileges, std::wstring& message);
    bool RunAsCurrentUser(const std::wstring& command, std::wstring& message);
    bool RunAsAdvancedUser(const std::wstring& command, int mode, bool allPrivs, std::wstring& message);

    void UpdateRestartExplorerButtonState(HWND hwnd);
    void CreateInitialControls();
    int GetSelectedRunMode(HWND hwnd);
    void UpdateAllPrivilegesOption(HWND hwnd);
    void OnCommand(HWND hwnd, int id);
    void PrepareExplorerManualLaunch();
    void OnAsyncCommandResult(HWND hwnd, AsyncCommandResult* result);
    bool FilterAppKeyboardMessage(const MSG& msg);
    LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam);
}
