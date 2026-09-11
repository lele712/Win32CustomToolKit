#include "WinToolKit.h"

namespace wintoolkit
{
    bool ClearClipboard(HWND hwnd, std::wstring& message)
    {
        if (!OpenClipboard(hwnd))
        {
            message = L"打开剪贴板失败：" + ErrorFromLastError(GetLastError());
            return false;
        }
        BOOL ok = EmptyClipboard();
        DWORD err = ok ? ERROR_SUCCESS : GetLastError();
        CloseClipboard();
        if (!ok)
        {
            message = L"清空剪贴板失败：" + ErrorFromLastError(err);
            return false;
        }
        message = L"剪贴板已清空。";
        return true;
    }

    bool FlushDnsCache(std::wstring& message)
    {
        HMODULE dnsapi = LoadLibraryW(L"dnsapi.dll");
        if (!dnsapi)
        {
            message = L"加载 dnsapi.dll 失败：" + ErrorFromLastError(GetLastError());
            return false;
        }
        using DnsFlushResolverCacheT = BOOL(WINAPI*)();
        auto fn = reinterpret_cast<DnsFlushResolverCacheT>(GetProcAddress(dnsapi, "DnsFlushResolverCache"));
        if (!fn)
        {
            DWORD err = GetLastError();
            FreeLibrary(dnsapi);
            message = L"找不到 DnsFlushResolverCache：" + ErrorFromLastError(err);
            return false;
        }
        BOOL ok = fn();
        DWORD err = ok ? ERROR_SUCCESS : GetLastError();
        FreeLibrary(dnsapi);
        if (!ok)
        {
            message = L"清空 DNS 缓存失败：" + ErrorFromLastError(err);
            return false;
        }
        message = L"DNS 缓存已清空。";
        return true;
    }

    bool OpenShellExplorerProcessHandle(HWND tray, HANDLE& processHandle, DWORD& processId)
    {
        processHandle = nullptr;
        processId = 0;

        if (!tray)
            return false;

        GetWindowThreadProcessId(tray, &processId);
        if (processId == 0)
            return false;

        processHandle = OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, processId);
        if (!processHandle)
            processHandle = OpenProcess(SYNCHRONIZE, FALSE, processId);

        return processHandle != nullptr;
    }

    bool DuplicateShellExplorerToken(HWND tray, HANDLE& duplicatedToken, DWORD& processId, std::wstring& message)
    {
        duplicatedToken = nullptr;
        processId = 0;

        if (!tray)
        {
            message = L"未找到资源管理器任务栏窗口。";
            return false;
        }

        GetWindowThreadProcessId(tray, &processId);
        if (processId == 0)
        {
            message = L"读取资源管理器进程 ID 失败。";
            return false;
        }

        HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, processId);
        if (!process)
            process = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, processId);
        if (!process)
        {
            message = L"打开资源管理器进程失败：" + ErrorFromLastError(GetLastError());
            return false;
        }

        HANDLE sourceToken = nullptr;
        if (!OpenProcessToken(process, TOKEN_DUPLICATE | TOKEN_QUERY, &sourceToken))
        {
            DWORD err = GetLastError();
            CloseHandle(process);
            message = L"打开资源管理器用户令牌失败：" + ErrorFromLastError(err);
            return false;
        }
        CloseHandle(process);

        DWORD desiredAccess = TOKEN_ASSIGN_PRIMARY | TOKEN_DUPLICATE | TOKEN_QUERY |
            TOKEN_ADJUST_DEFAULT | TOKEN_ADJUST_SESSIONID | TOKEN_ADJUST_PRIVILEGES;
        BOOL ok = DuplicateTokenEx(sourceToken, desiredAccess, nullptr, SecurityImpersonation, TokenPrimary, &duplicatedToken);
        DWORD err = ok ? ERROR_SUCCESS : GetLastError();
        CloseHandle(sourceToken);

        if (!ok)
        {
            message = L"复制资源管理器用户令牌失败：" + ErrorFromLastError(err);
            return false;
        }

        return true;
    }

    bool TryEnableCurrentProcessPrivilegeForExplorer(const wchar_t* privilegeName)
    {
        HANDLE token = nullptr;
        if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token))
            return false;

        LUID luid{};
        if (!LookupPrivilegeValueW(nullptr, privilegeName, &luid))
        {
            CloseHandle(token);
            return false;
        }

        TOKEN_PRIVILEGES tp{};
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Luid = luid;
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;

        SetLastError(ERROR_SUCCESS);
        BOOL ok = AdjustTokenPrivileges(token, FALSE, &tp, sizeof(tp), nullptr, nullptr);
        DWORD err = GetLastError();
        CloseHandle(token);

        return ok && err == ERROR_SUCCESS;
    }

    bool RequestExplorerExit(HWND tray)
    {
        if (!tray)
            return true;

        constexpr UINT WM_EXIT_EXPLORER = WM_USER + 436;
        DWORD_PTR unused = 0;

        if (SendMessageTimeoutW(tray, WM_EXIT_EXPLORER, 0, 0, SMTO_ABORTIFHUNG | SMTO_BLOCK, 2000, &unused))
            return true;

        DWORD err = GetLastError();
        DebugLog(L"发送 Explorer 退出消息失败：" + ErrorFromLastError(err));

        if (PostMessageW(tray, WM_EXIT_EXPLORER, 0, 0))
            return true;

        DebugLog(L"投递 Explorer 退出消息失败：" + ErrorFromLastError(GetLastError()));
        return false;
    }

    bool WaitForShellExplorerExit(HANDLE processHandle, DWORD oldProcessId, DWORD timeoutMs)
    {
        ULONGLONG start = GetTickCount64();

        for (;;)
        {
            if (processHandle && WaitForSingleObject(processHandle, 0) == WAIT_OBJECT_0)
                return true;

            HWND tray = FindWindowW(L"Shell_TrayWnd", nullptr);
            if (!tray)
                return true;

            DWORD currentPid = 0;
            GetWindowThreadProcessId(tray, &currentPid);
            if (oldProcessId != 0 && currentPid != 0 && currentPid != oldProcessId)
                return true;

            if (GetTickCount64() - start >= timeoutMs)
                return false;

            Sleep(50);
        }
    }

    bool StopExplorerGracefully(DWORD timeoutMs, HANDLE& shellUserToken, DWORD& oldShellProcessId, std::wstring& message)
    {
        shellUserToken = nullptr;
        oldShellProcessId = 0;

        HWND tray = FindWindowW(L"Shell_TrayWnd", nullptr);
        if (!tray)
            return true;

        if (!DuplicateShellExplorerToken(tray, shellUserToken, oldShellProcessId, message))
            return false;

        HANDLE shellProcess = nullptr;
        DWORD processIdFromWindow = 0;
        OpenShellExplorerProcessHandle(tray, shellProcess, processIdFromWindow);
        if (oldShellProcessId == 0)
            oldShellProcessId = processIdFromWindow;

        DebugLog(L"请求 Explorer 正常退出，Shell 进程 PID：" + std::to_wstring(oldShellProcessId));

        if (!RequestExplorerExit(tray))
        {
            if (shellProcess)
                CloseHandle(shellProcess);
            message = L"请求资源管理器正常退出失败。";
            return false;
        }

        bool exited = WaitForShellExplorerExit(shellProcess, oldShellProcessId, timeoutMs);
        if (shellProcess)
            CloseHandle(shellProcess);

        if (!exited)
            message = L"资源管理器未在限定时间内正常退出，已取消重新启动。";

        return exited;
    }


    struct ExplorerProcessKillItem
    {
        DWORD processId = 0;
        HANDLE processHandle = nullptr;
    };

    bool IsProcessStillAlive(DWORD processId)
    {
        HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, processId);
        if (!process)
            return GetLastError() != ERROR_INVALID_PARAMETER;

        DWORD wait = WaitForSingleObject(process, 0);
        CloseHandle(process);
        return wait != WAIT_OBJECT_0;
    }

    bool TryGetTokenSessionId(HANDLE token, DWORD& sessionId)
    {
        sessionId = 0;
        if (!token)
            return false;

        DWORD bytes = 0;
        if (!GetTokenInformation(token, TokenSessionId, &sessionId, sizeof(sessionId), &bytes))
            return false;

        return true;
    }

    bool IsProcessInSession(DWORD processId, DWORD targetSessionId)
    {
        DWORD sessionId = 0;
        if (!ProcessIdToSessionId(processId, &sessionId))
        {
            DebugLog(L"读取 explorer.exe 会话失败，PID " + std::to_wstring(processId) + L"：" + ErrorFromLastError(GetLastError()));
            return false;
        }

        return sessionId == targetSessionId;
    }

    bool ReadTokenUser(HANDLE token, std::vector<BYTE>& buffer)
    {
        buffer.clear();
        if (!token)
            return false;

        DWORD bytes = 0;
        GetTokenInformation(token, TokenUser, nullptr, 0, &bytes);
        if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || bytes == 0)
            return false;

        buffer.resize(bytes);
        return GetTokenInformation(token, TokenUser, buffer.data(), bytes, &bytes) != FALSE;
    }

    bool IsProcessOwnedBySameUser(DWORD processId, HANDLE targetUserToken)
    {
        if (!targetUserToken)
        {
            DebugLog(L"无法验证 explorer.exe 所属用户：目标用户令牌为空，PID " + std::to_wstring(processId));
            return false;
        }

        std::vector<BYTE> targetUser;
        if (!ReadTokenUser(targetUserToken, targetUser))
        {
            DebugLog(L"无法读取目标用户 SID，跳过 explorer.exe，PID " + std::to_wstring(processId) + L"：" + ErrorFromLastError(GetLastError()));
            return false;
        }

        HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, processId);
        if (!process)
        {
            DebugLog(L"无法打开 explorer.exe 以验证所属用户，PID " + std::to_wstring(processId) + L"：" + ErrorFromLastError(GetLastError()));
            return false;
        }

        HANDLE processToken = nullptr;
        BOOL openedToken = OpenProcessToken(process, TOKEN_QUERY, &processToken);
        DWORD openTokenErr = openedToken ? ERROR_SUCCESS : GetLastError();
        CloseHandle(process);
        if (!openedToken)
        {
            DebugLog(L"无法打开 explorer.exe 令牌以验证所属用户，PID " + std::to_wstring(processId) + L"：" + ErrorFromLastError(openTokenErr));
            return false;
        }

        std::vector<BYTE> processUser;
        bool gotProcessUser = ReadTokenUser(processToken, processUser);
        DWORD readProcessUserErr = gotProcessUser ? ERROR_SUCCESS : GetLastError();
        CloseHandle(processToken);
        if (!gotProcessUser)
        {
            DebugLog(L"无法读取 explorer.exe 用户 SID，PID " + std::to_wstring(processId) + L"：" + ErrorFromLastError(readProcessUserErr));
            return false;
        }

        if (targetUser.size() < sizeof(TOKEN_USER) || processUser.size() < sizeof(TOKEN_USER))
        {
            DebugLog(L"用户 SID 缓冲区无效，跳过 explorer.exe，PID " + std::to_wstring(processId));
            return false;
        }

        auto target = reinterpret_cast<const TOKEN_USER*>(targetUser.data());
        auto current = reinterpret_cast<const TOKEN_USER*>(processUser.data());
        if (!target->User.Sid || !current->User.Sid)
        {
            DebugLog(L"用户 SID 为空，跳过 explorer.exe，PID " + std::to_wstring(processId));
            return false;
        }

        return EqualSid(target->User.Sid, current->User.Sid) != FALSE;
    }

    bool ForceKillAllExplorerProcesses(DWORD timeoutMs, HANDLE targetUserToken, int& killed, int& failed, std::wstring& message)
    {
        killed = 0;
        failed = 0;
        message.clear();

        DWORD targetSessionId = 0;
        bool hasTargetSession = TryGetTokenSessionId(targetUserToken, targetSessionId);
        if (!hasTargetSession)
        {
            targetSessionId = WTSGetActiveConsoleSessionId();
            hasTargetSession = targetSessionId != 0xFFFFFFFF;
        }

        TryEnableCurrentProcessPrivilegeForExplorer(SE_DEBUG_NAME);

        std::vector<ExplorerProcessKillItem> killedProcesses;
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snap == INVALID_HANDLE_VALUE)
        {
            message = L"创建进程快照失败：" + ErrorFromLastError(GetLastError());
            return false;
        }

        PROCESSENTRY32W pe{};
        pe.dwSize = sizeof(pe);
        if (Process32FirstW(snap, &pe))
        {
            do
            {
                if (_wcsicmp(pe.szExeFile, L"explorer.exe") != 0)
                    continue;

                if (hasTargetSession && !IsProcessInSession(pe.th32ProcessID, targetSessionId))
                {
                    DebugLog(L"跳过非当前会话 explorer.exe，PID " + std::to_wstring(pe.th32ProcessID));
                    continue;
                }

                if (!IsProcessOwnedBySameUser(pe.th32ProcessID, targetUserToken))
                {
                    DebugLog(L"跳过非当前用户 explorer.exe，PID " + std::to_wstring(pe.th32ProcessID));
                    continue;
                }

                HANDLE process = OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pe.th32ProcessID);
                if (!process)
                    process = OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE, FALSE, pe.th32ProcessID);

                if (!process)
                {
                    DWORD err = GetLastError();
                    if (err == ERROR_ACCESS_DENIED)
                    {
                        DebugLog(L"跳过无法打开的 explorer.exe，PID " + std::to_wstring(pe.th32ProcessID) + L"：" + ErrorFromLastError(err));
                        continue;
                    }

                    if (IsProcessStillAlive(pe.th32ProcessID))
                    {
                        ++failed;
                        if (message.empty())
                            message = L"打开 explorer.exe 进程失败，PID " + std::to_wstring(pe.th32ProcessID) + L"：" + ErrorFromLastError(err);
                    }
                    continue;
                }

                if (WaitForSingleObject(process, 0) == WAIT_OBJECT_0)
                {
                    CloseHandle(process);
                    continue;
                }

                if (!TerminateProcess(process, 1))
                {
                    DWORD err = GetLastError();
                    ++failed;
                    if (message.empty())
                        message = L"结束 explorer.exe 进程失败，PID " + std::to_wstring(pe.th32ProcessID) + L"：" + ErrorFromLastError(err);
                    CloseHandle(process);
                    continue;
                }

                ++killed;
                killedProcesses.push_back({ pe.th32ProcessID, process });
            } while (Process32NextW(snap, &pe));
        }
        else
        {
            DWORD err = GetLastError();
            CloseHandle(snap);
            message = L"枚举进程失败：" + ErrorFromLastError(err);
            return false;
        }
        CloseHandle(snap);

        ULONGLONG start = GetTickCount64();
        for (ExplorerProcessKillItem& item : killedProcesses)
        {
            if (!item.processHandle)
                continue;

            ULONGLONG elapsed = GetTickCount64() - start;
            DWORD remain = elapsed >= timeoutMs ? 0 : timeoutMs - static_cast<DWORD>(elapsed);
            DWORD wait = WaitForSingleObject(item.processHandle, remain);
            if (wait != WAIT_OBJECT_0)
            {
                ++failed;
                if (message.empty())
                    message = L"等待 explorer.exe 退出超时，PID " + std::to_wstring(item.processId) + L"。";
            }
            CloseHandle(item.processHandle);
            item.processHandle = nullptr;
        }

        if (failed != 0)
        {
            if (message.empty())
                message = L"部分 explorer.exe 进程未能结束。";
            return false;
        }

        if (killed == 0)
            DebugLog(L"未发现需要强制结束的当前用户 explorer.exe 进程。");
        else
            DebugLog(L"已强制结束当前用户 explorer.exe 进程数：" + std::to_wstring(killed));

        return true;
    }

    bool IsExplorerDesktopReady(DWORD oldShellProcessId, DWORD* shellProcessId = nullptr)
    {
        HWND tray = FindWindowW(L"Shell_TrayWnd", nullptr);
        if (!tray || !IsWindowVisible(tray))
            return false;

        DWORD trayPid = 0;
        GetWindowThreadProcessId(tray, &trayPid);
        if (shellProcessId)
            *shellProcessId = trayPid;

        if (trayPid == 0 || (oldShellProcessId != 0 && trayPid == oldShellProcessId))
            return false;

        HWND shellWindow = GetShellWindow();
        if (shellWindow)
        {
            DWORD shellPid = 0;
            GetWindowThreadProcessId(shellWindow, &shellPid);
            if (shellPid != 0 && shellPid != trayPid)
                DebugLog(L"Shell_TrayWnd 与 GetShellWindow 所属进程不同，按任务栏可用性继续判断。Tray PID：" +
                    std::to_wstring(trayPid) + L"，Shell PID：" + std::to_wstring(shellPid));
        }

        return true;
    }

    bool FindDescendantWindowByClass(HWND parent, const wchar_t* className)
    {
        if (!parent || !className || !*className)
            return false;

        std::vector<HWND> pending;
        pending.reserve(64);
        pending.push_back(parent);

        while (!pending.empty())
        {
            HWND current = pending.back();
            pending.pop_back();

            HWND child = nullptr;
            while ((child = FindWindowExW(current, child, nullptr, nullptr)) != nullptr)
            {
                wchar_t cls[128]{};
                if (GetClassNameW(child, cls, ARRAYSIZE(cls)) && _wcsicmp(cls, className) == 0)
                    return true;

                if (IsWindow(child))
                    pending.push_back(child);
            }
        }

        return false;
    }

    bool IsExplorerTaskbarStructureReady(DWORD shellProcessId)
    {
        HWND tray = FindWindowW(L"Shell_TrayWnd", nullptr);
        if (!tray || !IsWindowVisible(tray))
            return false;

        DWORD trayPid = 0;
        GetWindowThreadProcessId(tray, &trayPid);
        if (trayPid == 0 || (shellProcessId != 0 && trayPid != shellProcessId))
            return false;

        if (FindDescendantWindowByClass(tray, L"TrayNotifyWnd"))
            return true;

        if (FindDescendantWindowByClass(tray, L"MSTaskListWClass") ||
            FindDescendantWindowByClass(tray, L"MSTaskSwWClass"))
            return true;

        return false;
    }

    bool IsCurrentExplorerDesktopStarted()
    {
        HWND tray = FindWindowW(L"Shell_TrayWnd", nullptr);
        if (!tray || !IsWindowVisible(tray))
            return false;

        DWORD trayPid = 0;
        GetWindowThreadProcessId(tray, &trayPid);
        return trayPid != 0;
    }

    bool GetCurrentProcessSessionId(DWORD& sessionId)
    {
        sessionId = 0;
        if (ProcessIdToSessionId(GetCurrentProcessId(), &sessionId))
            return true;

        sessionId = WTSGetActiveConsoleSessionId();
        return sessionId != 0xFFFFFFFF;
    }

    bool HasExplorerProcessInCurrentSession()
    {
        DWORD currentSessionId = 0;
        bool hasCurrentSession = GetCurrentProcessSessionId(currentSessionId);

        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snap == INVALID_HANDLE_VALUE)
        {
            DebugLog(L"检查 explorer.exe 进程失败：" + ErrorFromLastError(GetLastError()));
            return false;
        }

        bool found = false;
        PROCESSENTRY32W pe{};
        pe.dwSize = sizeof(pe);
        if (Process32FirstW(snap, &pe))
        {
            do
            {
                if (_wcsicmp(pe.szExeFile, L"explorer.exe") != 0)
                    continue;

                if (hasCurrentSession)
                {
                    DWORD processSessionId = 0;
                    if (!ProcessIdToSessionId(pe.th32ProcessID, &processSessionId) || processSessionId != currentSessionId)
                        continue;
                }

                found = true;
                break;
            } while (Process32NextW(snap, &pe));
        }
        else
        {
            DebugLog(L"枚举 explorer.exe 进程失败：" + ErrorFromLastError(GetLastError()));
        }

        CloseHandle(snap);
        return found;
    }

    bool IsExplorerFolderWindow(HWND hwnd)
    {
        if (!hwnd || !IsWindowVisible(hwnd) || GetWindow(hwnd, GW_OWNER))
            return false;

        wchar_t cls[64]{};
        if (!GetClassNameW(hwnd, cls, ARRAYSIZE(cls)))
            return false;

        return _wcsicmp(cls, L"CabinetWClass") == 0 || _wcsicmp(cls, L"ExploreWClass") == 0;
    }

    std::vector<HWND> SnapshotExplorerFolderWindows()
    {
        std::vector<HWND> windows;
        EnumWindows([](HWND hwnd, LPARAM lParam) -> BOOL
            {
                auto list = reinterpret_cast<std::vector<HWND>*>(lParam);
                if (list && IsExplorerFolderWindow(hwnd))
                    list->push_back(hwnd);
                return TRUE;
            }, reinterpret_cast<LPARAM>(&windows));
        return windows;
    }

    bool IsKnownWindow(const std::vector<HWND>& knownWindows, HWND hwnd)
    {
        return std::find(knownWindows.begin(), knownWindows.end(), hwnd) != knownWindows.end();
    }

    struct FolderWindowSearchState
    {
        const std::vector<HWND>* knownWindows{};
        bool found = false;
    };

    bool HasNewExplorerFolderWindow(const std::vector<HWND>& knownWindows)
    {
        FolderWindowSearchState state{ &knownWindows, false };
        EnumWindows([](HWND hwnd, LPARAM lParam) -> BOOL
            {
                auto state = reinterpret_cast<FolderWindowSearchState*>(lParam);
                if (!state || !state->knownWindows || !IsExplorerFolderWindow(hwnd))
                    return TRUE;

                if (!IsKnownWindow(*state->knownWindows, hwnd))
                {
                    state->found = true;
                    return FALSE;
                }
                return TRUE;
            }, reinterpret_cast<LPARAM>(&state));
        return state.found;
    }

    enum class ExplorerStartWaitResult
    {
        DesktopReady,
        FolderWindowOpened,
        Timeout
    };

    enum class ExplorerStartAttemptResult
    {
        DesktopReady,
        FolderWindowOpened,
        Timeout,
        LaunchFailed
    };

    ExplorerStartWaitResult WaitForExplorerStartResult(DWORD oldShellProcessId, const std::vector<HWND>& knownFolderWindows, DWORD timeoutMs)
    {
        constexpr DWORD TASKBAR_MIN_STABLE_MS = 350;
        constexpr DWORD TASKBAR_RELAXED_STABLE_MS = 2000;
        constexpr DWORD FOLDER_WINDOW_GRACE_MS = 700;

        ULONGLONG start = GetTickCount64();
        ULONGLONG shellReadySince = 0;
        DWORD readyShellPid = 0;
        bool loggedTaskbarWait = false;
        bool loggedFolderWindow = false;

        for (;;)
        {
            ULONGLONG now = GetTickCount64();
            DWORD shellPid = 0;

            if (IsExplorerDesktopReady(oldShellProcessId, &shellPid))
            {
                if (shellPid != readyShellPid)
                {
                    readyShellPid = shellPid;
                    shellReadySince = now;
                    loggedTaskbarWait = false;
                    DebugLog(L"检测到新的 Explorer Shell，PID：" + std::to_wstring(shellPid) + L"，等待任务栏初始化稳定。");
                }

                DWORD stableMs = static_cast<DWORD>(now - shellReadySince);
                bool taskbarReady = IsExplorerTaskbarStructureReady(shellPid);
                if (taskbarReady && stableMs >= TASKBAR_MIN_STABLE_MS)
                    return ExplorerStartWaitResult::DesktopReady;

                if (!taskbarReady && !loggedTaskbarWait && stableMs >= TASKBAR_MIN_STABLE_MS)
                {
                    DebugLog(L"Explorer Shell 已出现，但任务栏子窗口尚未就绪，继续等待。");
                    loggedTaskbarWait = true;
                }

                if (stableMs >= TASKBAR_RELAXED_STABLE_MS)
                {
                    if (!taskbarReady)
                        DebugLog(L"任务栏子窗口未能确认，但 Explorer Shell 已稳定，继续后续流程。");
                    return ExplorerStartWaitResult::DesktopReady;
                }
            }
            else
            {
                readyShellPid = 0;
                shellReadySince = 0;
                loggedTaskbarWait = false;
            }

            if (!loggedFolderWindow &&
                !FindWindowW(L"Shell_TrayWnd", nullptr) &&
                now - start >= FOLDER_WINDOW_GRACE_MS &&
                HasNewExplorerFolderWindow(knownFolderWindows))
            {
                DebugLog(L"检测到 explorer.exe 先打开了文件夹窗口，继续等待桌面 Shell 和任务栏恢复。");
                loggedFolderWindow = true;
            }

            if (now - start >= timeoutMs)
                return ExplorerStartWaitResult::Timeout;

            Sleep(50);
        }
    }

    void NotifyShellAfterExplorerRestart()
    {
        SHChangeNotify(SHCNE_ASSOCCHANGED, SHCNF_IDLIST, nullptr, nullptr);

        DWORD_PTR unused = 0;
        SendMessageTimeoutW(HWND_BROADCAST, WM_SETTINGCHANGE, 0,
            reinterpret_cast<LPARAM>(L"TraySettings"),
            SMTO_ABORTIFHUNG | SMTO_NORMAL, 300, &unused);
    }

    bool LaunchExplorerWithTokenOnce(HANDLE shellUserToken, const std::wstring& explorer, const std::wstring& workingDir, std::wstring& message)
    {
        TryEnableCurrentProcessPrivilegeForExplorer(SE_ASSIGNPRIMARYTOKEN_NAME);
        TryEnableCurrentProcessPrivilegeForExplorer(SE_INCREASE_QUOTA_NAME);
        TryEnableCurrentProcessPrivilegeForExplorer(SE_IMPERSONATE_NAME);

        STARTUPINFOW si{};
        si.cb = sizeof(si);
        si.lpDesktop = const_cast<LPWSTR>(L"WinSta0\\Default");
        si.dwFlags = STARTF_USESHOWWINDOW;
        si.wShowWindow = SW_SHOWNORMAL;

        PROCESS_INFORMATION pi{};
        LPVOID environment = nullptr;
        DWORD creationFlags = CREATE_UNICODE_ENVIRONMENT;
        CreateEnvironmentBlock(&environment, shellUserToken, FALSE);

        std::wstring cmd = L"\"" + explorer + L"\"";
        BOOL ok = CreateProcessAsUserW(
            shellUserToken,
            explorer.c_str(),
            cmd.data(),
            nullptr,
            nullptr,
            FALSE,
            creationFlags,
            environment,
            workingDir.c_str(),
            &si,
            &pi);

        DWORD firstErr = ok ? ERROR_SUCCESS : GetLastError();

        if (!ok)
        {
            std::wstring fallbackCmd = L"\"" + explorer + L"\"";
            ok = CreateProcessWithTokenW(
                shellUserToken,
                0,
                explorer.c_str(),
                fallbackCmd.data(),
                creationFlags,
                environment,
                workingDir.c_str(),
                &si,
                &pi);
        }

        DWORD err = ok ? ERROR_SUCCESS : GetLastError();
        if (environment)
            DestroyEnvironmentBlock(environment);

        if (!ok)
        {
            message = L"启动资源管理器失败：" + ErrorFromLastError(firstErr) + L"；备用方式也失败：" + ErrorFromLastError(err);
            return false;
        }

        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        return true;
    }

    ExplorerStartAttemptResult LaunchExplorerAndWaitForShell(HANDLE shellUserToken, const std::wstring& explorer, const std::wstring& workingDir, DWORD oldShellProcessId, DWORD timeoutMs, std::wstring& message)
    {
        std::vector<HWND> knownFolderWindows = SnapshotExplorerFolderWindows();
        std::wstring launchMsg;
        if (!LaunchExplorerWithTokenOnce(shellUserToken, explorer, workingDir, launchMsg))
        {
            message = launchMsg;
            return ExplorerStartAttemptResult::LaunchFailed;
        }

        ExplorerStartWaitResult waitResult = WaitForExplorerStartResult(oldShellProcessId, knownFolderWindows, timeoutMs);
        if (waitResult == ExplorerStartWaitResult::DesktopReady)
            return ExplorerStartAttemptResult::DesktopReady;

        message = L"已启动 explorer.exe，但未检测到桌面和任务栏恢复。";
        return ExplorerStartAttemptResult::Timeout;
    }

    bool StartExplorerWithToken(HANDLE shellUserToken, DWORD oldShellProcessId, std::wstring& message)
    {
        if (!shellUserToken)
        {
            message = L"缺少原资源管理器用户令牌，无法安全启动桌面 Shell。";
            return false;
        }

        wchar_t winDir[MAX_PATH]{};
        if (!GetWindowsDirectoryW(winDir, MAX_PATH))
        {
            message = L"获取 Windows 目录失败：" + ErrorFromLastError(GetLastError());
            return false;
        }

        std::wstring windowsDir = winDir;
        std::wstring explorer = windowsDir + L"\\explorer.exe";

        std::vector<HWND> existingFolderWindows = SnapshotExplorerFolderWindows();
        if (WaitForExplorerStartResult(oldShellProcessId, existingFolderWindows, 900) == ExplorerStartWaitResult::DesktopReady)
        {
            NotifyShellAfterExplorerRestart();
            return true;
        }

        constexpr DWORD START_WAIT_MS = 12000;
        std::wstring startMessage;
        ExplorerStartAttemptResult result = LaunchExplorerAndWaitForShell(shellUserToken, explorer, windowsDir, oldShellProcessId, START_WAIT_MS, startMessage);
        if (result == ExplorerStartAttemptResult::DesktopReady)
        {
            NotifyShellAfterExplorerRestart();
            return true;
        }

        if (startMessage.empty())
            startMessage = L"未知原因。";

        switch (result)
        {
        case ExplorerStartAttemptResult::LaunchFailed:
            message = startMessage;
            break;
        case ExplorerStartAttemptResult::FolderWindowOpened:
            message = L"启动 explorer.exe 后打开了文件夹窗口，桌面和任务栏未恢复。";
            break;
        case ExplorerStartAttemptResult::Timeout:
            message = L"已启动 explorer.exe，但等待桌面和任务栏恢复超时。";
            break;
        default:
            message = L"启动资源管理器失败。";
            break;
        }

        if (result != ExplorerStartAttemptResult::LaunchFailed && !startMessage.empty())
            message += L" " + startMessage;

        return false;
    }

    bool DuplicateCurrentUserShellToken(HANDLE& duplicatedToken, std::wstring& message)
    {
        duplicatedToken = nullptr;

        HANDLE processToken = nullptr;
        if (!OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY, &processToken))
        {
            message = L"打开当前用户令牌失败：" + ErrorFromLastError(GetLastError());
            return false;
        }

        HANDLE sourceToken = processToken;
        HANDLE linkedToken = nullptr;
        TOKEN_LINKED_TOKEN linked{};
        DWORD size = 0;
        if (GetTokenInformation(processToken, TokenLinkedToken, &linked, sizeof(linked), &size) && linked.LinkedToken)
        {
            linkedToken = linked.LinkedToken;
            sourceToken = linkedToken;
        }

        DWORD desiredAccess = TOKEN_ASSIGN_PRIMARY | TOKEN_DUPLICATE | TOKEN_QUERY |
            TOKEN_ADJUST_DEFAULT | TOKEN_ADJUST_SESSIONID | TOKEN_ADJUST_PRIVILEGES;
        BOOL ok = DuplicateTokenEx(sourceToken, desiredAccess, nullptr, SecurityImpersonation, TokenPrimary, &duplicatedToken);
        DWORD err = ok ? ERROR_SUCCESS : GetLastError();

        if (!ok && linkedToken)
        {
            duplicatedToken = linkedToken;
            linkedToken = nullptr;
            ok = TRUE;
            err = ERROR_SUCCESS;
        }

        if (linkedToken)
            CloseHandle(linkedToken);
        CloseHandle(processToken);

        if (!ok)
        {
            message = L"复制当前用户令牌失败：" + ErrorFromLastError(err);
            return false;
        }

        return true;
    }

    bool StartExplorer(std::wstring& message)
    {
        HANDLE userToken = nullptr;
        if (!DuplicateCurrentUserShellToken(userToken, message))
            return false;

        bool ok = StartExplorerWithToken(userToken, 0, message);
        CloseHandle(userToken);
        return ok;
    }

    bool RecoverExplorerWithOneForcePass(HANDLE shellUserToken, DWORD oldShellProcessId, std::wstring& message)
    {
        if (!shellUserToken)
        {
            message = L"缺少用户令牌，无法执行恢复启动。";
            return false;
        }

        std::vector<HWND> existingFolderWindows = SnapshotExplorerFolderWindows();
        if (WaitForExplorerStartResult(oldShellProcessId, existingFolderWindows, 1000) == ExplorerStartWaitResult::DesktopReady)
        {
            NotifyShellAfterExplorerRestart();
            message = L"桌面和任务栏已恢复，无需清理残留 explorer.exe。";
            return true;
        }

        int killed = 0;
        int failed = 0;
        std::wstring killMessage;
        if (!ForceKillAllExplorerProcesses(5000, shellUserToken, killed, failed, killMessage))
        {
            message = killMessage.empty()
                ? L"清理残留 explorer.exe 失败。"
                : L"清理残留 explorer.exe 失败：" + killMessage;
            return false;
        }

        Sleep(150);

        std::wstring startMessage;
        if (!StartExplorerWithToken(shellUserToken, oldShellProcessId, startMessage))
        {
            message = startMessage.empty()
                ? L"清理残留 explorer.exe 后仍未能恢复桌面和任务栏。"
                : L"清理残留 explorer.exe 后仍未能恢复桌面和任务栏：" + startMessage;
            return false;
        }

        message = killed == 0
            ? L"未发现残留 explorer.exe，已重新确认桌面和任务栏恢复。"
            : L"已清理残留 explorer.exe 进程数：" + std::to_wstring(killed) + L"，并已恢复桌面和任务栏。";
        return true;
    }

    bool RestartExplorer(std::wstring& message)
    {
        HANDLE shellUserToken = nullptr;
        DWORD oldShellProcessId = 0;

        if (!StopExplorerGracefully(10000, shellUserToken, oldShellProcessId, message))
        {
            if (shellUserToken)
                CloseHandle(shellUserToken);
            if (message.empty())
                message = L"资源管理器未正常退出，已取消重新启动。";
            return false;
        }

        if (!shellUserToken)
        {
            if (!DuplicateCurrentUserShellToken(shellUserToken, message))
            {
                if (message.empty())
                    message = L"当前未检测到正在运行的桌面 Shell，且无法取得可用于恢复桌面的用户令牌。";
                return false;
            }
            DebugLog(L"未检测到桌面 Shell，改用当前用户令牌尝试恢复 explorer.exe。");
        }

        std::wstring startMsg;
        if (!StartExplorerWithToken(shellUserToken, oldShellProcessId, startMsg))
        {
            DebugLog(L"常规启动未恢复桌面 Shell，准备清理残留 explorer.exe 后再尝试一次：" + startMsg);

            std::wstring recoverMsg;
            if (RecoverExplorerWithOneForcePass(shellUserToken, oldShellProcessId, recoverMsg))
            {
                CloseHandle(shellUserToken);
                message = L"资源管理器已正常退出；常规启动未完全恢复，已通过一次受控清理恢复桌面和任务栏。";
                return true;
            }

            CloseHandle(shellUserToken);
            message = startMsg.empty()
                ? L"资源管理器启动失败。"
                : startMsg;
            if (!recoverMsg.empty())
                message += L" 受控清理恢复也失败：" + recoverMsg;
            message += L" 请手动运行 explorer.exe 或注销后重新登录。";
            return false;
        }

        CloseHandle(shellUserToken);
        message = L"资源管理器已正常退出并重新启动，桌面和任务栏已恢复。";
        return true;
    }

    bool ForceRestartExplorer(std::wstring& message)
    {
        bool desktopStarted = IsCurrentExplorerDesktopStarted();
        if (!desktopStarted && !HasExplorerProcessInCurrentSession())
        {
            message = L"当前桌面 Shell 未启动，且未发现当前会话 explorer.exe。";
            return false;
        }

        HANDLE shellUserToken = nullptr;
        DWORD oldShellProcessId = 0;

        HWND tray = FindWindowW(L"Shell_TrayWnd", nullptr);
        if (tray)
        {
            std::wstring tokenMessage;
            if (!DuplicateShellExplorerToken(tray, shellUserToken, oldShellProcessId, tokenMessage))
                DebugLog(L"强制重启前复制 Shell 用户令牌失败，将尝试当前用户令牌：" + tokenMessage);
        }

        if (!shellUserToken)
        {
            if (!DuplicateCurrentUserShellToken(shellUserToken, message))
            {
                if (message.empty())
                    message = L"无法取得可用于恢复桌面的用户令牌。";
                return false;
            }
            DebugLog(L"强制重启改用当前用户令牌尝试恢复 explorer.exe。");
        }

        int killed = 0;
        int failed = 0;
        std::wstring killMessage;
        if (!ForceKillAllExplorerProcesses(5000, shellUserToken, killed, failed, killMessage))
        {
            CloseHandle(shellUserToken);
            message = killMessage.empty()
                ? L"强制结束 explorer.exe 失败，已取消重新启动。"
                : L"强制结束 explorer.exe 失败：" + killMessage;
            return false;
        }

        if (!desktopStarted)
        {
            CloseHandle(shellUserToken);
            message = killed == 0
                ? L"当前桌面 Shell 未启动，未发现需要强制关闭的 explorer.exe。"
                : L"当前桌面 Shell 未启动，已强制关闭当前用户 explorer.exe 进程数：" + std::to_wstring(killed) + L"。";
            return true;
        }

        std::wstring startMsg;
        if (!StartExplorerWithToken(shellUserToken, oldShellProcessId, startMsg))
        {
            CloseHandle(shellUserToken);
            message = startMsg;
            return false;
        }

        CloseHandle(shellUserToken);
        message = killed == 0
            ? L"未发现正在运行的 explorer.exe，已启动桌面和任务栏。"
            : L"已强制结束 explorer.exe 进程数：" + std::to_wstring(killed) + L"，并已恢复桌面和任务栏。";
        return true;
    }

    void PostAsyncCommandResult(HWND hwnd, AsyncCommandResult* result)
    {
        if (!result)
            return;

        bool canPost = hwnd && IsWindow(hwnd) &&
            InterlockedCompareExchange(&g.mainWindowAlive, 1, 1) != 0 &&
            GetPropW(hwnd, MAIN_WINDOW_ALIVE_PROP) != nullptr;

        if (!canPost || !PostMessageW(hwnd, WM_APP_ASYNC_RESULT, 0, reinterpret_cast<LPARAM>(result)))
        {
            if (result->commandId == IDC_RESTART_EXPLORER)
                InterlockedExchange(&g.explorerRestartInProgress, 0);
            delete result;
        }
    }

    void BeginRestartExplorer(HWND hwnd, bool force)
    {
        bool desktopStarted = IsCurrentExplorerDesktopStarted();
        bool hasExplorerProcess = HasExplorerProcessInCurrentSession();
        if (!force && !desktopStarted)
        {
            SetStatus(hasExplorerProcess
                ? L"当前桌面 Shell 未启动，正常重启资源管理器已禁用；按住 Shift 可强制关闭残留 explorer.exe。"
                : L"当前桌面 Shell 未启动，且未发现当前会话 explorer.exe。", true);
            return;
        }

        if (force && !desktopStarted && !hasExplorerProcess)
        {
            SetStatus(L"当前桌面 Shell 未启动，且未发现当前会话 explorer.exe。", true);
            return;
        }

        if (InterlockedCompareExchange(&g.explorerRestartInProgress, 1, 0) != 0)
        {
            SetStatus(L"资源管理器重启正在进行，请等待本次操作结束。");
            return;
        }

        auto result = new (std::nothrow) AsyncCommandResult;
        if (!result)
        {
            InterlockedExchange(&g.explorerRestartInProgress, 0);
            ShowError(hwnd, L"失败", L"创建资源管理器重启任务失败：内存不足。");
            return;
        }

        HWND button = GetDlgItem(hwnd, IDC_RESTART_EXPLORER);
        if (button)
            EnableWindow(button, FALSE);

        SetStatus(force
            ? (desktopStarted ? L"正在强制结束所有资源管理器并重新启动..." : L"正在强制关闭当前会话残留 explorer.exe...")
            : L"正在请求资源管理器正常退出并重新启动...", false);

        try
        {
            std::thread([hwnd, force, result]()
                {
                    result->commandId = IDC_RESTART_EXPLORER;
                    try
                    {
                        result->success = force ? ForceRestartExplorer(result->message) : RestartExplorer(result->message);
                    }
                    catch (...)
                    {
                        result->success = false;
                        result->message = L"资源管理器重启任务发生异常，已停止本次操作。";
                    }

                    result->prepareExplorerManualLaunch = !result->success;
                    PostAsyncCommandResult(hwnd, result);
                }).detach();
        }
        catch (...)
        {
            delete result;
            InterlockedExchange(&g.explorerRestartInProgress, 0);
            if (button)
                EnableWindow(button, TRUE);
            ShowError(hwnd, L"失败", L"创建资源管理器重启线程失败。");
        }
    }

    bool DeleteOneFile(const std::wstring& path, int& deleted, int& failed, std::vector<std::wstring>* failedFiles = nullptr)
    {
        DWORD attr = GetFileAttributesW(path.c_str());
        if (attr == INVALID_FILE_ATTRIBUTES)
            return false;

        SetFileAttributesW(path.c_str(), FILE_ATTRIBUTE_NORMAL);
        if (DeleteFileW(path.c_str()))
        {
            ++deleted;
            return true;
        }

        ++failed;
        if (failedFiles)
            failedFiles->push_back(path + L"：" + ErrorFromLastError(GetLastError()));
        return false;
    }

    void DeletePattern(const std::wstring& dir, const std::wstring& pattern, int& deleted, int& failed, std::vector<std::wstring>* failedFiles = nullptr)
    {
        std::wstring query = dir + L"\\" + pattern;
        WIN32_FIND_DATAW fd{};
        HANDLE find = FindFirstFileW(query.c_str(), &fd);
        if (find == INVALID_HANDLE_VALUE)
            return;
        do
        {
            if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0)
                DeleteOneFile(dir + L"\\" + fd.cFileName, deleted, failed, failedFiles);
        } while (FindNextFileW(find, &fd));
        FindClose(find);
    }

    bool GetLocalAppDataFromTokenOrEnvironment(HANDLE userToken, std::wstring& localAppData, std::wstring& message)
    {
        localAppData.clear();
        message.clear();

        if (userToken)
        {
            LPVOID environment = nullptr;
            if (CreateEnvironmentBlock(&environment, userToken, FALSE) && environment)
            {
                constexpr const wchar_t* prefix = L"LOCALAPPDATA=";
                constexpr size_t prefixLen = 13;
                const wchar_t* entry = static_cast<const wchar_t*>(environment);
                while (*entry)
                {
                    if (_wcsnicmp(entry, prefix, prefixLen) == 0)
                    {
                        localAppData.assign(entry + prefixLen);
                        break;
                    }
                    entry += lstrlenW(entry) + 1;
                }
                DestroyEnvironmentBlock(environment);

                if (!localAppData.empty())
                    return true;

                DebugLog(L"资源管理器用户环境块中未找到 LOCALAPPDATA，准备改用当前进程环境变量。");
            }
            else
            {
                DebugLog(L"读取资源管理器用户环境块失败，准备改用当前进程环境变量：" + ErrorFromLastError(GetLastError()));
            }
        }

        DWORD required = GetEnvironmentVariableW(L"LOCALAPPDATA", nullptr, 0);
        if (required == 0)
        {
            message = L"获取 LOCALAPPDATA 失败：" + ErrorFromLastError(GetLastError());
            return false;
        }

        std::vector<wchar_t> buffer(required);
        DWORD len = GetEnvironmentVariableW(L"LOCALAPPDATA", buffer.data(), static_cast<DWORD>(buffer.size()));
        if (len == 0 || len >= static_cast<DWORD>(buffer.size()))
        {
            message = L"获取 LOCALAPPDATA 失败：" + ErrorFromLastError(GetLastError());
            return false;
        }

        localAppData.assign(buffer.data(), len);
        return !localAppData.empty();
    }

    bool DeleteLocalAppDataIconCacheDb(HANDLE userToken, bool& deletedFile, std::wstring& message)
    {
        deletedFile = false;
        message.clear();

        std::wstring localAppData;
        if (!GetLocalAppDataFromTokenOrEnvironment(userToken, localAppData, message))
        {
            if (message.empty())
                message = L"获取 LOCALAPPDATA 失败。";
            return false;
        }

        std::wstring iconCachePath = localAppData + L"\\IconCache.db";
        DWORD attr = GetFileAttributesW(iconCachePath.c_str());
        if (attr == INVALID_FILE_ATTRIBUTES)
        {
            DWORD err = GetLastError();
            if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND)
            {
                DebugLog(L"IconCache.db 不存在，视为已清空：" + iconCachePath);
                return true;
            }

            message = L"读取 %LOCALAPPDATA%\\IconCache.db 状态失败：" + ErrorFromLastError(err);
#ifdef _DEBUG
            DebugLog(L"图标缓存删除失败文件清单：");
            DebugLog(L"  " + iconCachePath + L"：" + ErrorFromLastError(err));
#endif
            return false;
        }

        SetFileAttributesW(iconCachePath.c_str(), FILE_ATTRIBUTE_NORMAL);
        if (DeleteFileW(iconCachePath.c_str()))
        {
            deletedFile = true;
            DebugLog(L"已删除图标缓存文件：" + iconCachePath);
            return true;
        }

        DWORD err = GetLastError();
        message = L"删除 %LOCALAPPDATA%\\IconCache.db 失败：" + ErrorFromLastError(err);
#ifdef _DEBUG
        DebugLog(L"图标缓存删除失败文件清单：");
        DebugLog(L"  " + iconCachePath + L"：" + ErrorFromLastError(err));
#endif
        return false;
    }

    bool ClearIconCache(std::wstring& message)
    {
        bool desktopStarted = IsCurrentExplorerDesktopStarted();
        if (!desktopStarted && !HasExplorerProcessInCurrentSession())
        {
            message = L"当前桌面 Shell 未启动，且未发现当前会话 explorer.exe。";
            return false;
        }

        HANDLE shellUserToken = nullptr;
        DWORD oldShellProcessId = 0;

        HWND tray = FindWindowW(L"Shell_TrayWnd", nullptr);
        if (tray)
        {
            std::wstring tokenMessage;
            if (!DuplicateShellExplorerToken(tray, shellUserToken, oldShellProcessId, tokenMessage))
                DebugLog(L"清理图标缓存前复制 Shell 用户令牌失败，将尝试当前用户令牌：" + tokenMessage);
        }

        if (!shellUserToken)
        {
            if (!DuplicateCurrentUserShellToken(shellUserToken, message))
            {
                if (message.empty())
                    message = L"无法取得可用于恢复桌面的用户令牌。";
                return false;
            }
            DebugLog(L"清理图标缓存改用当前用户令牌尝试恢复 explorer.exe。");
        }

        int killed = 0;
        int failed = 0;
        std::wstring killMessage;
        if (!ForceKillAllExplorerProcesses(5000, shellUserToken, killed, failed, killMessage))
        {
            CloseHandle(shellUserToken);
            message = killMessage.empty()
                ? L"强制结束 explorer.exe 失败，已取消清理图标缓存。"
                : L"强制结束 explorer.exe 失败：" + killMessage;
            return false;
        }

        bool deletedFile = false;
        std::wstring deleteMessage;
        bool cacheCleared = DeleteLocalAppDataIconCacheDb(shellUserToken, deletedFile, deleteMessage);

        if (!desktopStarted)
        {
            CloseHandle(shellUserToken);
            if (!cacheCleared)
            {
                message = deleteMessage.empty()
                    ? L"清空图标缓存失败：%LOCALAPPDATA%\\IconCache.db。"
                    : deleteMessage;
                return false;
            }

            message = killed == 0
                ? L"图标缓存已清空，当前桌面 Shell 未启动，未发现需要强制关闭的 explorer.exe。"
                : L"图标缓存已清空，并已强制关闭当前用户 explorer.exe 进程数：" + std::to_wstring(killed) + L"。";
            return true;
        }

        std::wstring startMsg;
        bool started = StartExplorerWithToken(shellUserToken, oldShellProcessId, startMsg);
        CloseHandle(shellUserToken);

        if (!started)
        {
            message = startMsg.empty()
                ? L"图标缓存清理后启动资源管理器失败。"
                : startMsg;
            if (!cacheCleared && !deleteMessage.empty())
                message += L" 图标缓存清理失败：" + deleteMessage;
            return false;
        }

        if (!cacheCleared)
        {
            message = deleteMessage.empty()
                ? L"资源管理器已强制重启；清空图标缓存失败：%LOCALAPPDATA%\\IconCache.db。"
                : L"资源管理器已强制重启；" + deleteMessage;
            return false;
        }

        message = deletedFile
            ? L"图标缓存已清空：%LOCALAPPDATA%\\IconCache.db，资源管理器已强制重启。"
            : L"图标缓存已清空：%LOCALAPPDATA%\\IconCache.db 已不存在，资源管理器已强制重启。";
        return true;
    }
}
