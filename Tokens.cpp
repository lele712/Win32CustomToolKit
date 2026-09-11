#include "WinToolKit.h"

namespace wintoolkit
{
    bool IsTokenElevated(HANDLE token, bool& elevated)
    {
        elevated = false;
        if (!token)
            return false;

        TOKEN_ELEVATION elevation{};
        DWORD bytes = 0;
        if (!GetTokenInformation(token, TokenElevation, &elevation, sizeof(elevation), &bytes))
            return false;

        elevated = elevation.TokenIsElevated != 0;
        return true;
    }

    struct SidEntry
    {
        std::vector<BYTE> bytes;
    };

    bool AppendWellKnownSid(std::vector<SidEntry>& entries, WELL_KNOWN_SID_TYPE type)
    {
        SidEntry entry;
        DWORD size = SECURITY_MAX_SID_SIZE;
        entry.bytes.assign(size, 0);
        if (!CreateWellKnownSid(type, nullptr, entry.bytes.data(), &size) || size == 0)
            return false;

        entry.bytes.resize(size);
        entries.push_back(std::move(entry));
        return true;
    }

    bool AppendSidCopy(std::vector<SidEntry>& entries, PSID sid)
    {
        if (!sid || !IsValidSid(sid))
            return false;

        DWORD sidLength = GetLengthSid(sid);
        if (sidLength == 0)
            return false;

        SidEntry entry;
        entry.bytes.assign(sidLength, 0);
        if (!CopySid(sidLength, entry.bytes.data(), sid))
            return false;

        entries.push_back(std::move(entry));
        return true;
    }

    bool AppendTokenUserSid(HANDLE token, std::vector<SidEntry>& entries)
    {
        std::vector<BYTE> user;
        if (!ReadTokenUser(token, user) || user.size() < sizeof(TOKEN_USER))
            return false;

        auto tokenUser = reinterpret_cast<const TOKEN_USER*>(user.data());
        if (!tokenUser || !tokenUser->User.Sid)
            return false;

        return AppendSidCopy(entries, tokenUser->User.Sid);
    }

    bool AppendTokenLogonSid(HANDLE token, std::vector<SidEntry>& entries)
    {
        if (!token)
            return false;

        DWORD size = 0;
        GetTokenInformation(token, TokenGroups, nullptr, 0, &size);
        DWORD queryErr = GetLastError();
        if (queryErr != ERROR_INSUFFICIENT_BUFFER || size == 0)
            return false;

        std::vector<BYTE> buffer(size);
        if (!GetTokenInformation(token, TokenGroups, buffer.data(), size, &size))
            return false;

        auto groups = reinterpret_cast<const TOKEN_GROUPS*>(buffer.data());
        for (DWORD i = 0; i < groups->GroupCount; ++i)
        {
            const SID_AND_ATTRIBUTES& group = groups->Groups[i];
            if ((group.Attributes & SE_GROUP_LOGON_ID) == SE_GROUP_LOGON_ID)
                return AppendSidCopy(entries, group.Sid);
        }

        return false;
    }

    std::vector<SID_AND_ATTRIBUTES> BuildSidAttributes(std::vector<SidEntry>& entries, DWORD attributes = 0)
    {
        std::vector<SID_AND_ATTRIBUTES> result;
        result.reserve(entries.size());
        for (SidEntry& entry : entries)
        {
            if (!entry.bytes.empty())
            {
                SID_AND_ATTRIBUTES item{};
                item.Sid = entry.bytes.data();
                item.Attributes = attributes;
                result.push_back(item);
            }
        }
        return result;
    }

    bool TokenContainsSid(HANDLE token, PSID sid)
    {
        if (!token || !sid)
            return false;

        DWORD size = 0;
        GetTokenInformation(token, TokenGroups, nullptr, 0, &size);
        if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || size == 0)
            return false;

        std::vector<BYTE> buffer(size);
        if (!GetTokenInformation(token, TokenGroups, buffer.data(), size, &size))
            return false;

        auto groups = reinterpret_cast<const TOKEN_GROUPS*>(buffer.data());
        for (DWORD i = 0; i < groups->GroupCount; ++i)
        {
            if (groups->Groups[i].Sid && EqualSid(groups->Groups[i].Sid, sid))
                return true;
        }
        return false;
    }

    void AppendSidToDisableIfPresent(HANDLE token, WELL_KNOWN_SID_TYPE type, std::vector<SidEntry>& entries)
    {
        SidEntry candidate;
        DWORD size = SECURITY_MAX_SID_SIZE;
        candidate.bytes.assign(size, 0);
        if (!CreateWellKnownSid(type, nullptr, candidate.bytes.data(), &size) || size == 0)
            return;

        candidate.bytes.resize(size);
        if (TokenContainsSid(token, candidate.bytes.data()))
            entries.push_back(std::move(candidate));
    }

    void AppendBuiltinAliasSidToDisableIfPresent(HANDLE token, DWORD aliasRid, std::vector<SidEntry>& entries)
    {
        SID_IDENTIFIER_AUTHORITY ntAuthority = SECURITY_NT_AUTHORITY;
        PSID aliasSid = nullptr;
        if (!AllocateAndInitializeSid(&ntAuthority, 2,
            SECURITY_BUILTIN_DOMAIN_RID,
            aliasRid,
            0, 0, 0, 0, 0, 0,
            &aliasSid))
            return;

        if (TokenContainsSid(token, aliasSid))
        {
            DWORD sidLength = GetLengthSid(aliasSid);
            if (sidLength != 0)
            {
                SidEntry entry;
                entry.bytes.assign(sidLength, 0);
                if (CopySid(sidLength, entry.bytes.data(), aliasSid))
                    entries.push_back(std::move(entry));
            }
        }

        FreeSid(aliasSid);
    }

    bool SetLowIntegrityLevel(HANDLE token, std::wstring& message)
    {
        if (!token)
        {
            message = L"低完整性级别令牌无效。";
            return false;
        }

        SID_IDENTIFIER_AUTHORITY mandatoryAuthority = SECURITY_MANDATORY_LABEL_AUTHORITY;
        PSID lowIntegritySid = nullptr;
        if (!AllocateAndInitializeSid(&mandatoryAuthority, 1, SECURITY_MANDATORY_LOW_RID,
            0, 0, 0, 0, 0, 0, 0, &lowIntegritySid))
        {
            message = L"创建低完整性级别 SID 失败：" + ErrorFromLastError(GetLastError());
            return false;
        }

        TOKEN_MANDATORY_LABEL label{};
        label.Label.Attributes = SE_GROUP_INTEGRITY;
        label.Label.Sid = lowIntegritySid;

        DWORD labelSize = sizeof(label) + GetLengthSid(lowIntegritySid);
        BOOL ok = SetTokenInformation(token, TokenIntegrityLevel, &label, labelSize);
        DWORD err = ok ? ERROR_SUCCESS : GetLastError();
        FreeSid(lowIntegritySid);

        if (!ok)
        {
            message = L"设置低完整性级别失败：" + ErrorFromLastError(err);
            return false;
        }

        return true;
    }

    bool DisableAllTokenPrivileges(HANDLE token, std::wstring& message)
    {
        if (!token)
        {
            message = L"令牌无效，无法禁用全部特权。";
            return false;
        }

        DWORD size = 0;
        GetTokenInformation(token, TokenPrivileges, nullptr, 0, &size);
        DWORD queryErr = GetLastError();
        if (queryErr != ERROR_INSUFFICIENT_BUFFER || size == 0)
        {
            if (queryErr == ERROR_SUCCESS || size == 0)
                return true;
            message = L"读取令牌特权失败：" + ErrorFromLastError(queryErr);
            return false;
        }

        std::vector<BYTE> buffer(size);
        if (!GetTokenInformation(token, TokenPrivileges, buffer.data(), size, &size))
        {
            message = L"读取令牌特权失败：" + ErrorFromLastError(GetLastError());
            return false;
        }

        PTOKEN_PRIVILEGES privileges = reinterpret_cast<PTOKEN_PRIVILEGES>(buffer.data());
        if (privileges->PrivilegeCount == 0)
            return true;

        for (DWORD i = 0; i < privileges->PrivilegeCount; ++i)
            privileges->Privileges[i].Attributes = 0;

        SetLastError(ERROR_SUCCESS);
        if (!AdjustTokenPrivileges(token, FALSE, privileges, size, nullptr, nullptr))
        {
            message = L"禁用令牌全部特权失败：" + ErrorFromLastError(GetLastError());
            return false;
        }

        DWORD adjustErr = GetLastError();
        if (adjustErr != ERROR_SUCCESS)
        {
            message = L"禁用令牌全部特权失败：" + ErrorFromLastError(adjustErr);
            return false;
        }

        return true;
    }

    bool IsPrimaryTokenHandle(HANDLE token)
    {
        if (!token)
            return false;

        TOKEN_TYPE tokenType = TokenImpersonation;
        DWORD size = 0;
        return GetTokenInformation(token, TokenType, &tokenType, sizeof(tokenType), &size) && tokenType == TokenPrimary;
    }

    bool DuplicatePrimaryTokenForLaunch(HANDLE sourceToken, HANDLE& duplicatedToken, DWORD& errorCode)
    {
        duplicatedToken = nullptr;
        errorCode = ERROR_INVALID_HANDLE;
        if (!sourceToken)
            return false;

        DWORD accessList[] =
        {
            TOKEN_ASSIGN_PRIMARY | TOKEN_DUPLICATE | TOKEN_QUERY |
                TOKEN_ADJUST_DEFAULT | TOKEN_ADJUST_SESSIONID | TOKEN_ADJUST_PRIVILEGES,
            TOKEN_ASSIGN_PRIMARY | TOKEN_DUPLICATE | TOKEN_QUERY |
                TOKEN_ADJUST_DEFAULT | TOKEN_ADJUST_PRIVILEGES,
            TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ADJUST_DEFAULT | TOKEN_ADJUST_PRIVILEGES,
            TOKEN_DUPLICATE | TOKEN_QUERY
        };

        SECURITY_IMPERSONATION_LEVEL levels[] =
        {
            SecurityImpersonation,
            SecurityIdentification,
            SecurityAnonymous
        };

        for (DWORD access : accessList)
        {
            for (SECURITY_IMPERSONATION_LEVEL level : levels)
            {
                if (DuplicateTokenEx(sourceToken, access, nullptr, level, TokenPrimary, &duplicatedToken))
                {
                    errorCode = ERROR_SUCCESS;
                    return true;
                }

                errorCode = GetLastError();
            }
        }

        return false;
    }

    bool DuplicateActiveSessionUserToken(HANDLE& duplicatedToken, std::wstring& message)
    {
        duplicatedToken = nullptr;

        DWORD sessionId = 0;
        if (!GetCurrentProcessSessionId(sessionId))
        {
            message = L"获取当前会话 ID 失败：" + ErrorFromLastError(GetLastError());
            return false;
        }

        HANDLE queryToken = nullptr;
        if (!WTSQueryUserToken(sessionId, &queryToken))
        {
            DWORD err = GetLastError();
            message = L"查询当前会话用户令牌失败：" + ErrorFromLastError(err);
            return false;
        }

        bool elevated = false;
        if (!IsTokenElevated(queryToken, elevated))
        {
            DWORD err = GetLastError();
            CloseHandle(queryToken);
            message = L"检查当前会话用户令牌权限级别失败：" + ErrorFromLastError(err);
            return false;
        }

        if (elevated)
        {
            CloseHandle(queryToken);
            message = L"当前会话用户令牌仍为管理员令牌，已取消启动。";
            return false;
        }

        DWORD err = ERROR_SUCCESS;
        bool ok = DuplicatePrimaryTokenForLaunch(queryToken, duplicatedToken, err);
        if (!ok && err == ERROR_BAD_IMPERSONATION_LEVEL && IsPrimaryTokenHandle(queryToken))
        {
            duplicatedToken = queryToken;
            queryToken = nullptr;
            ok = true;
            err = ERROR_SUCCESS;
            DebugLog(L"当前会话用户令牌无法再次复制，已直接使用 WTS 返回的主令牌。会话 ID：" + std::to_wstring(sessionId));
        }

        if (queryToken)
            CloseHandle(queryToken);

        if (!ok)
        {
            message = L"复制当前会话用户令牌失败：" + ErrorFromLastError(err);
            return false;
        }

        DebugLog(L"已取得当前会话用户非管理员令牌。会话 ID：" + std::to_wstring(sessionId));
        return true;
    }

    bool TokenUserEqualsSid(HANDLE token, PSID expectedSid)
    {
        if (!token || !expectedSid || !IsValidSid(expectedSid))
            return false;

        std::vector<BYTE> tokenUserBuffer;
        if (!ReadTokenUser(token, tokenUserBuffer) || tokenUserBuffer.size() < sizeof(TOKEN_USER))
            return false;

        auto tokenUser = reinterpret_cast<const TOKEN_USER*>(tokenUserBuffer.data());
        if (!tokenUser || !tokenUser->User.Sid)
            return false;

        return EqualSid(tokenUser->User.Sid, expectedSid) != FALSE;
    }

    bool TryDuplicateProcessTokenForCurrentUser(PROCESSENTRY32W& pe, DWORD currentSessionId, PSID currentUserSid, HANDLE& duplicatedToken)
    {
        duplicatedToken = nullptr;

        if (pe.th32ProcessID == 0 || pe.th32ProcessID == GetCurrentProcessId())
            return false;

        DWORD processSessionId = 0;
        if (!ProcessIdToSessionId(pe.th32ProcessID, &processSessionId) || processSessionId != currentSessionId)
            return false;

        HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pe.th32ProcessID);
        if (!process)
            process = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, pe.th32ProcessID);
        if (!process)
            return false;

        HANDLE token = nullptr;
        DWORD desiredAccess = TOKEN_ASSIGN_PRIMARY | TOKEN_DUPLICATE | TOKEN_QUERY |
            TOKEN_ADJUST_DEFAULT | TOKEN_ADJUST_SESSIONID | TOKEN_ADJUST_PRIVILEGES;
        if (!OpenProcessToken(process, desiredAccess, &token))
        {
            if (!OpenProcessToken(process, TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ADJUST_DEFAULT | TOKEN_ADJUST_PRIVILEGES, &token))
            {
                CloseHandle(process);
                return false;
            }
        }
        CloseHandle(process);

        if (!TokenUserEqualsSid(token, currentUserSid))
        {
            CloseHandle(token);
            return false;
        }

        bool elevated = false;
        if (!IsTokenElevated(token, elevated) || elevated)
        {
            CloseHandle(token);
            return false;
        }

        DWORD dupErr = ERROR_SUCCESS;
        bool ok = DuplicatePrimaryTokenForLaunch(token, duplicatedToken, dupErr);
        if (!ok && dupErr == ERROR_BAD_IMPERSONATION_LEVEL && IsPrimaryTokenHandle(token))
        {
            duplicatedToken = token;
            token = nullptr;
            ok = true;
            DebugLog(L"当前会话进程令牌无法再次复制，已直接使用原主令牌。PID：" + std::to_wstring(pe.th32ProcessID));
        }

        if (token)
            CloseHandle(token);

        if (!ok)
        {
            DebugLog(L"复制当前会话进程令牌失败，PID " + std::to_wstring(pe.th32ProcessID) + L"：" + ErrorFromLastError(dupErr));
            return false;
        }

        DebugLog(L"已从当前会话进程取得当前用户非管理员令牌，进程：" + std::wstring(pe.szExeFile) + L"，PID：" + std::to_wstring(pe.th32ProcessID));
        return true;
    }

    bool DuplicateCurrentSessionProcessUserToken(HANDLE& duplicatedToken, std::wstring& message)
    {
        duplicatedToken = nullptr;

        DWORD currentSessionId = 0;
        if (!GetCurrentProcessSessionId(currentSessionId))
        {
            message = L"获取当前会话 ID 失败：" + ErrorFromLastError(GetLastError());
            return false;
        }

        HANDLE currentToken = nullptr;
        if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &currentToken))
        {
            message = L"打开当前进程令牌以读取用户 SID 失败：" + ErrorFromLastError(GetLastError());
            return false;
        }

        std::vector<BYTE> currentUserBuffer;
        if (!ReadTokenUser(currentToken, currentUserBuffer) || currentUserBuffer.size() < sizeof(TOKEN_USER))
        {
            DWORD err = GetLastError();
            CloseHandle(currentToken);
            message = L"读取当前用户 SID 失败：" + ErrorFromLastError(err);
            return false;
        }
        CloseHandle(currentToken);

        auto currentUser = reinterpret_cast<const TOKEN_USER*>(currentUserBuffer.data());
        if (!currentUser || !currentUser->User.Sid)
        {
            message = L"当前用户 SID 无效。";
            return false;
        }

        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snap == INVALID_HANDLE_VALUE)
        {
            message = L"创建进程快照失败：" + ErrorFromLastError(GetLastError());
            return false;
        }

        bool found = false;
        PROCESSENTRY32W pe{};
        pe.dwSize = sizeof(pe);
        if (Process32FirstW(snap, &pe))
        {
            do
            {
                if (TryDuplicateProcessTokenForCurrentUser(pe, currentSessionId, currentUser->User.Sid, duplicatedToken))
                {
                    found = true;
                    break;
                }
            } while (Process32NextW(snap, &pe));
        }
        else
        {
            DWORD err = GetLastError();
            CloseHandle(snap);
            message = L"枚举当前会话进程失败：" + ErrorFromLastError(err);
            return false;
        }

        CloseHandle(snap);

        if (!found)
        {
            message = L"当前会话中未找到可复制的当前用户非管理员进程令牌。";
            return false;
        }

        return true;
    }

    bool DuplicateCurrentProcessLimitedToken(HANDLE& duplicatedToken, std::wstring& message)
    {
        duplicatedToken = nullptr;

        HANDLE processToken = nullptr;
        DWORD processTokenAccess = TOKEN_ASSIGN_PRIMARY | TOKEN_DUPLICATE | TOKEN_QUERY |
            TOKEN_ADJUST_DEFAULT | TOKEN_ADJUST_SESSIONID | TOKEN_ADJUST_PRIVILEGES;
        if (!OpenProcessToken(GetCurrentProcess(), processTokenAccess, &processToken))
        {
            DWORD firstErr = GetLastError();
            if (!OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY, &processToken))
            {
                message = L"打开当前进程令牌失败：" + ErrorFromLastError(firstErr);
                return false;
            }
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

        bool elevated = false;
        if (!IsTokenElevated(sourceToken, elevated))
        {
            DWORD err = GetLastError();
            if (linkedToken)
                CloseHandle(linkedToken);
            CloseHandle(processToken);
            message = L"检查当前用户令牌权限级别失败：" + ErrorFromLastError(err);
            return false;
        }

        if (elevated)
        {
            if (linkedToken)
                CloseHandle(linkedToken);
            CloseHandle(processToken);
            message = L"未找到当前用户的非管理员令牌，已取消启动，避免以管理员身份运行目标程序。";
            return false;
        }

        DWORD err = ERROR_SUCCESS;
        BOOL ok = DuplicatePrimaryTokenForLaunch(sourceToken, duplicatedToken, err);
        if (!ok && err == ERROR_BAD_IMPERSONATION_LEVEL && IsPrimaryTokenHandle(sourceToken))
        {
            duplicatedToken = sourceToken;
            if (sourceToken == linkedToken)
                linkedToken = nullptr;
            else
                processToken = nullptr;
            ok = TRUE;
            err = ERROR_SUCCESS;
            DebugLog(L"当前用户非管理员主令牌无法再次复制，已直接使用原主令牌句柄。");
        }

        if (linkedToken)
            CloseHandle(linkedToken);
        if (processToken)
            CloseHandle(processToken);

        if (!ok)
        {
            message = L"复制当前用户非管理员令牌失败：" + ErrorFromLastError(err);
            return false;
        }

        return true;
    }

    bool DuplicateCurrentUnelevatedUserToken(HANDLE& duplicatedToken, std::wstring& message)
    {
        duplicatedToken = nullptr;

        HWND tray = FindWindowW(L"Shell_TrayWnd", nullptr);
        if (tray)
        {
            HANDLE shellToken = nullptr;
            DWORD shellProcessId = 0;
            std::wstring shellMessage;
            if (DuplicateShellExplorerToken(tray, shellToken, shellProcessId, shellMessage))
            {
                bool elevated = false;
                if (IsTokenElevated(shellToken, elevated) && !elevated)
                {
                    duplicatedToken = shellToken;
                    DebugLog(L"已取得 Explorer 的当前用户非管理员令牌，PID：" + std::to_wstring(shellProcessId));
                    return true;
                }

                DebugLog(L"Explorer 令牌不可用或仍为管理员令牌，改用当前会话用户令牌。PID：" + std::to_wstring(shellProcessId));
                CloseHandle(shellToken);
            }
            else if (!shellMessage.empty())
            {
                DebugLog(L"取得 Explorer 用户令牌失败，改用当前会话用户令牌：" + shellMessage);
            }
        }

        std::wstring processMessage;
        if (DuplicateCurrentSessionProcessUserToken(duplicatedToken, processMessage))
            return true;
        if (!processMessage.empty())
            DebugLog(L"从当前会话进程取得用户令牌失败，改用 WTS 当前会话用户令牌：" + processMessage);

        std::wstring wtsMessage;
        if (DuplicateActiveSessionUserToken(duplicatedToken, wtsMessage))
            return true;
        if (!wtsMessage.empty())
            DebugLog(L"取得当前会话用户令牌失败，改用当前进程 linked token：" + wtsMessage);

        if (DuplicateCurrentProcessLimitedToken(duplicatedToken, message))
            return true;

        if (!processMessage.empty() || !wtsMessage.empty())
        {
            std::wstring linkedMessage = message;
            message = L"无法取得当前用户非管理员令牌。";
            if (!processMessage.empty())
                message += L" 当前会话进程方式：" + processMessage;
            if (!wtsMessage.empty())
                message += L" WTS 方式：" + wtsMessage;
            if (!linkedMessage.empty())
                message += L" 当前进程 linked token 方式：" + linkedMessage;
        }
        return false;
    }

    bool CreateRestrictedCurrentUserToken(HANDLE baseToken, bool disableAllPrivileges, HANDLE& restrictedToken, std::wstring& message)
    {
        restrictedToken = nullptr;
        if (!baseToken)
        {
            message = L"当前用户非管理员令牌无效，无法创建受限令牌。";
            return false;
        }

        std::vector<SidEntry> disableSids;
        disableSids.reserve(8);
        AppendSidToDisableIfPresent(baseToken, WinBuiltinAdministratorsSid, disableSids);
        AppendSidToDisableIfPresent(baseToken, WinBuiltinPowerUsersSid, disableSids);
        AppendSidToDisableIfPresent(baseToken, WinBuiltinAccountOperatorsSid, disableSids);
        AppendSidToDisableIfPresent(baseToken, WinBuiltinBackupOperatorsSid, disableSids);
        AppendSidToDisableIfPresent(baseToken, WinBuiltinPrintOperatorsSid, disableSids);
        AppendBuiltinAliasSidToDisableIfPresent(baseToken, DOMAIN_ALIAS_RID_SYSTEM_OPS, disableSids);

        std::vector<SidEntry> restrictedSids;
        restrictedSids.reserve(8);
        if (!AppendWellKnownSid(restrictedSids, WinWorldSid))
        {
            message = L"创建受限 SID 列表失败：无法加入 Everyone SID。";
            return false;
        }
        if (!AppendWellKnownSid(restrictedSids, WinAuthenticatedUserSid))
        {
            message = L"创建受限 SID 列表失败：无法加入 Authenticated Users SID。";
            return false;
        }
        if (!AppendWellKnownSid(restrictedSids, WinBuiltinUsersSid))
        {
            message = L"创建受限 SID 列表失败：无法加入 Users SID。";
            return false;
        }
        if (!AppendWellKnownSid(restrictedSids, WinInteractiveSid))
        {
            message = L"创建受限 SID 列表失败：无法加入 Interactive SID。";
            return false;
        }
        if (!AppendTokenUserSid(baseToken, restrictedSids))
        {
            message = L"创建受限 SID 列表失败：无法加入当前用户 SID。";
            return false;
        }
        if (!AppendTokenLogonSid(baseToken, restrictedSids))
        {
            message = L"创建受限 SID 列表失败：无法加入当前登录会话 SID。";
            return false;
        }

        std::vector<SID_AND_ATTRIBUTES> disableAttributes = BuildSidAttributes(disableSids, 0);
        std::vector<SID_AND_ATTRIBUTES> restrictedAttributes = BuildSidAttributes(restrictedSids, 0);

        HANDLE tempToken = nullptr;
        DWORD flags = WRITE_RESTRICTED;
        if (disableAllPrivileges)
            flags |= DISABLE_MAX_PRIVILEGE;

        BOOL ok = CreateRestrictedToken(
            baseToken,
            flags,
            static_cast<DWORD>(disableAttributes.size()),
            disableAttributes.empty() ? nullptr : disableAttributes.data(),
            0,
            nullptr,
            static_cast<DWORD>(restrictedAttributes.size()),
            restrictedAttributes.empty() ? nullptr : restrictedAttributes.data(),
            &tempToken);

        DWORD firstErr = ok ? ERROR_SUCCESS : GetLastError();
        if (!ok)
        {
            DebugLog(L"创建写入受限令牌失败，改用完全受限令牌并保留限制 SID 列表：" + ErrorFromLastError(firstErr));
            DWORD fallbackFlags = disableAllPrivileges ? DISABLE_MAX_PRIVILEGE : 0;
            ok = CreateRestrictedToken(
                baseToken,
                fallbackFlags,
                static_cast<DWORD>(disableAttributes.size()),
                disableAttributes.empty() ? nullptr : disableAttributes.data(),
                0,
                nullptr,
                static_cast<DWORD>(restrictedAttributes.size()),
                restrictedAttributes.empty() ? nullptr : restrictedAttributes.data(),
                &tempToken);
        }

        DWORD err = ok ? ERROR_SUCCESS : GetLastError();
        if (!ok)
        {
            message = L"创建受限令牌失败：" + ErrorFromLastError(firstErr) + L"；完全受限方式也失败：" + ErrorFromLastError(err);
            return false;
        }

        DWORD desiredAccess = TOKEN_ASSIGN_PRIMARY | TOKEN_DUPLICATE | TOKEN_QUERY |
            TOKEN_ADJUST_DEFAULT | TOKEN_ADJUST_SESSIONID | TOKEN_ADJUST_PRIVILEGES;
        ok = DuplicateTokenEx(tempToken, desiredAccess, nullptr, SecurityImpersonation, TokenPrimary, &restrictedToken);
        err = ok ? ERROR_SUCCESS : GetLastError();
        CloseHandle(tempToken);

        if (!ok)
        {
            message = L"复制受限主令牌失败：" + ErrorFromLastError(err);
            return false;
        }

        return true;
    }

    bool CreateLowIntegrityCurrentUserToken(HANDLE baseToken, HANDLE& lowToken, std::wstring& message)
    {
        lowToken = nullptr;
        if (!baseToken)
        {
            message = L"当前用户非管理员令牌无效，无法创建低完整性级别令牌。";
            return false;
        }

        DWORD desiredAccess = TOKEN_ASSIGN_PRIMARY | TOKEN_DUPLICATE | TOKEN_QUERY |
            TOKEN_ADJUST_DEFAULT | TOKEN_ADJUST_SESSIONID | TOKEN_ADJUST_PRIVILEGES;
        if (!DuplicateTokenEx(baseToken, desiredAccess, nullptr, SecurityImpersonation, TokenPrimary, &lowToken))
        {
            message = L"复制低完整性级别主令牌失败：" + ErrorFromLastError(GetLastError());
            return false;
        }

        if (!SetLowIntegrityLevel(lowToken, message))
        {
            CloseHandle(lowToken);
            lowToken = nullptr;
            return false;
        }

        return true;
    }

    bool IsCurrentUserBasedRunMode(int mode)
    {
        return mode == IDC_MODE_CURRENT || mode == IDC_MODE_RESTRICTED || mode == IDC_MODE_LOW_INTEGRITY;
    }

    const wchar_t* CurrentUserRunModeName(int mode)
    {
        switch (mode)
        {
        case IDC_MODE_RESTRICTED:
            return L"当前用户受限令牌";
        case IDC_MODE_LOW_INTEGRITY:
            return L"当前用户低完整性级别";
        default:
            return L"当前用户非管理员身份";
        }
    }

    std::wstring GetExecutableDirectory(const std::wstring& executablePath)
    {
        size_t pos = executablePath.find_last_of(L"\\/");
        if (pos == std::wstring::npos)
            return L"";
        return executablePath.substr(0, pos);
    }

    bool CreateProcessAsPreparedCurrentUserToken(HANDLE launchToken, HANDLE environmentToken, const std::wstring& executablePath, const wchar_t* modeName, std::wstring& message)
    {
        if (!launchToken)
        {
            message = L"当前用户启动令牌无效。";
            return false;
        }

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
        DWORD creationFlags = CREATE_NEW_CONSOLE;
        HANDLE envSourceToken = environmentToken ? environmentToken : launchToken;
        if (!envSourceToken)
        {
            message = L"当前用户环境令牌无效，已取消启动。";
            return false;
        }

        if (!CreateEnvironmentBlock(&environment, envSourceToken, FALSE))
        {
            DWORD envErr = GetLastError();
            std::wstring modeText = modeName ? modeName : L"当前用户非管理员身份";
            message = std::wstring(L"以") + modeText + L"启动失败：创建当前用户环境块失败：" + ErrorFromLastError(envErr);
            DebugLog(message);
            return false;
        }
        creationFlags |= CREATE_UNICODE_ENVIRONMENT;

        std::wstring cmdLine = QuoteArgument(executablePath);
        std::wstring workingDir = GetExecutableDirectory(executablePath);
        const wchar_t* currentDirectory = workingDir.empty() ? nullptr : workingDir.c_str();

        BOOL ok = CreateProcessAsUserW(
            launchToken,
            executablePath.c_str(),
            cmdLine.data(),
            nullptr,
            nullptr,
            FALSE,
            creationFlags,
            environment,
            currentDirectory,
            &si,
            &pi);

        DWORD firstErr = ok ? ERROR_SUCCESS : GetLastError();
        if (!ok)
        {
            std::wstring fallbackCmd = QuoteArgument(executablePath);
            ok = CreateProcessWithTokenW(
                launchToken,
                0,
                executablePath.c_str(),
                fallbackCmd.data(),
                creationFlags,
                environment,
                currentDirectory,
                &si,
                &pi);
        }

        DWORD err = ok ? ERROR_SUCCESS : GetLastError();
        if (environment)
            DestroyEnvironmentBlock(environment);

        std::wstring modeText = modeName ? modeName : L"当前用户非管理员身份";
        if (!ok)
        {
            message = std::wstring(L"以") + modeText + L"启动失败：" + ErrorFromLastError(firstErr) + L"；备用方式也失败：" + ErrorFromLastError(err);
            return false;
        }

        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        message = std::wstring(L"已以") + modeText + L"启动：" + QuoteArgument(executablePath);
        return true;
    }

    bool RunAsCurrentUserMode(const std::wstring& command, int mode, bool disableAllPrivileges, std::wstring& message)
    {
        std::wstring executablePath;
        if (!ValidateExecutableInput(command, executablePath, message))
            return false;

        HANDLE baseToken = nullptr;
        if (!DuplicateCurrentUnelevatedUserToken(baseToken, message))
            return false;

        HANDLE launchToken = baseToken;
        if (mode == IDC_MODE_RESTRICTED)
        {
            if (!CreateRestrictedCurrentUserToken(baseToken, disableAllPrivileges, launchToken, message))
            {
                CloseHandle(baseToken);
                return false;
            }
        }
        else if (mode == IDC_MODE_LOW_INTEGRITY)
        {
            if (!CreateLowIntegrityCurrentUserToken(baseToken, launchToken, message))
            {
                CloseHandle(baseToken);
                return false;
            }
        }

        if (disableAllPrivileges && !DisableAllTokenPrivileges(launchToken, message))
        {
            if (launchToken != baseToken)
                CloseHandle(launchToken);
            CloseHandle(baseToken);
            return false;
        }

        bool ok = CreateProcessAsPreparedCurrentUserToken(launchToken, baseToken, executablePath, CurrentUserRunModeName(mode), message);
        if (launchToken != baseToken)
            CloseHandle(launchToken);
        CloseHandle(baseToken);
        return ok;
    }

    bool RunAsCurrentUser(const std::wstring& command, std::wstring& message)
    {
        return RunAsCurrentUserMode(command, IDC_MODE_CURRENT, false, message);
    }

    class ScopedHandle
    {
    public:
        ScopedHandle() = default;
        explicit ScopedHandle(HANDLE handle) : handle_(handle) {}
        ~ScopedHandle() { reset(); }

        ScopedHandle(const ScopedHandle&) = delete;
        ScopedHandle& operator=(const ScopedHandle&) = delete;

        ScopedHandle(ScopedHandle&& other) noexcept : handle_(other.handle_) { other.handle_ = nullptr; }
        ScopedHandle& operator=(ScopedHandle&& other) noexcept
        {
            if (this != &other)
            {
                reset();
                handle_ = other.handle_;
                other.handle_ = nullptr;
            }
            return *this;
        }

        HANDLE get() const { return handle_; }
        HANDLE* put()
        {
            reset();
            return &handle_;
        }
        HANDLE detach()
        {
            HANDLE result = handle_;
            handle_ = nullptr;
            return result;
        }
        void reset(HANDLE handle = nullptr)
        {
            if (handle_ && handle_ != INVALID_HANDLE_VALUE)
                CloseHandle(handle_);
            handle_ = handle;
        }
        explicit operator bool() const { return handle_ && handle_ != INVALID_HANDLE_VALUE; }

    private:
        HANDLE handle_{};
    };

    class ScopedServiceHandle
    {
    public:
        ScopedServiceHandle() = default;
        explicit ScopedServiceHandle(SC_HANDLE handle) : handle_(handle) {}
        ~ScopedServiceHandle() { reset(); }

        ScopedServiceHandle(const ScopedServiceHandle&) = delete;
        ScopedServiceHandle& operator=(const ScopedServiceHandle&) = delete;

        SC_HANDLE get() const { return handle_; }
        SC_HANDLE* put()
        {
            reset();
            return &handle_;
        }
        void reset(SC_HANDLE handle = nullptr)
        {
            if (handle_)
                CloseServiceHandle(handle_);
            handle_ = handle;
        }
        explicit operator bool() const { return handle_ != nullptr; }

    private:
        SC_HANDLE handle_{};
    };

    class ScopedThreadTokenReset
    {
    public:
        ~ScopedThreadTokenReset()
        {
            if (!SetThreadToken(nullptr, nullptr))
                DebugLog(L"恢复线程令牌失败：" + ErrorFromLastError(GetLastError()));
        }
    };

    bool EnablePrivilege(HANDLE hToken, const wchar_t* privilegeName)
    {
        LUID luid{};
        if (!LookupPrivilegeValueW(nullptr, privilegeName, &luid))
            return false;

        TOKEN_PRIVILEGES tp{};
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Luid = luid;
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;

        SetLastError(ERROR_SUCCESS);
        if (!AdjustTokenPrivileges(hToken, FALSE, &tp, sizeof(tp), nullptr, nullptr))
            return false;
        return GetLastError() == ERROR_SUCCESS;
    }

    bool EnableAllPrivileges(HANDLE hToken)
    {
        DWORD size = 0;
        GetTokenInformation(hToken, TokenPrivileges, nullptr, 0, &size);
        if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || size == 0)
            return false;

        std::vector<BYTE> buffer(size);
        if (!GetTokenInformation(hToken, TokenPrivileges, buffer.data(), size, &size))
            return false;

        PTOKEN_PRIVILEGES privileges = reinterpret_cast<PTOKEN_PRIVILEGES>(buffer.data());
        for (DWORD i = 0; i < privileges->PrivilegeCount; ++i)
            privileges->Privileges[i].Attributes = SE_PRIVILEGE_ENABLED;

        SetLastError(ERROR_SUCCESS);
        if (!AdjustTokenPrivileges(hToken, FALSE, privileges, size, nullptr, nullptr))
            return false;
        return GetLastError() == ERROR_SUCCESS;
    }

    std::wstring ExpandEnvironmentStringsSafe(const std::wstring& text)
    {
        DWORD needed = ExpandEnvironmentStringsW(text.c_str(), nullptr, 0);
        if (needed == 0)
            return text;

        std::wstring result(needed, L'\0');
        DWORD written = ExpandEnvironmentStringsW(text.c_str(), result.data(), needed);
        if (written == 0 || written > needed)
            return text;

        if (!result.empty() && result.back() == L'\0')
            result.pop_back();
        return result;
    }

    DWORD GetActiveSessionId()
    {
        DWORD result = static_cast<DWORD>(-1);
        PWTS_SESSION_INFOW sessions = nullptr;
        DWORD count = 0;

        if (WTSEnumerateSessionsW(WTS_CURRENT_SERVER_HANDLE, 0, 1, &sessions, &count))
        {
            for (DWORD i = 0; i < count; ++i)
            {
                if (sessions[i].State == WTSActive)
                {
                    result = sessions[i].SessionId;
                    break;
                }
            }
            WTSFreeMemory(sessions);
        }

        if (result == static_cast<DWORD>(-1))
            result = WTSGetActiveConsoleSessionId();
        return result;
    }

    bool OpenProcessTokenByProcessId(DWORD processId, DWORD desiredAccess, HANDLE* phToken)
    {
        if (!phToken)
        {
            SetLastError(ERROR_INVALID_PARAMETER);
            return false;
        }
        *phToken = nullptr;

        ScopedHandle process(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, processId));
        if (!process)
            process.reset(OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, processId));
        if (!process)
            return false;

        ScopedHandle originalToken;
        if (!OpenProcessToken(process.get(), TOKEN_DUPLICATE | TOKEN_QUERY, originalToken.put()))
            return false;

        return DuplicateTokenEx(
            originalToken.get(),
            desiredAccess,
            nullptr,
            SecurityIdentification,
            TokenPrimary,
            phToken) == TRUE;
    }

    bool FindSystemTokenSourceProcesses(DWORD activeSessionId, DWORD& lsassPid, DWORD& winlogonPid)
    {
        lsassPid = 0;
        winlogonPid = 0;

        PWTS_PROCESS_INFOW processes = nullptr;
        DWORD count = 0;
        if (!WTSEnumerateProcessesW(WTS_CURRENT_SERVER_HANDLE, 0, 1, &processes, &count))
            return false;

        for (DWORD i = 0; i < count; ++i)
        {
            PWTS_PROCESS_INFOW process = &processes[i];
            if (!process->pProcessName || !process->pUserSid)
                continue;

            if (!IsWellKnownSid(process->pUserSid, WinLocalSystemSid))
                continue;

            if (lsassPid == 0 && process->SessionId == 0 && _wcsicmp(process->pProcessName, L"lsass.exe") == 0)
                lsassPid = process->ProcessId;
            else if (winlogonPid == 0 && process->SessionId == activeSessionId && _wcsicmp(process->pProcessName, L"winlogon.exe") == 0)
                winlogonPid = process->ProcessId;
        }

        WTSFreeMemory(processes);
        return lsassPid != 0 || winlogonPid != 0;
    }

    bool CreateSystemToken(DWORD desiredAccess, HANDLE* phToken)
    {
        if (!phToken)
        {
            SetLastError(ERROR_INVALID_PARAMETER);
            return false;
        }
        *phToken = nullptr;

        DWORD activeSessionId = GetActiveSessionId();
        if (activeSessionId == static_cast<DWORD>(-1))
        {
            SetLastError(ERROR_NO_TOKEN);
            return false;
        }

        DWORD lsassPid = 0;
        DWORD winlogonPid = 0;
        if (!FindSystemTokenSourceProcesses(activeSessionId, lsassPid, winlogonPid))
        {
            SetLastError(ERROR_INVALID_PARAMETER);
            return false;
        }

        DWORD lastError = ERROR_INVALID_PARAMETER;
        if (lsassPid != 0)
        {
            if (OpenProcessTokenByProcessId(lsassPid, desiredAccess, phToken))
                return true;
            lastError = GetLastError();
        }

        if (winlogonPid != 0)
        {
            if (OpenProcessTokenByProcessId(winlogonPid, desiredAccess, phToken))
                return true;
            lastError = GetLastError();
        }

        SetLastError(lastError);
        return false;
    }

    bool StartServiceAndGetProcessId(const wchar_t* serviceName, DWORD& processId)
    {
        processId = 0;

        ScopedServiceHandle scm(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT));
        if (!scm)
            return false;

        ScopedServiceHandle service(OpenServiceW(scm.get(), serviceName, SERVICE_QUERY_STATUS | SERVICE_START));
        if (!service)
            return false;

        SERVICE_STATUS_PROCESS status{};
        DWORD bytesNeeded = 0;
        if (!QueryServiceStatusEx(service.get(), SC_STATUS_PROCESS_INFO, reinterpret_cast<LPBYTE>(&status), sizeof(status), &bytesNeeded))
            return false;

        if (status.dwCurrentState != SERVICE_RUNNING)
        {
            if (!StartServiceW(service.get(), 0, nullptr) && GetLastError() != ERROR_SERVICE_ALREADY_RUNNING)
                return false;

            if (!QueryServiceStatusEx(service.get(), SC_STATUS_PROCESS_INFO, reinterpret_cast<LPBYTE>(&status), sizeof(status), &bytesNeeded))
                return false;

            ULONGLONG startTick = GetTickCount64();
            DWORD oldCheckPoint = status.dwCheckPoint;
            while (status.dwCurrentState == SERVICE_START_PENDING)
            {
                DWORD waitTime = status.dwWaitHint / 10;
                if (waitTime < 100)
                    waitTime = 100;
                if (waitTime > 1000)
                    waitTime = 1000;
                Sleep(waitTime);

                if (!QueryServiceStatusEx(service.get(), SC_STATUS_PROCESS_INFO, reinterpret_cast<LPBYTE>(&status), sizeof(status), &bytesNeeded))
                    return false;

                if (status.dwCheckPoint > oldCheckPoint)
                {
                    startTick = GetTickCount64();
                    oldCheckPoint = status.dwCheckPoint;
                }
                else if (GetTickCount64() - startTick > static_cast<ULONGLONG>(status.dwWaitHint) + 5000)
                {
                    SetLastError(ERROR_SERVICE_REQUEST_TIMEOUT);
                    return false;
                }
            }
        }

        if (status.dwCurrentState != SERVICE_RUNNING || status.dwProcessId == 0)
        {
            SetLastError(ERROR_SERVICE_NOT_ACTIVE);
            return false;
        }

        processId = status.dwProcessId;
        return true;
    }

    bool OpenServiceProcessToken(const wchar_t* serviceName, DWORD desiredAccess, HANDLE* phToken)
    {
        DWORD processId = 0;
        if (!StartServiceAndGetProcessId(serviceName, processId))
            return false;
        return OpenProcessTokenByProcessId(processId, desiredAccess, phToken);
    }

    bool EnterSystemImpersonation(ScopedHandle& currentContextToken, ScopedHandle& systemContextToken, std::wstring& message)
    {
        ScopedHandle currentProcessToken;
        if (!OpenProcessToken(GetCurrentProcess(), MAXIMUM_ALLOWED, currentProcessToken.put()))
        {
            message = L"打开当前进程令牌失败：" + ErrorFromLastError(GetLastError());
            return false;
        }

        if (!DuplicateTokenEx(currentProcessToken.get(), MAXIMUM_ALLOWED, nullptr, SecurityImpersonation, TokenImpersonation, currentContextToken.put()))
        {
            message = L"复制当前进程模拟令牌失败：" + ErrorFromLastError(GetLastError());
            return false;
        }

        if (!EnablePrivilege(currentContextToken.get(), SE_DEBUG_NAME))
        {
            message = L"启用 SeDebugPrivilege 失败：" + ErrorFromLastError(GetLastError());
            return false;
        }

        if (!SetThreadToken(nullptr, currentContextToken.get()))
        {
            message = L"设置当前线程调试令牌失败：" + ErrorFromLastError(GetLastError());
            return false;
        }

        ScopedHandle originalSystemToken;
        if (!CreateSystemToken(MAXIMUM_ALLOWED, originalSystemToken.put()))
        {
            message = L"获取 System 原始令牌失败：" + ErrorFromLastError(GetLastError());
            return false;
        }

        if (!DuplicateTokenEx(originalSystemToken.get(), MAXIMUM_ALLOWED, nullptr, SecurityImpersonation, TokenImpersonation, systemContextToken.put()))
        {
            message = L"复制 System 模拟令牌失败：" + ErrorFromLastError(GetLastError());
            return false;
        }

        if (!EnableAllPrivileges(systemContextToken.get()))
        {
            message = L"启用 System 上下文全部特权失败：" + ErrorFromLastError(GetLastError());
            return false;
        }

        if (!SetThreadToken(nullptr, systemContextToken.get()))
        {
            message = L"切换到 System 上下文失败：" + ErrorFromLastError(GetLastError());
            return false;
        }

        return true;
    }

    bool CreateTargetPrimaryToken(int mode, bool needSystemContext, bool allPrivs, HANDLE* phToken, std::wstring& message)
    {
        if (!phToken)
        {
            message = L"令牌输出参数无效。";
            return false;
        }
        *phToken = nullptr;

        ScopedHandle originalToken;
        if (mode == IDC_MODE_SYSTEM)
        {
            if (!CreateSystemToken(MAXIMUM_ALLOWED, originalToken.put()))
            {
                message = L"获取 System 令牌失败：" + ErrorFromLastError(GetLastError());
                return false;
            }
        }
        else if (mode == IDC_MODE_TI)
        {
            if (!OpenServiceProcessToken(L"TrustedInstaller", MAXIMUM_ALLOWED, originalToken.put()))
            {
                message = L"获取 TrustedInstaller 令牌失败：" + ErrorFromLastError(GetLastError());
                return false;
            }
        }
        else
        {
            if (!OpenProcessToken(GetCurrentProcess(), MAXIMUM_ALLOWED, originalToken.put()))
            {
                message = L"获取当前进程令牌失败：" + ErrorFromLastError(GetLastError());
                return false;
            }
        }

        ScopedHandle primaryToken;
        if (!DuplicateTokenEx(originalToken.get(), MAXIMUM_ALLOWED, nullptr, SecurityIdentification, TokenPrimary, primaryToken.put()))
        {
            message = L"复制目标主令牌失败：" + ErrorFromLastError(GetLastError());
            return false;
        }

        if (needSystemContext)
        {
            DWORD sessionId = GetActiveSessionId();
            if (sessionId == static_cast<DWORD>(-1))
            {
                message = L"获取当前活动会话失败。";
                return false;
            }

            if (!SetTokenInformation(primaryToken.get(), TokenSessionId, &sessionId, sizeof(sessionId)))
            {
                message = L"设置目标令牌会话失败：" + ErrorFromLastError(GetLastError());
                return false;
            }
        }

        if (allPrivs && !EnableAllPrivileges(primaryToken.get()))
        {
            message = L"启用目标令牌全部特权失败：" + ErrorFromLastError(GetLastError());
            return false;
        }

        *phToken = primaryToken.detach();
        return true;
    }

    bool CreateProcessWithPreparedToken(HANDLE hToken, const std::wstring& command, std::wstring& message)
    {
        std::wstring executablePath;
        if (!ValidateExecutableInput(command, executablePath, message))
            return false;

        STARTUPINFOW si{};
        si.cb = sizeof(si);
        si.lpDesktop = const_cast<LPWSTR>(L"WinSta0\\Default");
        si.dwFlags = STARTF_USESHOWWINDOW;
        si.wShowWindow = SW_SHOWNORMAL;

        PROCESS_INFORMATION pi{};
        ScopedHandle processHandle;
        ScopedHandle threadHandle;

        LPVOID environment = nullptr;
        if (!CreateEnvironmentBlock(&environment, hToken, TRUE))
        {
            message = L"创建目标环境块失败：" + ErrorFromLastError(GetLastError());
            return false;
        }

        std::wstring cmdLine = QuoteArgument(executablePath);
        DWORD creationFlags = CREATE_UNICODE_ENVIRONMENT | CREATE_SUSPENDED | CREATE_NEW_CONSOLE;
        BOOL ok = CreateProcessAsUserW(
            hToken,
            executablePath.c_str(),
            cmdLine.data(),
            nullptr,
            nullptr,
            FALSE,
            creationFlags,
            environment,
            nullptr,
            &si,
            &pi);

        DWORD err = ok ? ERROR_SUCCESS : GetLastError();
        DestroyEnvironmentBlock(environment);

        if (!ok)
        {
            message = L"启动失败：" + ErrorFromLastError(err);
            return false;
        }

        processHandle.reset(pi.hProcess);
        threadHandle.reset(pi.hThread);
        ResumeThread(threadHandle.get());
        message = L"已启动：" + QuoteArgument(executablePath);
        return true;
    }

    bool RunAsAdvancedUser(const std::wstring& command, int mode, bool allPrivs, std::wstring& message)
    {
        std::wstring executablePath;
        if (!ValidateExecutableInput(command, executablePath, message))
            return false;

        if (IsCurrentUserBasedRunMode(mode))
            return RunAsCurrentUserMode(executablePath, mode, allPrivs, message);

        ScopedThreadTokenReset threadTokenReset;
        ScopedHandle currentContextToken;
        ScopedHandle systemContextToken;
        bool needSystemContext = mode == IDC_MODE_SYSTEM || mode == IDC_MODE_TI;

        if (needSystemContext)
        {
            if (!EnterSystemImpersonation(currentContextToken, systemContextToken, message))
                return false;
        }
        else
        {
            ScopedHandle currentProcessToken;
            if (OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, currentProcessToken.put()))
            {
                EnablePrivilege(currentProcessToken.get(), SE_DEBUG_NAME);
                EnablePrivilege(currentProcessToken.get(), SE_ASSIGNPRIMARYTOKEN_NAME);
                EnablePrivilege(currentProcessToken.get(), SE_INCREASE_QUOTA_NAME);
            }
        }

        ScopedHandle targetToken;
        if (!CreateTargetPrimaryToken(mode, needSystemContext, allPrivs, targetToken.put(), message))
            return false;

        return CreateProcessWithPreparedToken(targetToken.get(), executablePath, message);
    }
}
