#include "WinToolKit.h"

namespace wintoolkit
{
    std::wstring ExpandEnvironmentStringsSafe(const std::wstring& text);

    bool HasExeExtension(const std::wstring& path)
    {
        size_t slash = path.find_last_of(L"\\/");
        size_t dot = path.find_last_of(L'.');
        if (dot == std::wstring::npos || (slash != std::wstring::npos && dot < slash))
            return false;

        std::wstring ext = path.substr(dot);
        std::transform(ext.begin(), ext.end(), ext.begin(), [](wchar_t ch)
            {
                return static_cast<wchar_t>(std::towlower(ch));
            });
        return ext == L".exe";
    }

    bool HasPathSeparatorOrDrive(const std::wstring& path)
    {
        return path.find_first_of(L"\\/:") != std::wstring::npos;
    }

    bool ContainsInvalidExecutablePathChar(const std::wstring& path)
    {
        for (wchar_t ch : path)
        {
            if (ch < 32 || ch == L'"' || ch == L'<' || ch == L'>' || ch == L'|' || ch == L'*' || ch == L'?')
                return true;
        }
        return false;
    }

    bool IsAbsoluteDosPath(const std::wstring& path)
    {
        return path.size() >= 3 &&
            std::iswalpha(path[0]) &&
            path[1] == L':' &&
            (path[2] == L'\\' || path[2] == L'/');
    }

    bool IsRelativeOrRemotePath(const std::wstring& path)
    {
        if (path.empty())
            return true;

        if (path.size() >= 2 && path[0] == L'\\' && path[1] == L'\\')
            return true;

        if (!IsAbsoluteDosPath(path))
            return true;

        return false;
    }

    bool FileExistsAndIsExecutable(const std::wstring& path)
    {
        if (!HasExeExtension(path) || IsRelativeOrRemotePath(path))
            return false;

        DWORD attr = GetFileAttributesW(path.c_str());
        return attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY) == 0;
    }

    std::wstring FullPathOrOriginal(const std::wstring& path)
    {
        DWORD needed = GetFullPathNameW(path.c_str(), 0, nullptr, nullptr);
        if (needed == 0)
            return path;

        std::wstring full(needed, L'\0');
        DWORD written = GetFullPathNameW(path.c_str(), needed, full.data(), nullptr);
        if (written == 0 || written >= needed)
            return path;

        full.resize(written);
        return full;
    }

    bool MatchesKnownCommandName(const std::wstring& lowerName, const wchar_t* baseName)
    {
        std::wstring exeName = std::wstring(baseName) + L".exe";
        return lowerName == baseName || lowerName == exeName;
    }

    void AddKnownSystemExecutableCandidates(
        const std::wstring& lowerName,
        const std::wstring& windowsDir,
        const std::wstring& systemDir,
        std::vector<std::wstring>& candidates)
    {
        if (MatchesKnownCommandName(lowerName, L"cmd"))
            candidates.push_back(systemDir + L"\\cmd.exe");
        else if (MatchesKnownCommandName(lowerName, L"powershell"))
            candidates.push_back(systemDir + L"\\WindowsPowerShell\\v1.0\\powershell.exe");
        else if (MatchesKnownCommandName(lowerName, L"notepad"))
        {
            candidates.push_back(systemDir + L"\\notepad.exe");
            candidates.push_back(windowsDir + L"\\notepad.exe");
        }
        else if (MatchesKnownCommandName(lowerName, L"regedit"))
        {
            candidates.push_back(windowsDir + L"\\regedit.exe");
            candidates.push_back(systemDir + L"\\regedit.exe");
        }
        else if (MatchesKnownCommandName(lowerName, L"explorer"))
            candidates.push_back(windowsDir + L"\\explorer.exe");
        else if (MatchesKnownCommandName(lowerName, L"taskmgr"))
            candidates.push_back(systemDir + L"\\Taskmgr.exe");
        else if (MatchesKnownCommandName(lowerName, L"control"))
            candidates.push_back(systemDir + L"\\control.exe");
        else if (MatchesKnownCommandName(lowerName, L"mmc"))
            candidates.push_back(systemDir + L"\\mmc.exe");
        else if (MatchesKnownCommandName(lowerName, L"msconfig"))
            candidates.push_back(systemDir + L"\\msconfig.exe");
        else if (MatchesKnownCommandName(lowerName, L"cleanmgr"))
            candidates.push_back(systemDir + L"\\cleanmgr.exe");
        else if (MatchesKnownCommandName(lowerName, L"eventvwr"))
            candidates.push_back(systemDir + L"\\eventvwr.exe");
        else if (MatchesKnownCommandName(lowerName, L"perfmon"))
            candidates.push_back(systemDir + L"\\perfmon.exe");
        else if (MatchesKnownCommandName(lowerName, L"resmon"))
            candidates.push_back(systemDir + L"\\resmon.exe");
        else if (MatchesKnownCommandName(lowerName, L"mstsc"))
            candidates.push_back(systemDir + L"\\mstsc.exe");
        else if (MatchesKnownCommandName(lowerName, L"dxdiag"))
            candidates.push_back(systemDir + L"\\dxdiag.exe");
        else if (MatchesKnownCommandName(lowerName, L"msinfo32"))
            candidates.push_back(systemDir + L"\\msinfo32.exe");
        else if (MatchesKnownCommandName(lowerName, L"charmap"))
            candidates.push_back(systemDir + L"\\charmap.exe");
        else if (MatchesKnownCommandName(lowerName, L"snippingtool"))
            candidates.push_back(systemDir + L"\\SnippingTool.exe");
        else if (MatchesKnownCommandName(lowerName, L"magnify"))
            candidates.push_back(systemDir + L"\\magnify.exe");
        else if (MatchesKnownCommandName(lowerName, L"osk"))
            candidates.push_back(systemDir + L"\\osk.exe");
        else if (MatchesKnownCommandName(lowerName, L"mspaint"))
            candidates.push_back(systemDir + L"\\mspaint.exe");
        else if (MatchesKnownCommandName(lowerName, L"calc"))
            candidates.push_back(systemDir + L"\\calc.exe");
        else if (MatchesKnownCommandName(lowerName, L"optionalfeatures"))
            candidates.push_back(systemDir + L"\\OptionalFeatures.exe");
    }

    bool TryKnownSystemExecutable(const std::wstring& fileName, std::wstring& resolvedPath)
    {
        resolvedPath.clear();

        std::wstring lower = fileName;
        std::transform(lower.begin(), lower.end(), lower.begin(), [](wchar_t ch)
            {
                return static_cast<wchar_t>(std::towlower(ch));
            });

        wchar_t windowsDir[MAX_PATH]{};
        wchar_t systemDir[MAX_PATH]{};
        if (!GetWindowsDirectoryW(windowsDir, MAX_PATH) || !GetSystemDirectoryW(systemDir, MAX_PATH))
            return false;

        std::vector<std::wstring> candidates;
        AddKnownSystemExecutableCandidates(lower, windowsDir, systemDir, candidates);
        if (candidates.empty())
            return false;

        for (const std::wstring& candidate : candidates)
        {
            if (FileExistsAndIsExecutable(candidate))
            {
                resolvedPath = FullPathOrOriginal(candidate);
                return true;
            }
        }

        return false;
    }

    bool ResolveExecutablePath(const std::wstring& candidate, std::wstring& resolvedPath)
    {
        resolvedPath.clear();
        if (candidate.empty() || ContainsInvalidExecutablePathChar(candidate))
            return false;

        if (HasPathSeparatorOrDrive(candidate))
        {
            if (!FileExistsAndIsExecutable(candidate))
                return false;
            resolvedPath = FullPathOrOriginal(candidate);
            return true;
        }

        return TryKnownSystemExecutable(candidate, resolvedPath);
    }

    bool ValidateExecutableInput(const std::wstring& input, std::wstring& executablePath, std::wstring& message)
    {
        executablePath.clear();
        std::wstring text = Trim(input);
        if (text.empty())
        {
            message = INVALID_INPUT_TEXT;
            return false;
        }

        std::wstring candidate;
        if (text.front() == L'"')
        {
            size_t end = text.find(L'"', 1);
            if (end == std::wstring::npos)
            {
                message = INVALID_INPUT_TEXT;
                return false;
            }

            if (!Trim(text.substr(end + 1)).empty())
            {
                message = INVALID_INPUT_TEXT;
                return false;
            }

            candidate = text.substr(1, end - 1);
        }
        else
        {
            if (text.find(L'"') != std::wstring::npos)
            {
                message = INVALID_INPUT_TEXT;
                return false;
            }
            candidate = text;
        }

        candidate = Trim(ExpandEnvironmentStringsSafe(candidate));

        std::wstring resolvedPath;
        if (!ResolveExecutablePath(candidate, resolvedPath))
        {
            message = INVALID_INPUT_TEXT;
            return false;
        }

        executablePath = resolvedPath;
        return true;
    }

    bool NormalizeExecutableInput(const std::wstring& input, std::wstring& normalizedCommand, std::wstring& message)
    {
        normalizedCommand.clear();
        std::wstring executablePath;
        if (!ValidateExecutableInput(input, executablePath, message))
            return false;

        normalizedCommand = QuoteArgument(executablePath);
        return true;
    }

    std::wstring FirstCommandToken(const std::wstring& command)
    {
        std::wstring text = Trim(command);
        if (text.empty())
            return L"";

        if (text.front() == L'\"')
        {
            size_t end = text.find(L'\"', 1);
            if (end != std::wstring::npos)
                return Trim(text.substr(1, end - 1));

            return Trim(text.substr(1));
        }

        size_t end = text.find_first_of(L" \t");
        if (end == std::wstring::npos)
            return text;

        return Trim(text.substr(0, end));
    }

    bool IsExplorerCommand(const std::wstring& command)
    {
        std::wstring token = FirstCommandToken(ExpandEnvironmentStringsSafe(command));
        if (token.empty())
            return false;

        std::replace(token.begin(), token.end(), L'/', L'\\');
        size_t slash = token.find_last_of(L'\\');
        std::wstring fileName = slash == std::wstring::npos ? token : token.substr(slash + 1);

        std::transform(fileName.begin(), fileName.end(), fileName.begin(), [](wchar_t ch)
            {
                return static_cast<wchar_t>(std::towlower(ch));
            });

        return fileName == L"explorer.exe" || fileName == L"explorer";
    }

    bool ConfirmExplorerAdvancedLaunch(HWND hwnd, const std::wstring& command, int mode)
    {
        if ((mode != IDC_MODE_SYSTEM && mode != IDC_MODE_TI) || !IsExplorerCommand(command))
            return true;

        const wchar_t* modeName = mode == IDC_MODE_SYSTEM ? L"System" : L"TrustedInstaller";
        std::wstring warning = L"正在尝试以 ";
        warning += modeName;
        warning += L" 启动 explorer.exe。\n\n这可能产生意外行为，例如桌面、任务栏或文件管理器异常，\n或不可逆的破坏桌面图标布局。\n\n是否继续？";

        int result = MessageBoxW(hwnd, warning.c_str(), L"警告", MB_ICONWARNING | MB_YESNO | MB_DEFBUTTON2);
        if (result != IDYES)
        {
            SetStatus(L"已取消启动 explorer.exe。");
            return false;
        }

        return true;
    }

    bool BrowseExecutable(HWND hwnd)
    {
        wchar_t file[MAX_PATH]{};
        OPENFILENAMEW ofn{};
        ofn.lStructSize = sizeof(ofn);
        ofn.hwndOwner = hwnd;
        ofn.lpstrFile = file;
        ofn.nMaxFile = MAX_PATH;
        ofn.lpstrFilter = L"程序文件 (*.exe)\0*.exe\0";
        ofn.lpstrDefExt = L"exe";
        ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR | OFN_EXPLORER;
        ofn.lpstrTitle = L"选择要打开的 .exe 程序";
        if (!GetOpenFileNameW(&ofn))
            return false;

        std::wstring normalized;
        std::wstring message;
        if (!NormalizeExecutableInput(file, normalized, message))
        {
            ShowError(hwnd, L"失败", message.empty() ? std::wstring(INVALID_INPUT_TEXT) : message);
            return false;
        }

        SetWindowTextW(g.openCombo, normalized.c_str());
        return true;
    }
}
