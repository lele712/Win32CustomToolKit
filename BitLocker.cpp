#include "WinToolKit.h"

namespace wintoolkit
{
    class WmiConnection
    {
    public:
        ~WmiConnection()
        {
            if (services_)
                services_->Release();
            if (locator_)
                locator_->Release();
            if (coInitialized_)
                CoUninitialize();
        }

        HRESULT Connect()
        {
            HRESULT hr = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
            if (SUCCEEDED(hr))
                coInitialized_ = true;
            else if (hr != RPC_E_CHANGED_MODE)
                return hr;

            hr = CoInitializeSecurity(nullptr, -1, nullptr, nullptr, RPC_C_AUTHN_LEVEL_DEFAULT,
                RPC_C_IMP_LEVEL_IMPERSONATE, nullptr, EOAC_NONE, nullptr);
            if (FAILED(hr) && hr != RPC_E_TOO_LATE)
                return hr;

            hr = CoCreateInstance(CLSID_WbemLocator, nullptr, CLSCTX_INPROC_SERVER, IID_IWbemLocator, reinterpret_cast<void**>(&locator_));
            if (FAILED(hr))
                return hr;

            BSTR ns = SysAllocString(L"ROOT\\CIMV2\\Security\\MicrosoftVolumeEncryption");
            if (!ns)
                return E_OUTOFMEMORY;

            hr = locator_->ConnectServer(ns, nullptr, nullptr, nullptr, 0, nullptr, nullptr, &services_);
            SysFreeString(ns);
            if (FAILED(hr))
                return hr;

            hr = CoSetProxyBlanket(services_, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, nullptr,
                RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE, nullptr, EOAC_NONE);
            return hr;
        }

        IWbemServices* Services() const { return services_; }

    private:
        IWbemLocator* locator_{};
        IWbemServices* services_{};
        bool coInitialized_{};
    };

    DWORD VariantToDword(const VARIANT& v, DWORD fallback = 0)
    {
        switch (v.vt)
        {
        case VT_I1: return static_cast<DWORD>(v.cVal);
        case VT_UI1: return static_cast<DWORD>(v.bVal);
        case VT_I2: return static_cast<DWORD>(v.iVal);
        case VT_UI2: return static_cast<DWORD>(v.uiVal);
        case VT_I4: return static_cast<DWORD>(v.lVal);
        case VT_UI4: return static_cast<DWORD>(v.ulVal);
        case VT_INT: return static_cast<DWORD>(v.intVal);
        case VT_UINT: return static_cast<DWORD>(v.uintVal);
        default: return fallback;
        }
    }

    bool GetObjectPath(IWbemClassObject* obj, BSTR* path)
    {
        if (!path)
            return false;

        *path = nullptr;
        if (!obj)
            return false;

        VARIANT v{};
        VariantInit(&v);
        HRESULT hr = obj->Get(L"__PATH", 0, &v, nullptr, nullptr);
        if (SUCCEEDED(hr) && v.vt == VT_BSTR && v.bstrVal)
            *path = SysAllocString(v.bstrVal);
        VariantClear(&v);
        return *path != nullptr;
    }

    HRESULT ExecWmiUintMethod(IWbemServices* services, IWbemClassObject* obj, const wchar_t* methodName, const wchar_t* outName, DWORD& outValue, DWORD* returnValue = nullptr)
    {
        outValue = 0;
        if (returnValue)
            *returnValue = 0;

        if (!services || !obj || !methodName || !outName)
            return E_INVALIDARG;

        BSTR path = nullptr;
        if (!GetObjectPath(obj, &path))
            return E_FAIL;

        BSTR method = SysAllocString(methodName);
        if (!method)
        {
            SysFreeString(path);
            return E_OUTOFMEMORY;
        }

        IWbemClassObject* outParams = nullptr;
        HRESULT hr = services->ExecMethod(path, method, 0, nullptr, nullptr, &outParams, nullptr);
        SysFreeString(method);
        SysFreeString(path);
        if (FAILED(hr))
            return hr;

        if (outParams)
        {
            VARIANT rv{};
            VariantInit(&rv);
            if (SUCCEEDED(outParams->Get(L"ReturnValue", 0, &rv, nullptr, nullptr)) && returnValue)
                *returnValue = VariantToDword(rv);
            VariantClear(&rv);

            VARIANT ov{};
            VariantInit(&ov);
            hr = outParams->Get(outName, 0, &ov, nullptr, nullptr);
            if (SUCCEEDED(hr))
                outValue = VariantToDword(ov);
            VariantClear(&ov);
            outParams->Release();
        }
        return hr;
    }

    std::vector<BitLockerVolume> QueryBitLockerVolumes(std::wstring& error)
    {
        std::vector<BitLockerVolume> volumes;
        WmiConnection wmi;
        HRESULT hr = wmi.Connect();
        if (FAILED(hr))
        {
            error = L"连接 BitLocker WMI 失败：" + ErrorFromHresult(hr);
            return volumes;
        }

        BSTR lang = SysAllocString(L"WQL");
        BSTR query = SysAllocString(L"SELECT * FROM Win32_EncryptableVolume WHERE DriveLetter IS NOT NULL");
        if (!lang || !query)
        {
            SysFreeString(query);
            SysFreeString(lang);
            error = L"分配 BitLocker WMI 查询字符串失败：内存不足。";
            return volumes;
        }

        IEnumWbemClassObject* enumObj = nullptr;
        hr = wmi.Services()->ExecQuery(lang, query, WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, nullptr, &enumObj);
        SysFreeString(query);
        SysFreeString(lang);
        if (FAILED(hr) || !enumObj)
        {
            error = L"查询 BitLocker 卷失败：" + (FAILED(hr) ? ErrorFromHresult(hr) : L"WMI 未返回枚举对象。");
            return volumes;
        }

        IWbemClassObject* obj = nullptr;
        ULONG returned = 0;
        while (enumObj->Next(WBEM_INFINITE, 1, &obj, &returned) == S_OK && returned == 1)
        {
            VARIANT drive{};
            VariantInit(&drive);
            hr = obj->Get(L"DriveLetter", 0, &drive, nullptr, nullptr);
            if (SUCCEEDED(hr) && drive.vt == VT_BSTR && drive.bstrVal && SysStringLen(drive.bstrVal) >= 2)
            {
                BitLockerVolume vol;
                vol.drive = drive.bstrVal;

                VARIANT ps{};
                VariantInit(&ps);
                if (SUCCEEDED(obj->Get(L"ProtectionStatus", 0, &ps, nullptr, nullptr)))
                    vol.protectionStatus = VariantToDword(ps, 0);
                VariantClear(&ps);

                DWORD lockStatus = 0;
                DWORD ret = 0;
                if (SUCCEEDED(ExecWmiUintMethod(wmi.Services(), obj, L"GetLockStatus", L"LockStatus", lockStatus, &ret)) && ret == 0)
                    vol.lockStatus = lockStatus;

                if (vol.protectionStatus != 0)
                    volumes.push_back(vol);
            }
            VariantClear(&drive);
            obj->Release();
            obj = nullptr;
        }
        enumObj->Release();

        std::sort(volumes.begin(), volumes.end(), [](const BitLockerVolume& a, const BitLockerVolume& b)
            {
                return _wcsicmp(a.drive.c_str(), b.drive.c_str()) < 0;
            });
        return volumes;
    }

    std::wstring DescribeProtection(DWORD status)
    {
        switch (status)
        {
        case 0: return L"保护关闭";
        case 1: return L"保护开启";
        case 2: return L"保护未知";
        default: return L"保护状态 " + std::to_wstring(status);
        }
    }

    std::wstring DescribeLock(DWORD status)
    {
        switch (status)
        {
        case 0: return L"已解锁";
        case 1: return L"已锁定";
        default: return L"锁定状态 " + std::to_wstring(status);
        }
    }

    std::wstring DescribeBitLockerReturn(DWORD code)
    {
        switch (code)
        {
        case 0x00000000: return L"操作成功。";
        case 0x80070005: return L"访问被拒绝，可能有程序正在访问该卷。";
        case 0x80310000: return L"卷已经锁定。";
        case 0x80310001: return L"卷未加密，无法锁定。";
        case 0x80310008: return L"BitLocker 未在该卷启用。";
        case 0x80310021: return L"卷密钥以明文保存在磁盘上，无法锁定。";
        case 0x80310022: return L"缺少可用于解锁的恢复密钥保护器。";
        default: return L"BitLocker 返回：" + FormatHex(code) + L"。";
        }
    }

    bool LockBitLockerDrive(const std::wstring& drive, std::wstring& message)
    {
        if (drive.size() < 2 || !iswalpha(drive[0]) || drive[1] != L':')
        {
            message = INVALID_INPUT_TEXT;
            return false;
        }

        std::wstring normalized;
        normalized.push_back(static_cast<wchar_t>(towupper(drive[0])));
        normalized.push_back(L':');

        WmiConnection wmi;
        HRESULT hr = wmi.Connect();
        if (FAILED(hr))
        {
            message = L"连接 BitLocker WMI 失败：" + ErrorFromHresult(hr);
            return false;
        }

        std::wstring wql = L"SELECT * FROM Win32_EncryptableVolume WHERE DriveLetter='" + normalized + L"'";
        BSTR lang = SysAllocString(L"WQL");
        BSTR query = SysAllocString(wql.c_str());
        if (!lang || !query)
        {
            SysFreeString(query);
            SysFreeString(lang);
            message = L"分配 BitLocker WMI 查询字符串失败：内存不足。";
            return false;
        }

        IEnumWbemClassObject* enumObj = nullptr;
        hr = wmi.Services()->ExecQuery(lang, query, WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, nullptr, &enumObj);
        SysFreeString(query);
        SysFreeString(lang);
        if (FAILED(hr) || !enumObj)
        {
            message = L"查询 BitLocker 卷失败：" + (FAILED(hr) ? ErrorFromHresult(hr) : L"WMI 未返回枚举对象。");
            return false;
        }

        IWbemClassObject* obj = nullptr;
        ULONG returned = 0;
        hr = enumObj->Next(WBEM_INFINITE, 1, &obj, &returned);
        enumObj->Release();
        if (hr != S_OK || returned != 1 || !obj)
        {
            message = INVALID_INPUT_TEXT;
            return false;
        }

        BSTR path = nullptr;
        if (!GetObjectPath(obj, &path))
        {
            obj->Release();
            message = L"读取 BitLocker 对象路径失败。";
            return false;
        }
        obj->Release();

        BSTR className = SysAllocString(L"Win32_EncryptableVolume");
        if (!className)
        {
            SysFreeString(path);
            message = L"分配 BitLocker 类名失败：内存不足。";
            return false;
        }

        IWbemClassObject* cls = nullptr;
        hr = wmi.Services()->GetObject(className, 0, nullptr, &cls, nullptr);
        SysFreeString(className);
        if (FAILED(hr))
        {
            SysFreeString(path);
            message = L"读取 BitLocker 类信息失败：" + ErrorFromHresult(hr);
            return false;
        }

        BSTR method = SysAllocString(L"Lock");
        if (!method)
        {
            cls->Release();
            SysFreeString(path);
            message = L"分配 BitLocker 方法名失败：内存不足。";
            return false;
        }

        IWbemClassObject* inSig = nullptr;
        hr = cls->GetMethod(method, 0, &inSig, nullptr);
        cls->Release();
        if (FAILED(hr) || !inSig)
        {
            SysFreeString(method);
            SysFreeString(path);
            message = L"读取 Lock 方法参数失败：" + ErrorFromHresult(hr);
            return false;
        }

        IWbemClassObject* inParams = nullptr;
        hr = inSig->SpawnInstance(0, &inParams);
        inSig->Release();
        if (FAILED(hr) || !inParams)
        {
            SysFreeString(method);
            SysFreeString(path);
            message = L"创建 Lock 方法参数失败：" + ErrorFromHresult(hr);
            return false;
        }

        VARIANT force{};
        VariantInit(&force);
        force.vt = VT_BOOL;
        force.boolVal = VARIANT_TRUE;
        hr = inParams->Put(L"ForceDismount", 0, &force, 0);
        VariantClear(&force);
        if (FAILED(hr))
        {
            inParams->Release();
            SysFreeString(method);
            SysFreeString(path);
            message = L"设置 ForceDismount 失败：" + ErrorFromHresult(hr);
            return false;
        }

        IWbemClassObject* outParams = nullptr;
        hr = wmi.Services()->ExecMethod(path, method, 0, nullptr, inParams, &outParams, nullptr);
        inParams->Release();
        SysFreeString(method);
        SysFreeString(path);
        if (FAILED(hr))
        {
            message = L"执行 BitLocker Lock 失败：" + ErrorFromHresult(hr);
            return false;
        }

        DWORD returnValue = 0;
        if (outParams)
        {
            VARIANT rv{};
            VariantInit(&rv);
            if (SUCCEEDED(outParams->Get(L"ReturnValue", 0, &rv, nullptr, nullptr)))
                returnValue = VariantToDword(rv);
            VariantClear(&rv);
            outParams->Release();
        }

        message = normalized + L" " + DescribeBitLockerReturn(returnValue);
        return returnValue == 0;
    }

    void PopulateBitLockerDrives()
    {
        if (!g.bitlockerCombo || !IsWindow(g.bitlockerCombo))
            return;

        SendMessageW(g.bitlockerCombo, CB_RESETCONTENT, 0, 0);
        std::wstring error;
        std::vector<BitLockerVolume> volumes = QueryBitLockerVolumes(error);
        if (volumes.empty())
        {
            SendMessageW(g.bitlockerCombo, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"未发现 BitLocker 驱动器"));
            SendMessageW(g.bitlockerCombo, CB_SETCURSEL, 0, 0);
            if (g.lockButton && IsWindow(g.lockButton))
                EnableWindow(g.lockButton, FALSE);
            SetStatus(error.empty() ? L"未发现 BitLocker 驱动器。" : error);
            return;
        }

        for (const auto& vol : volumes)
        {
            std::wstring item = vol.drive + L"    " + DescribeProtection(vol.protectionStatus) + L"，" + DescribeLock(vol.lockStatus);
            SendMessageW(g.bitlockerCombo, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(item.c_str()));
        }
        SendMessageW(g.bitlockerCombo, CB_SETCURSEL, 0, 0);
        if (g.lockButton && IsWindow(g.lockButton))
            EnableWindow(g.lockButton, TRUE);
        SetStatus(L"已发现 BitLocker 驱动器。");
    }

    std::wstring GetComboText(HWND combo)
    {
        if (!combo || !IsWindow(combo))
            return L"";

        int len = GetWindowTextLengthW(combo);
        std::wstring text(static_cast<size_t>(len) + 1, L'\0');
        if (len > 0)
            GetWindowTextW(combo, text.data(), len + 1);
        if (!text.empty() && text.back() == L'\0')
            text.pop_back();
        return text;
    }
}
