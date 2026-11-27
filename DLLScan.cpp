#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wincrypt.h>
#include <wintrust.h>
#include <softpub.h>
#include <string>
#include <vector>
#include <map>
#include <set>
#include <algorithm>
#include <cstdio>
#include <cstring>
#include <cwctype>

#ifdef _MSC_VER
#pragma comment(lib, "wintrust.lib")
#endif

static std::wstring Lower(std::wstring s) {
    for (auto& c : s) c = (wchar_t)towlower(c);
    return s;
}

static std::string ToUtf8(const std::wstring& w) {
    if (w.empty()) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    std::string s(n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), &s[0], n, nullptr, nullptr);
    return s;
}

static bool ReadWholeFile(const std::wstring& path, std::vector<BYTE>& out) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER sz{};
    if (!GetFileSizeEx(h, &sz) || sz.QuadPart > 64LL * 1024 * 1024) { CloseHandle(h); return false; }
    out.resize((size_t)sz.QuadPart);
    DWORD rd = 0;
    BOOL ok = out.empty() ? TRUE : ReadFile(h, out.data(), (DWORD)out.size(), &rd, nullptr);
    CloseHandle(h);
    return ok && rd == out.size();
}

static std::wstring FmtTime(const FILETIME& ft) {
    if (ft.dwLowDateTime == 0 && ft.dwHighDateTime == 0) return L"(unknown)";
    SYSTEMTIME utc, loc;
    if (!FileTimeToSystemTime(&ft, &utc) || !SystemTimeToTzSpecificLocalTime(nullptr, &utc, &loc))
        return L"(invalid)";
    wchar_t b[32];
    swprintf(b, 32, L"%04u-%02u-%02u %02u:%02u:%02u",
             loc.wYear, loc.wMonth, loc.wDay, loc.wHour, loc.wMinute, loc.wSecond);
    return b;
}

typedef LONG(NTAPI* PFN_RtlGetCompressionWorkSpaceSize)(USHORT, PULONG, PULONG);
typedef LONG(NTAPI* PFN_RtlDecompressBufferEx)(USHORT, PUCHAR, ULONG, PUCHAR, ULONG, PULONG, PVOID);

static bool DecompressMAM(const std::vector<BYTE>& in, std::vector<BYTE>& out) {
    if (in.size() < 8 || in[0] != 'M' || in[1] != 'A' || in[2] != 'M') return false;
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    auto pWs  = (PFN_RtlGetCompressionWorkSpaceSize)(void*)GetProcAddress(nt, "RtlGetCompressionWorkSpaceSize");
    auto pDec = (PFN_RtlDecompressBufferEx)(void*)GetProcAddress(nt, "RtlDecompressBufferEx");
    if (!pWs || !pDec) return false;

    USHORT fmt = (USHORT)(in[3] & 0x7F);
    if (fmt == 0) fmt = 4;
    size_t dataOff = (in[3] & 0x80) ? 12 : 8;
    ULONG outSize;
    memcpy(&outSize, &in[4], 4);
    if (in.size() <= dataOff || outSize == 0 || outSize > 256u * 1024 * 1024) return false;

    ULONG wsBuf = 0, wsFrag = 0;
    if (pWs(fmt, &wsBuf, &wsFrag) != 0) return false;
    std::vector<BYTE> ws(wsBuf ? wsBuf : 1);
    out.resize(outSize);
    ULONG finalSize = 0;
    LONG st = pDec(fmt, out.data(), outSize, (PUCHAR)in.data() + dataOff,
                   (ULONG)(in.size() - dataOff), &finalSize, ws.data());
    if (st != 0) return false;
    out.resize(finalSize);
    return true;
}

struct PfData {
    std::wstring name;
    DWORD version = 0;
    FILETIME lastRun{};
    std::vector<std::wstring> files;
    std::wstring err;
};

static PfData ParsePf(const std::wstring& path, const std::wstring& name) {
    PfData d;
    d.name = name;
    std::vector<BYTE> raw, buf;
    if (!ReadWholeFile(path, raw)) { d.err = L"could not read file (run as Administrator)"; return d; }

    if (raw.size() >= 3 && raw[0] == 'M' && raw[1] == 'A' && raw[2] == 'M') {
        if (!DecompressMAM(raw, buf)) { d.err = L"decompression failed"; return d; }
    } else {
        buf.swap(raw);
    }
    if (buf.size() < 0x88 || memcmp(&buf[4], "SCCA", 4) != 0) { d.err = L"not a valid prefetch file"; return d; }

    auto U32 = [&](size_t o) -> DWORD {
        DWORD v = 0;
        if (o + 4 <= buf.size()) memcpy(&v, &buf[o], 4);
        return v;
    };
    d.version = U32(0);
    size_t lr = (d.version == 17) ? 0x78 : 0x80;
    if (lr + 8 <= buf.size()) memcpy(&d.lastRun, &buf[lr], 8);

    DWORD fnOff = U32(0x64), fnSize = U32(0x68);
    if (fnOff == 0 || (size_t)fnOff + fnSize > buf.size()) { d.err = L"filename section out of range"; return d; }

    size_t n = fnSize / 2, i = 0;
    std::vector<wchar_t> w(n);
    if (n) memcpy(w.data(), &buf[fnOff], n * 2);
    while (i < n) {
        size_t j = i;
        while (j < n && w[j]) j++;
        if (j > i) d.files.emplace_back(w.data() + i, j - i);
        i = j + 1;
    }
    return d;
}

struct VolMaps {
    std::map<DWORD, std::wstring> bySerial;
    std::vector<std::pair<std::wstring, std::wstring>> byDevice;
};

static VolMaps BuildVolMaps() {
    VolMaps m;
    DWORD drives = GetLogicalDrives();
    for (int i = 0; i < 26; i++) {
        if (!(drives & (1u << i))) continue;
        wchar_t root[] = { wchar_t(L'A' + i), L':', L'\\', 0 };
        wchar_t dev[]  = { wchar_t(L'A' + i), L':', 0 };
        DWORD serial = 0;
        if (GetVolumeInformationW(root, nullptr, 0, &serial, nullptr, nullptr, nullptr, 0))
            m.bySerial[serial] = dev;
        wchar_t target[1024];
        if (QueryDosDeviceW(dev, target, 1024))
            m.byDevice.push_back({ Lower(target), dev });
    }
    return m;
}

static std::wstring ResolvePath(const std::wstring& raw, const VolMaps& vm) {
    std::wstring low = Lower(raw);
    if (low.rfind(L"\\volume{", 0) == 0) {
        size_t close = raw.find(L'}');
        if (close != std::wstring::npos) {
            std::wstring inner = raw.substr(8, close - 8);
            size_t dash = inner.rfind(L'-');
            if (dash != std::wstring::npos) {
                DWORD serial = wcstoul(inner.c_str() + dash + 1, nullptr, 16);
                auto it = vm.bySerial.find(serial);
                if (it != vm.bySerial.end()) return it->second + raw.substr(close + 1);
            }
        }
        return raw;
    }
    for (auto& d : vm.byDevice) {
        if (low.size() > d.first.size() && low.compare(0, d.first.size(), d.first) == 0 &&
            low[d.first.size()] == L'\\')
            return d.second + raw.substr(d.first.size());
    }
    return raw;
}

static LONG WvtFile(const std::wstring& path) {
    WINTRUST_FILE_INFO fi{};
    fi.cbStruct = sizeof(fi);
    fi.pcwszFilePath = path.c_str();
    WINTRUST_DATA wd{};
    wd.cbStruct = sizeof(wd);
    wd.dwUIChoice = WTD_UI_NONE;
    wd.fdwRevocationChecks = WTD_REVOKE_NONE;
    wd.dwUnionChoice = WTD_CHOICE_FILE;
    wd.pFile = &fi;
    wd.dwStateAction = WTD_STATEACTION_VERIFY;
    wd.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;
    GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    LONG r = WinVerifyTrust((HWND)INVALID_HANDLE_VALUE, &action, &wd);
    wd.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust((HWND)INVALID_HANDLE_VALUE, &action, &wd);
    return r;
}

struct MY_CATALOG_INFO { DWORD cbStruct; WCHAR wszCatalogFile[MAX_PATH]; };
typedef BOOL(WINAPI* PFN_AcqCtx2)(HANDLE*, const GUID*, PCWSTR, const void*, DWORD);
typedef BOOL(WINAPI* PFN_CalcHash2)(HANDLE, HANDLE, DWORD*, BYTE*, DWORD);
typedef HANDLE(WINAPI* PFN_EnumCat)(HANDLE, BYTE*, DWORD, DWORD, HANDLE*);
typedef BOOL(WINAPI* PFN_CatInfo)(HANDLE, MY_CATALOG_INFO*, DWORD);
typedef BOOL(WINAPI* PFN_RelCatCtx)(HANDLE, HANDLE, DWORD);
typedef BOOL(WINAPI* PFN_RelCtx)(HANDLE, DWORD);

static PFN_CalcHash2 pCalc;
static PFN_EnumCat pEnum;
static PFN_CatInfo pInfo;
static PFN_RelCatCtx pRelCat;
static PFN_RelCtx pRel;
static HANDLE g_catCtx[2];

static void InitCatalogs() {
    HMODULE wt = LoadLibraryW(L"wintrust.dll");
    if (!wt) return;
    auto pAcq = (PFN_AcqCtx2)(void*)GetProcAddress(wt, "CryptCATAdminAcquireContext2");
    pCalc   = (PFN_CalcHash2)(void*)GetProcAddress(wt, "CryptCATAdminCalcHashFromFileHandle2");
    pEnum   = (PFN_EnumCat)(void*)GetProcAddress(wt, "CryptCATAdminEnumCatalogFromHash");
    pInfo   = (PFN_CatInfo)(void*)GetProcAddress(wt, "CryptCATCatalogInfoFromContext");
    pRelCat = (PFN_RelCatCtx)(void*)GetProcAddress(wt, "CryptCATAdminReleaseCatalogContext");
    pRel    = (PFN_RelCtx)(void*)GetProcAddress(wt, "CryptCATAdminReleaseContext");
    if (!pAcq || !pCalc || !pEnum || !pInfo || !pRelCat || !pRel) return;
    if (!pAcq(&g_catCtx[0], nullptr, L"SHA256", nullptr, 0)) g_catCtx[0] = nullptr;
    if (!pAcq(&g_catCtx[1], nullptr, nullptr, nullptr, 0))   g_catCtx[1] = nullptr;
}

static void FreeCatalogs() {
    for (auto& h : g_catCtx) if (h && pRel) { pRel(h, 0); h = nullptr; }
}

static bool CatalogFileTrusted(const std::wstring& cat) {
    static std::map<std::wstring, bool> cache;
    std::wstring k = Lower(cat);
    auto it = cache.find(k);
    if (it != cache.end()) return it->second;
    bool ok = WvtFile(cat) == ERROR_SUCCESS;
    cache[k] = ok;
    return ok;
}

static bool CatalogSigned(const std::wstring& path) {
    if (!pCalc) return false;
    HANDLE hf = CreateFileW(path.c_str(), GENERIC_READ,
                            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            nullptr, OPEN_EXISTING, 0, nullptr);
    if (hf == INVALID_HANDLE_VALUE) return false;
    bool ok = false;
    for (HANDLE ctx : g_catCtx) {
        if (!ctx || ok) continue;
        DWORD cb = 0;
        SetFilePointer(hf, 0, nullptr, FILE_BEGIN);
        pCalc(ctx, hf, &cb, nullptr, 0);
        if (!cb) continue;
        std::vector<BYTE> hash(cb);
        SetFilePointer(hf, 0, nullptr, FILE_BEGIN);
        if (!pCalc(ctx, hf, &cb, hash.data(), 0)) continue;
        HANDLE ci = pEnum(ctx, hash.data(), cb, 0, nullptr);
        while (ci) {
            MY_CATALOG_INFO info{};
            info.cbStruct = sizeof(info);
            if (pInfo(ci, &info, 0) && CatalogFileTrusted(info.wszCatalogFile)) {
                ok = true;
                pRelCat(ctx, ci, 0);
                break;
            }
            HANDLE prev = ci;
            ci = pEnum(ctx, hash.data(), cb, 0, &prev);
        }
    }
    CloseHandle(hf);
    return ok;
}

static std::wstring CheckSig(const std::wstring& path, bool& signedOk) {
    signedOk = false;
    LONG r = WvtFile(path);
    if (r == ERROR_SUCCESS) { signedOk = true; return L"Embedded"; }
    if (CatalogSigned(path)) { signedOk = true; return L"Catalog"; }
    if (r == (LONG)TRUST_E_NOSIGNATURE || r == (LONG)TRUST_E_SUBJECT_FORM_UNKNOWN ||
        r == (LONG)TRUST_E_PROVIDER_UNKNOWN)
        return L"UNSIGNED";
    wchar_t b[32];
    swprintf(b, 32, L"BAD 0x%08lX", (unsigned long)r);
    return b;
}

static bool g_is64Os = false;
static std::wstring g_sys32Low;
static std::wstring g_wow64;

static const std::set<std::wstring> kPeExts = {
    L"dll", L"exe", L"sys", L"ocx", L"cpl", L"drv", L"scr", L"efi", L"mui", L"ax", L"acm",
    L"ime", L"tsp", L"mun", L"winmd", L"ds", L"rll", L"pyd", L"node", L"msstyles", L"fon"
};

static std::wstring ExtOf(const std::wstring& lowPath) {
    size_t slash = lowPath.find_last_of(L"\\/");
    size_t dot = lowPath.find_last_of(L'.');
    if (dot == std::wstring::npos || (slash != std::wstring::npos && dot < slash)) return L"";
    return lowPath.substr(dot + 1);
}

static bool HasMZ(const std::wstring& path) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    BYTE b[2] = {};
    DWORD rd = 0;
    BOOL ok = ReadFile(h, b, 2, &rd, nullptr);
    CloseHandle(h);
    return ok && rd == 2 && b[0] == 'M' && b[1] == 'Z';
}

struct FileInfo {
    std::wstring path;
    bool exists = false;
    FILETIME mtime{};
    bool mz = false;
    bool renamed = false;
    bool signedOk = false;
    std::wstring sig = L"N/A";
    int s32only = -1;
};

static const FileInfo& GetInfo(const std::wstring& path) {
    static std::map<std::wstring, FileInfo> cache;
    std::wstring key = Lower(path);
    auto it = cache.find(key);
    if (it != cache.end()) return it->second;

    FileInfo fi;
    fi.path = path;
    WIN32_FILE_ATTRIBUTE_DATA ad;
    if (GetFileAttributesExW(path.c_str(), GetFileExInfoStandard, &ad) &&
        !(ad.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) {
        fi.exists = true;
        fi.mtime = ad.ftLastWriteTime;
        fi.mz = HasMZ(path);
        fi.renamed = fi.mz && !kPeExts.count(ExtOf(key));
        fi.sig = CheckSig(path, fi.signedOk);
        if (g_is64Os && key.rfind(g_sys32Low, 0) == 0) {
            std::wstring rel = path.substr(g_sys32Low.size());
            fi.s32only = (GetFileAttributesW((g_wow64 + rel).c_str()) == INVALID_FILE_ATTRIBUTES) ? 1 : 0;
        }
    }
    return cache.emplace(key, fi).first->second;
}

static std::wstring FormatRow(const FileInfo& f) {
    const wchar_t* flag = (f.exists && (!f.signedOk || f.renamed)) ? L"[!]" : L"   ";
    std::wstring when = f.exists ? FmtTime(f.mtime) : L"(not on disk)";
    const wchar_t* mz = !f.exists ? L"-" : (f.mz ? L"Yes" : L"No");
    const wchar_t* s32 = f.s32only == 1 ? L"YES" : (f.s32only == 0 ? L"No" : L"-");
    wchar_t b[256];
    swprintf(b, 256, L"  %ls %-19ls | Signed: %-14ls | MZ: %-3ls | Sys32-only: %-3ls | ",
             flag, when.c_str(), f.sig.c_str(), mz, s32);
    return std::wstring(b) + f.path + (f.renamed ? L"   <-- RENAMED (MZ header)" : L"") + L"\r\n";
}

static bool NewerFirst(const FileInfo* a, const FileInfo* b) {
    if (a->exists != b->exists) return a->exists;
    if (a->exists) {
        LONG c = CompareFileTime(&a->mtime, &b->mtime);
        if (c != 0) return c > 0;
    }
    return Lower(a->path) < Lower(b->path);
}

typedef BOOL(WINAPI* PFN_Wow64Disable)(PVOID*);

int wmain() {
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOOPENFILEERRORBOX);

    BOOL isWow = FALSE;
    IsWow64Process(GetCurrentProcess(), &isWow);
#ifdef _WIN64
    g_is64Os = true;
#else
    g_is64Os = isWow != FALSE;
    if (isWow) {
        auto f = (PFN_Wow64Disable)(void*)GetProcAddress(GetModuleHandleW(L"kernel32.dll"),
                                                         "Wow64DisableWow64FsRedirection");
        PVOID old = nullptr;
        if (f) f(&old);
    }
#endif

    wchar_t win[MAX_PATH];
    GetSystemWindowsDirectoryW(win, MAX_PATH);
    std::wstring windir = win;
    g_sys32Low = Lower(windir + L"\\System32\\");
    g_wow64 = windir + L"\\SysWOW64\\";
    std::wstring pfDir = windir + L"\\Prefetch\\";

    wchar_t exe[MAX_PATH];
    GetModuleFileNameW(nullptr, exe, MAX_PATH);
    std::wstring outPath = exe;
    outPath = outPath.substr(0, outPath.find_last_of(L'\\') + 1) + L"DLL.txt";

    std::vector<std::wstring> pfNames;
    bool accessDenied = false;
    for (const wchar_t* pat : { L"RUNDLL32.EXE-*.pf", L"REGSVR32.EXE-*.pf" }) {
        WIN32_FIND_DATAW fd;
        HANDLE h = FindFirstFileW((pfDir + pat).c_str(), &fd);
        if (h == INVALID_HANDLE_VALUE) {
            if (GetLastError() == ERROR_ACCESS_DENIED) accessDenied = true;
            continue;
        }
        do { pfNames.push_back(fd.cFileName); } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    std::sort(pfNames.begin(), pfNames.end());

    wprintf(L"Found %zu RUNDLL32/REGSVR32 prefetch file(s). Analysing...\n", pfNames.size());

    InitCatalogs();
    VolMaps vm = BuildVolMaps();

    std::vector<PfData> pfs;
    std::vector<std::vector<const FileInfo*>> pfFiles;
    std::map<std::wstring, std::pair<const FileInfo*, std::set<std::wstring>>> renamedAll;
    std::map<std::wstring, std::wstring> allPaths;

    for (auto& name : pfNames) {
        wprintf(L"  %ls\n", name.c_str());
        PfData d = ParsePf(pfDir + name, name);
        std::vector<const FileInfo*> list;
        std::set<std::wstring> seen;
        for (auto& raw : d.files) {
            std::wstring p = ResolvePath(raw, vm);
            if (!seen.insert(Lower(p)).second) continue;
            allPaths.emplace(Lower(p), p);
            const FileInfo& fi = GetInfo(p);
            list.push_back(&fi);
            if (fi.renamed) {
                auto& e = renamedAll[Lower(p)];
                e.first = &fi;
                e.second.insert(name);
            }
        }
        std::sort(list.begin(), list.end(), NewerFirst);
        pfs.push_back(std::move(d));
        pfFiles.push_back(std::move(list));
    }
    FreeCatalogs();

    std::wstring o;
    SYSTEMTIME now;
    GetLocalTime(&now);
    wchar_t hdr[128];
    swprintf(hdr, 128, L"DLLScan report - %04u-%02u-%02u %02u:%02u:%02u\r\n",
             now.wYear, now.wMonth, now.wDay, now.wHour, now.wMinute, now.wSecond);
    o += hdr;
    o += L"Prefetch folder: " + pfDir + L"\r\n";
    o += L"Legend: [!] = unsigned/invalid signature or renamed MZ file | Sys32-only YES = in System32, no same-named file in SysWOW64\r\n";
    o += L"Files in each section are sorted by last-modified time, newest first.\r\n";
    o += L"================================================================================\r\n\r\n";

    if (pfNames.empty()) {
        o += accessDenied ? L"Access denied to the Prefetch folder. Run as Administrator.\r\n"
                          : L"No RUNDLL32/REGSVR32 prefetch files found (prefetch may be disabled).\r\n";
    }

    o += L"RENAMED FILES WITH MZ HEADER (all prefetch files)\r\n";
    if (renamedAll.empty()) {
        o += L"  none found\r\n";
    } else {
        std::vector<const FileInfo*> rl;
        for (auto& kv : renamedAll) rl.push_back(kv.second.first);
        std::sort(rl.begin(), rl.end(), NewerFirst);
        for (auto* f : rl) {
            o += FormatRow(*f);
            std::wstring refs;
            for (auto& n : renamedAll[Lower(f->path)].second) refs += (refs.empty() ? L"" : L", ") + n;
            o += L"        referenced by: " + refs + L"\r\n";
        }
    }
    o += L"\r\n================================================================================\r\n\r\n";

    for (size_t i = 0; i < pfs.size(); i++) {
        const PfData& d = pfs[i];
        const auto& list = pfFiles[i];
        o += d.name + L"\r\n";
        if (!d.err.empty()) { o += L"  ERROR: " + d.err + L"\r\n\r\n"; continue; }

        size_t nUnsigned = 0, nRenamed = 0, nS32 = 0, nMissing = 0;
        for (auto* f : list) {
            if (!f->exists) { nMissing++; continue; }
            if (!f->signedOk) nUnsigned++;
            if (f->renamed) nRenamed++;
            if (f->s32only == 1) nS32++;
        }
        wchar_t info[256];
        swprintf(info, 256,
                 L"  Last run: %ls | PF version: %lu | Files: %zu | Unsigned: %zu | Renamed MZ: %zu | Sys32-only: %zu | Missing: %zu\r\n",
                 FmtTime(d.lastRun).c_str(), (unsigned long)d.version, list.size(),
                 nUnsigned, nRenamed, nS32, nMissing);
        o += info;

        if (nRenamed) {
            o += L"  -- Renamed (MZ header, non-PE extension) --\r\n";
            for (auto* f : list) if (f->renamed) o += FormatRow(*f);
        }
        o += L"  -- All imports (newest modified first) --\r\n";
        for (auto* f : list) o += FormatRow(*f);
        o += L"\r\n";
    }

    std::string bytes = "\xEF\xBB\xBF" + ToUtf8(o);
    HANDLE h = CreateFileW(outPath.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        wprintf(L"Could not write %ls (error %lu)\n", outPath.c_str(), GetLastError());
        return 1;
    }
    DWORD wr = 0;
    WriteFile(h, bytes.data(), (DWORD)bytes.size(), &wr, nullptr);
    CloseHandle(h);

    std::wstring pathsOut = outPath.substr(0, outPath.find_last_of(L'\\') + 1) + L"DLLPaths.txt";
    std::wstring po;
    for (auto& kv : allPaths) po += kv.second + L"\r\n";
    std::string pbytes = ToUtf8(po);
    h = CreateFileW(pathsOut.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                    FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        wprintf(L"Could not write %ls (error %lu)\n", pathsOut.c_str(), GetLastError());
        return 1;
    }
    wr = 0;
    if (!pbytes.empty()) WriteFile(h, pbytes.data(), (DWORD)pbytes.size(), &wr, nullptr);
    CloseHandle(h);

    wprintf(L"\nDone. Report written to %ls\n", outPath.c_str());
    wprintf(L"Path list written to %ls (%zu paths)\n", pathsOut.c_str(), allPaths.size());
    if (accessDenied) wprintf(L"WARNING: access denied to Prefetch - run as Administrator.\n");
    return 0;
}
