// starry-night-service.cpp
// 繁星（Starry Night）Windows 系统服务与安全桌面（Winlogon / UAC）代理。
// 单文件纯 Win32 API，零第三方依赖；在 GitHub Actions windows-latest 使用 MSVC 直接编译：
//   cl /O2 /EHsc /utf-8 /DUNICODE /D_UNICODE /DNOMINMAX /MT starry-night-service.cpp user32.lib gdi32.lib gdiplus.lib ole32.lib advapi32.lib wtsapi32.lib /Fe:starry-night-service.exe
//
// 运行模式：
//   (无参数)      Windows 服务模式（Session 0，LocalSystem），监听控制管道 \\.\pipe\starry-night-helper-v1
//   --agent       安全桌面代理（在活动控制台会话中由服务拉起），挂接当前输入桌面并抓屏/注入输入
//   --install     安装并启动 StarryNightService
//   --uninstall   停止并卸载 StarryNightService
//   --status      查询服务状态

#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <windows.h>
#include <objidl.h>
#include <gdiplus.h>
#include <wtsapi32.h>
#include <sddl.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cstdint>
#include <string>
#include <vector>
#include <thread>
#include <mutex>
#include <atomic>
#include <algorithm>

static const wchar_t* kServiceName = L"StarryNightService";
static const wchar_t* kServiceDisplay = L"繁星 服务（锁屏与安全桌面支持）";
static const wchar_t* kCtrlPipe = L"\\\\.\\pipe\\starry-night-helper-v1";
static const wchar_t* kFramePipe = L"\\\\.\\pipe\\starry-night-frame-v1";
static const wchar_t* kAgentPipe = L"\\\\.\\pipe\\starry-night-agent-v1";

static SERVICE_STATUS g_svcStatus = {};
static SERVICE_STATUS_HANDLE g_svcHandle = nullptr;
static std::atomic<bool> g_running(true);
static HANDLE g_stopEvent = nullptr;

// 允许 LocalSystem / Administrators 完全控制，Authenticated Users 读写管道
static bool CreatePipeSecurity(SECURITY_ATTRIBUTES* sa, PSECURITY_DESCRIPTOR* outSd) {
    if (!sa || !outSd) return false;
    *outSd = nullptr;
    // D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;AU)
    const wchar_t* sddl = L"D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;AU)";
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, outSd, nullptr)) {
        return false;
    }
    sa->nLength = sizeof(SECURITY_ATTRIBUTES);
    sa->lpSecurityDescriptor = *outSd;
    sa->bInheritHandle = FALSE;
    return true;
}

static std::string JsonGetString(const std::string& json, const char* key) {
    std::string pat = std::string("\"") + key + "\"";
    size_t pos = json.find(pat);
    if (pos == std::string::npos) return "";
    pos = json.find(':', pos + pat.size());
    if (pos == std::string::npos) return "";
    pos = json.find('"', pos + 1);
    if (pos == std::string::npos) return "";
    size_t end = json.find('"', pos + 1);
    if (end == std::string::npos) return "";
    return json.substr(pos + 1, end - pos - 1);
}

static double JsonGetNumber(const std::string& json, const char* key, double defVal) {
    std::string pat = std::string("\"") + key + "\"";
    size_t pos = json.find(pat);
    if (pos == std::string::npos) return defVal;
    pos = json.find(':', pos + pat.size());
    if (pos == std::string::npos) return defVal;
    pos++;
    while (pos < json.size() && (json[pos] == ' ' || json[pos] == '\t')) pos++;
    char* endPtr = nullptr;
    double v = std::strtod(json.c_str() + pos, &endPtr);
    if (endPtr == json.c_str() + pos) return defVal;
    return v;
}

static std::string WideToUtf8(const std::wstring& w) {
    if (w.empty()) return "";
    int len = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    std::string out(len, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), &out[0], len, nullptr, nullptr);
    return out;
}

// 带缓冲的管道行读取器：避免 ReadFile 每次只读 1 字节产生大量系统调用
class PipeLineReader {
public:
    explicit PipeLineReader(HANDLE h) : h_(h) {}
    bool ReadLine(std::string& out) {
        out.clear();
        for (;;) {
            while (pos_ < len_) {
                char ch = buf_[pos_++];
                if (ch == '\n') return true;
                if (ch != '\r') {
                    out.push_back(ch);
                    if (out.size() > 65536) return false;
                }
            }
            pos_ = 0;
            len_ = 0;
            DWORD n = 0;
            if (!ReadFile(h_, buf_, sizeof(buf_), &n, nullptr) || n == 0) {
                return !out.empty();
            }
            len_ = n;
        }
    }
private:
    HANDLE h_;
    char buf_[4096];
    DWORD pos_ = 0;
    DWORD len_ = 0;
};

static bool ReadLine(HANDLE h, std::string& out) {
    PipeLineReader r(h);
    return r.ReadLine(out);
}

static bool WriteAll(HANDLE h, const void* data, DWORD len) {
    const uint8_t* p = static_cast<const uint8_t*>(data);
    DWORD sent = 0;
    while (sent < len) {
        DWORD written = 0;
        if (!WriteFile(h, p + sent, len - sent, &written, nullptr) || written == 0) {
            return false;
        }
        sent += written;
    }
    return true;
}

static bool WriteLine(HANDLE h, const std::string& line) {
    std::string s = line + "\n";
    return WriteAll(h, s.data(), (DWORD)s.size());
}

// 获取当前线程所在或系统当前的输入桌面名称（Default / Winlogon / ...）
static std::string QueryInputDesktopName() {
    HDESK hDesk = OpenInputDesktop(0, FALSE, DESKTOP_READOBJECTS);
    if (!hDesk) return "";
    wchar_t name[128] = {};
    DWORD needed = 0;
    std::string result;
    if (GetUserObjectInformationW(hDesk, UOI_NAME, name, sizeof(name), &needed)) {
        result = WideToUtf8(name);
    }
    CloseDesktop(hDesk);
    return result;
}

// -----------------------------------------------------------------------------
// 安全桌面代理（--agent）：挂载到当前输入桌面，执行 GDI 抓屏和 SendInput 注入
// -----------------------------------------------------------------------------
struct CaptureCfg {
    std::atomic<bool> active{false};
    std::atomic<int> x{0};
    std::atomic<int> y{0};
    std::atomic<int> w{0};
    std::atomic<int> h{0};
    std::atomic<int> maxW{1280};
    std::atomic<int> fps{30};
    std::atomic<int> quality{62};
};

static CaptureCfg g_cap;
static std::mutex g_framePipeMu;
static HANDLE g_framePipe = INVALID_HANDLE_VALUE;
static CLSID g_jpegClsid = {};
static bool g_hasJpegClsid = false;

static bool InitGdiplusJpeg() {
    using namespace Gdiplus;
    UINT num = 0, size = 0;
    GetImageEncodersSize(&num, &size);
    if (size == 0) return false;
    std::vector<uint8_t> buf(size);
    ImageCodecInfo* info = reinterpret_cast<ImageCodecInfo*>(buf.data());
    if (GetImageEncoders(num, size, info) != Ok) return false;
    for (UINT i = 0; i < num; i++) {
        if (info[i].MimeType && wcscmp(info[i].MimeType, L"image/jpeg") == 0) {
            g_jpegClsid = info[i].Clsid;
            g_hasJpegClsid = true;
            return true;
        }
    }
    return false;
}

// 复用的 GDI 抓屏与 JPEG 编码上下文，避免每帧 CreateDIBSection / DeleteObject / malloc
struct CaptureCtx {
    HDC hMem = nullptr;
    HBITMAP hBmp = nullptr;
    HGDIOBJ oldObj = nullptr;
    void* bits = nullptr;
    int outW = 0;
    int outH = 0;
    IStream* memStream = nullptr;
    std::vector<uint8_t> prevFrame;
    DWORD lastSendTick = 0;

    void ReleaseSurface() {
        if (hMem && oldObj) { SelectObject(hMem, oldObj); oldObj = nullptr; }
        if (hBmp) { DeleteObject(hBmp); hBmp = nullptr; }
        if (hMem) { DeleteDC(hMem); hMem = nullptr; }
        bits = nullptr;
        outW = 0;
        outH = 0;
    }

    bool EnsureSurface(HDC hScreen, int w, int h) {
        if (hMem && hBmp && bits && outW == w && outH == h) return true;
        ReleaseSurface();
        hMem = CreateCompatibleDC(hScreen);
        if (!hMem) return false;
        BITMAPINFO bmi = {};
        bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        bmi.bmiHeader.biWidth = w;
        bmi.bmiHeader.biHeight = -h; // top-down
        bmi.bmiHeader.biPlanes = 1;
        bmi.bmiHeader.biBitCount = 32;
        bmi.bmiHeader.biCompression = BI_RGB;
        hBmp = CreateDIBSection(hScreen, &bmi, DIB_RGB_COLORS, &bits, nullptr, 0);
        if (!hBmp || !bits) {
            ReleaseSurface();
            return false;
        }
        oldObj = SelectObject(hMem, hBmp);
        outW = w;
        outH = h;
        prevFrame.clear();
        return true;
    }

    bool EnsureStream() {
        if (memStream) return true;
        return SUCCEEDED(CreateStreamOnHGlobal(nullptr, TRUE, &memStream)) && memStream != nullptr;
    }

    ~CaptureCtx() {
        ReleaseSurface();
        if (memStream) { memStream->Release(); memStream = nullptr; }
    }
};

static bool AttachInputDesktop(std::string& attachedName) {
    HDESK hDesk = OpenInputDesktop(0, FALSE, GENERIC_ALL);
    if (!hDesk) return false;
    wchar_t name[128] = {};
    DWORD needed = 0;
    if (GetUserObjectInformationW(hDesk, UOI_NAME, name, sizeof(name), &needed)) {
        std::string cur = WideToUtf8(name);
        if (!cur.empty() && cur == attachedName) {
            CloseDesktop(hDesk);
            return true;
        }
        if (SetThreadDesktop(hDesk)) {
            attachedName = cur;
            CloseDesktop(hDesk);
            return true;
        }
    }
    CloseDesktop(hDesk);
    return false;
}

static void SendMouseInput(const std::string& type, int btn, double nx, double ny, int dx, int dy, bool hasPhys, int physX, int physY) {
    int vx = GetSystemMetrics(SM_XVIRTUALSCREEN);
    int vy = GetSystemMetrics(SM_YVIRTUALSCREEN);
    int vw = GetSystemMetrics(SM_CXVIRTUALSCREEN);
    int vh = GetSystemMetrics(SM_CYVIRTUALSCREEN);
    if (vw <= 0) vw = GetSystemMetrics(SM_CXSCREEN);
    if (vh <= 0) vh = GetSystemMetrics(SM_CYSCREEN);

    INPUT inp = {};
    inp.type = INPUT_MOUSE;
    if (type == "mm") {
        int px = 0, py = 0;
        if (hasPhys) {
            px = std::max(vx, std::min(vx + vw - 1, physX));
            py = std::max(vy, std::min(vy + vh - 1, physY));
        } else {
            int sw = GetSystemMetrics(SM_CXSCREEN);
            int sh = GetSystemMetrics(SM_CYSCREEN);
            if (sw <= 0) sw = vw;
            if (sh <= 0) sh = vh;
            px = std::max(0, std::min(sw - 1, (int)(nx * sw)));
            py = std::max(0, std::min(sh - 1, (int)(ny * sh)));
        }
        SetCursorPos(px, py);
        inp.mi.dx = (LONG)((double)(px - vx) * 65535.0 / std::max(1, vw - 1));
        inp.mi.dy = (LONG)((double)(py - vy) * 65535.0 / std::max(1, vh - 1));
        inp.mi.dwFlags = MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK;
    } else if (type == "md" || type == "mu") {
        if (hasPhys) {
            int px = std::max(vx, std::min(vx + vw - 1, physX));
            int py = std::max(vy, std::min(vy + vh - 1, physY));
            SetCursorPos(px, py);
        }
        bool down = (type == "md");
        if (btn == 0) inp.mi.dwFlags = down ? MOUSEEVENTF_LEFTDOWN : MOUSEEVENTF_LEFTUP;
        else if (btn == 1) inp.mi.dwFlags = down ? MOUSEEVENTF_MIDDLEDOWN : MOUSEEVENTF_MIDDLEUP;
        else if (btn == 2) inp.mi.dwFlags = down ? MOUSEEVENTF_RIGHTDOWN : MOUSEEVENTF_RIGHTUP;
        else return;
    } else if (type == "wh") {
        if (dy != 0) {
            inp.mi.dwFlags = MOUSEEVENTF_WHEEL;
            // Web deltaY 向下为正，Windows MOUSEEVENTF_WHEEL 向下为负
            inp.mi.mouseData = (DWORD)(-dy);
        } else if (dx != 0) {
            inp.mi.dwFlags = MOUSEEVENTF_HWHEEL;
            inp.mi.mouseData = (DWORD)(dx);
        } else {
            return;
        }
    } else {
        return;
    }
    SendInput(1, &inp, sizeof(INPUT));
}

// 动态加载 sas.dll 发送 Ctrl+Alt+Del（仅 Session 0 服务或高权限可用）
static bool TriggerSendSas() {
    HMODULE hSas = LoadLibraryW(L"sas.dll");
    if (!hSas) return false;
    typedef VOID (WINAPI *SendSasFn)(BOOL AsUser);
    auto fn = reinterpret_cast<SendSasFn>(GetProcAddress(hSas, "SendSAS"));
    if (!fn) {
        FreeLibrary(hSas);
        return false;
    }
    fn(FALSE);
    FreeLibrary(hSas);
    return true;
}

static void WakeDisplayScreen() {
    SetThreadExecutionState(ES_SYSTEM_REQUIRED | ES_DISPLAY_REQUIRED | ES_AWAYMODE_REQUIRED);
    INPUT inp = {};
    inp.type = INPUT_MOUSE;
    inp.mi.dx = 0;
    inp.mi.dy = 0;
    inp.mi.dwFlags = MOUSEEVENTF_MOVE;
    SendInput(1, &inp, sizeof(INPUT));
}

static bool IsExtendedVk(WORD vk) {
    switch (vk) {
        case VK_INSERT: case VK_DELETE: case VK_HOME: case VK_END:
        case VK_PRIOR: case VK_NEXT: case VK_LEFT: case VK_RIGHT:
        case VK_UP: case VK_DOWN: case VK_RCONTROL: case VK_RMENU:
        case VK_DIVIDE: case VK_NUMLOCK:
            return true;
        default:
            return false;
    }
}

static void SendKeyInput(bool down, WORD vk) {
    if (vk == 0) return;
    INPUT inp = {};
    inp.type = INPUT_KEYBOARD;
    inp.ki.wVk = vk;
    inp.ki.wScan = (WORD)MapVirtualKeyW(vk, MAPVK_VK_TO_VSC);
    inp.ki.dwFlags = (down ? 0 : KEYEVENTF_KEYUP) | (IsExtendedVk(vk) ? KEYEVENTF_EXTENDEDKEY : 0);
    SendInput(1, &inp, sizeof(INPUT));
}

static void CaptureOneFrame(
    CaptureCtx& ctx, int capX, int capY, int srcW, int srcH, int outW, int outH, int jpegQuality) {
    HDC hScreen = GetDC(nullptr);
    if (!hScreen) return;
    if (!ctx.EnsureSurface(hScreen, outW, outH)) {
        ReleaseDC(nullptr, hScreen);
        return;
    }

    BOOL ok = FALSE;
    if (srcW == outW && srcH == outH) {
        ok = BitBlt(ctx.hMem, 0, 0, outW, outH, hScreen, capX, capY, SRCCOPY | CAPTUREBLT);
    } else {
        // COLORONCOLOR 比 HALFTONE 快 5~8 倍，文字足够清晰，大幅降低锁屏抓屏 CPU
        SetStretchBltMode(ctx.hMem, COLORONCOLOR);
        ok = StretchBlt(ctx.hMem, 0, 0, outW, outH, hScreen, capX, capY, srcW, srcH, SRCCOPY | CAPTUREBLT);
    }
    ReleaseDC(nullptr, hScreen);
    if (!ok) return;

    // 合成硬件鼠标指针（否则锁屏界面移动鼠标看不到指针）
    CURSORINFO ci = {};
    ci.cbSize = sizeof(ci);
    if (GetCursorInfo(&ci) && (ci.flags & CURSOR_SHOWING) && ci.hCursor) {
        ICONINFO ii = {};
        if (GetIconInfo(ci.hCursor, &ii)) {
            int cx = (int)((double)(ci.ptScreenPos.x - capX - (int)ii.xHotspot) * outW / std::max(1, srcW));
            int cy = (int)((double)(ci.ptScreenPos.y - capY - (int)ii.yHotspot) * outH / std::max(1, srcH));
            DrawIconEx(ctx.hMem, cx, cy, ci.hCursor, 0, 0, 0, nullptr, DI_NORMAL);
            if (ii.hbmMask) DeleteObject(ii.hbmMask);
            if (ii.hbmColor) DeleteObject(ii.hbmColor);
        }
    }

    uint32_t rawLen = (uint32_t)(outW * outH * 4);
    uint8_t* raw = static_cast<uint8_t*>(ctx.bits);
    DWORD now = GetTickCount();

    // 无帧管道连接时不浪费编码 CPU
    {
        std::lock_guard<std::mutex> lk(g_framePipeMu);
        if (g_framePipe == INVALID_HANDLE_VALUE) return;
    }

    bool firstOrResized = (ctx.prevFrame.size() != rawLen);
    // 优先计算最小脏矩形包围盒（PPDR）：动鼠标/打密码只传局部几 KB，比整帧传输快一个数量级！
    if (!firstOrResized) {
        int minX = outW, minY = outH, maxX = -1, maxY = -1;
        const uint32_t* curPx = reinterpret_cast<const uint32_t*>(raw);
        const uint32_t* prevPx = reinterpret_cast<const uint32_t*>(ctx.prevFrame.data());
        for (int y = 0; y < outH; y++) {
            const uint32_t* cRow = curPx + y * outW;
            const uint32_t* pRow = prevPx + y * outW;
            if (std::memcmp(cRow, pRow, (size_t)outW * 4) != 0) {
                if (y < minY) minY = y;
                if (y > maxY) maxY = y;
                int lx = 0;
                while (lx < outW && cRow[lx] == pRow[lx]) lx++;
                int rx = outW - 1;
                while (rx > lx && cRow[rx] == pRow[rx]) rx--;
                if (lx < minX) minX = lx;
                if (rx > maxX) maxX = rx;
            }
        }
        if (maxX < minX || maxY < minY) {
            if ((now - ctx.lastSendTick) < 2000) return;
        } else {
            int dw = maxX - minX + 1;
            int dh = maxY - minY + 1;
            uint32_t dirtyPixels = (uint32_t)(dw * dh);
            uint32_t totalPixels = (uint32_t)(outW * outH);
            // 当变化面积小于整屏 45% 时直接发送 PPDR 增量矩形（RGBA）
            if (dirtyPixels * 100 < totalPixels * 45) {
                uint32_t deltaLen = dirtyPixels * 4;
                std::vector<uint8_t> rgba(deltaLen);
                for (int row = 0; row < dh; row++) {
                    const uint8_t* srcRow = raw + ((size_t)(minY + row) * outW + minX) * 4;
                    uint8_t* dstRow = rgba.data() + (size_t)row * dw * 4;
                    for (int col = 0; col < dw; col++) {
                        dstRow[col * 4] = srcRow[col * 4 + 2];
                        dstRow[col * 4 + 1] = srcRow[col * 4 + 1];
                        dstRow[col * 4 + 2] = srcRow[col * 4];
                        dstRow[col * 4 + 3] = 255;
                    }
                }
                uint8_t hdr[32];
                std::memcpy(hdr, "PPDR", 4);
                uint32_t uw = (uint32_t)outW, uh = (uint32_t)outH;
                uint32_t ux = (uint32_t)minX, uy = (uint32_t)minY;
                uint32_t udw = (uint32_t)dw, udh = (uint32_t)dh;
                std::memcpy(hdr + 4, &uw, 4);
                std::memcpy(hdr + 8, &uh, 4);
                std::memcpy(hdr + 12, &ux, 4);
                std::memcpy(hdr + 16, &uy, 4);
                std::memcpy(hdr + 20, &udw, 4);
                std::memcpy(hdr + 24, &udh, 4);
                std::memcpy(hdr + 28, &deltaLen, 4);

                bool sent = false;
                {
                    std::lock_guard<std::mutex> lk(g_framePipeMu);
                    if (g_framePipe != INVALID_HANDLE_VALUE) {
                        if (!WriteAll(g_framePipe, hdr, 32) || !WriteAll(g_framePipe, rgba.data(), deltaLen)) {
                            CloseHandle(g_framePipe);
                            g_framePipe = INVALID_HANDLE_VALUE;
                        } else {
                            sent = true;
                        }
                    }
                }
                if (sent) {
                    for (int row = 0; row < dh; row++) {
                        size_t off = ((size_t)(minY + row) * outW + minX) * 4;
                        std::memcpy(ctx.prevFrame.data() + off, raw + off, (size_t)dw * 4);
                    }
                    ctx.lastSendTick = now;
                }
                return;
            }
        }
    }

    if (!g_hasJpegClsid || !ctx.EnsureStream()) return;

    // 使用 GDI+ 原生 JPEG 编码：1280x720 体积从 3.7MB 骤降至 ~40-80KB（缩小 50-90 倍！）
    LARGE_INTEGER zero = {};
    ULARGE_INTEGER zeroU = {};
    ctx.memStream->Seek(zero, STREAM_SEEK_SET, nullptr);
    ctx.memStream->SetSize(zeroU);

    ULONG qVal = (ULONG)std::max(30, std::min(90, jpegQuality));
    Gdiplus::EncoderParameters ep = {};
    ep.Count = 1;
    ep.Parameter[0].Guid = Gdiplus::EncoderQuality;
    ep.Parameter[0].Type = Gdiplus::EncoderParameterValueTypeLong;
    ep.Parameter[0].NumberOfValues = 1;
    ep.Parameter[0].Value = &qVal;

    Gdiplus::Bitmap bmp(outW, outH, outW * 4, PixelFormat32bppRGB, static_cast<BYTE*>(ctx.bits));
    if (bmp.Save(ctx.memStream, &g_jpegClsid, &ep) != Gdiplus::Ok) return;

    STATSTG stat = {};
    if (FAILED(ctx.memStream->Stat(&stat, STATFLAG_NONAME))) return;
    uint32_t jpegLen = (uint32_t)stat.cbSize.QuadPart;
    if (jpegLen == 0 || jpegLen > 8 * 1024 * 1024) return;

    HGLOBAL hGlob = nullptr;
    if (FAILED(GetHGlobalFromStream(ctx.memStream, &hGlob)) || !hGlob) return;
    void* jpegPtr = GlobalLock(hGlob);
    if (!jpegPtr) return;

    uint8_t header[16];
    std::memcpy(header, "PPDJ", 4);
    uint32_t uw = (uint32_t)outW;
    uint32_t uh = (uint32_t)outH;
    std::memcpy(header + 4, &uw, 4);
    std::memcpy(header + 8, &uh, 4);
    std::memcpy(header + 12, &jpegLen, 4);

    bool sent = false;
    {
        std::lock_guard<std::mutex> lk(g_framePipeMu);
        if (g_framePipe != INVALID_HANDLE_VALUE) {
            if (!WriteAll(g_framePipe, header, 16) || !WriteAll(g_framePipe, jpegPtr, jpegLen)) {
                CloseHandle(g_framePipe);
                g_framePipe = INVALID_HANDLE_VALUE;
            } else {
                sent = true;
            }
        }
    }
    GlobalUnlock(hGlob);

    if (sent) {
        if (ctx.prevFrame.size() != rawLen) ctx.prevFrame.resize(rawLen);
        std::memcpy(ctx.prevFrame.data(), raw, rawLen);
        ctx.lastSendTick = now;
    }
}

static void CalcOutSize(int srcW, int srcH, int& outW, int& outH) {
    int maxW = g_cap.maxW.load();
    if (maxW <= 0) maxW = 1280;
    if (srcW > maxW) {
        outW = maxW;
        outH = std::max(2, (int)((double)srcH * maxW / srcW) & ~1);
    } else {
        outW = srcW;
        outH = srcH;
    }
}

static void CaptureLoop() {
    CaptureCtx ctx;
    std::string attachedDesk;
    DWORD lastDeskCheck = 0;
    while (g_running) {
        if (!g_cap.active.load()) {
            ctx.prevFrame.clear();
            Sleep(40);
            continue;
        }
        DWORD nowTick = GetTickCount();
        // 每 250ms 检查一次桌面切换，避免每帧调用 OpenInputDesktop
        if (attachedDesk.empty() || (nowTick - lastDeskCheck) >= 250) {
            lastDeskCheck = nowTick;
            std::string curDesk = QueryInputDesktopName();
            if (!curDesk.empty() && curDesk != attachedDesk) {
                if (!AttachInputDesktop(attachedDesk)) {
                    int capX = g_cap.x.load();
                    int capY = g_cap.y.load();
                    int capW = g_cap.w.load();
                    int capH = g_cap.h.load();
                    int q = g_cap.quality.load();
                    std::thread([capX, capY, capW, capH, q]() {
                        std::string tmp;
                        AttachInputDesktop(tmp);
                        CaptureCtx tmpCtx;
                        int sw = capW > 0 ? capW : GetSystemMetrics(SM_CXSCREEN);
                        int sh = capH > 0 ? capH : GetSystemMetrics(SM_CYSCREEN);
                        int ow = sw, oh = sh;
                        CalcOutSize(sw, sh, ow, oh);
                        if (sw > 0 && sh > 0) CaptureOneFrame(tmpCtx, capX, capY, sw, sh, ow, oh, q);
                    }).join();
                    Sleep(40);
                    continue;
                }
            }
        }

        int capX = g_cap.x.load();
        int capY = g_cap.y.load();
        int capW = g_cap.w.load();
        int capH = g_cap.h.load();
        int fps = std::max(1, std::min(60, g_cap.fps.load()));
        int quality = g_cap.quality.load();
        DWORD frameMs = (DWORD)(1000 / fps);
        DWORD t0 = GetTickCount();

        if (capW <= 0) capW = GetSystemMetrics(SM_CXSCREEN);
        if (capH <= 0) capH = GetSystemMetrics(SM_CYSCREEN);
        if (capW <= 0 || capH <= 0) {
            Sleep(80);
            continue;
        }

        int outW = capW, outH = capH;
        CalcOutSize(capW, capH, outW, outH);
        CaptureOneFrame(ctx, capX, capY, capW, capH, outW, outH, quality);

        DWORD elapsed = GetTickCount() - t0;
        if (elapsed < frameMs) Sleep(frameMs - elapsed);
    }
}

static int RunAgent() {
    ULONG_PTR gdipToken = 0;
    Gdiplus::GdiplusStartupInput gdipIn;
    if (Gdiplus::GdiplusStartup(&gdipToken, &gdipIn, nullptr) == Gdiplus::Ok) {
        InitGdiplusJpeg();
    }

    // 抓屏线程
    std::thread capThread(CaptureLoop);

    // 帧管道监听线程：Electron 主进程连接 \\.\pipe\starry-night-frame-v1
    std::thread frameServer([]() {
        while (g_running) {
            SECURITY_ATTRIBUTES sa = {};
            PSECURITY_DESCRIPTOR sd = nullptr;
            CreatePipeSecurity(&sa, &sd);
            HANDLE hp = CreateNamedPipeW(
                kFramePipe,
                PIPE_ACCESS_OUTBOUND,
                PIPE_TYPE_BYTE | PIPE_WAIT,
                1, 512 * 1024, 512 * 1024, 0,
                sd ? &sa : nullptr);
            if (sd) LocalFree(sd);
            if (hp == INVALID_HANDLE_VALUE) {
                Sleep(500);
                continue;
            }
            if (ConnectNamedPipe(hp, nullptr) || GetLastError() == ERROR_PIPE_CONNECTED) {
                {
                    std::lock_guard<std::mutex> lk(g_framePipeMu);
                    if (g_framePipe != INVALID_HANDLE_VALUE) CloseHandle(g_framePipe);
                    g_framePipe = hp;
                }
                while (g_running) {
                    std::lock_guard<std::mutex> lk(g_framePipeMu);
                    if (g_framePipe != hp) break;
                    Sleep(100);
                }
            } else {
                CloseHandle(hp);
            }
        }
    });

    // 控制指令管道（由 Session 0 服务连接并转发指令）
    std::string deskName;
    DWORD lastDeskAttach = 0;
    while (g_running) {
        SECURITY_ATTRIBUTES sa = {};
        PSECURITY_DESCRIPTOR sd = nullptr;
        CreatePipeSecurity(&sa, &sd);
        HANDLE hp = CreateNamedPipeW(
            kAgentPipe,
            PIPE_ACCESS_DUPLEX,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
            1, 65536, 65536, 0,
            sd ? &sa : nullptr);
        if (sd) LocalFree(sd);
        if (hp == INVALID_HANDLE_VALUE) {
            Sleep(500);
            continue;
        }
        if (ConnectNamedPipe(hp, nullptr) || GetLastError() == ERROR_PIPE_CONNECTED) {
            PipeLineReader reader(hp);
            std::string line;
            while (g_running && reader.ReadLine(line)) {
                DWORD nowTick = GetTickCount();
                std::string cmd = JsonGetString(line, "cmd");
                // 非高频指令或每隔 250ms 才重新确认一次桌面挂接，避免每条鼠标移动都调 OpenInputDesktop
                if (cmd != "input" || deskName.empty() || (nowTick - lastDeskAttach) >= 250) {
                    lastDeskAttach = nowTick;
                    AttachInputDesktop(deskName);
                }
                if (cmd == "query-desktop") {
                    std::string cur = QueryInputDesktopName();
                    bool locked = (cur == "Winlogon" || cur == "winlogon");
                    char buf[256];
                    std::snprintf(buf, sizeof(buf),
                        "{\"ok\":true,\"desktop\":\"%s\",\"locked\":%s}",
                        cur.c_str(), locked ? "true" : "false");
                    WriteLine(hp, buf);
                } else if (cmd == "start-capture") {
                    g_cap.x.store((int)JsonGetNumber(line, "x", 0));
                    g_cap.y.store((int)JsonGetNumber(line, "y", 0));
                    g_cap.w.store((int)JsonGetNumber(line, "w", 0));
                    g_cap.h.store((int)JsonGetNumber(line, "h", 0));
                    int mw = (int)JsonGetNumber(line, "maxW", 1280);
                    if (mw > 0) g_cap.maxW.store(mw);
                    g_cap.fps.store((int)JsonGetNumber(line, "fps", 30));
                    g_cap.quality.store((int)JsonGetNumber(line, "quality", 62));
                    g_cap.active.store(true);
                    WriteLine(hp, "{\"ok\":true}");
                } else if (cmd == "update-capture") {
                    double mw = JsonGetNumber(line, "maxW", -1);
                    double fp = JsonGetNumber(line, "fps", -1);
                    if (mw > 0) g_cap.maxW.store((int)mw);
                    if (fp >= 5 && fp <= 60) g_cap.fps.store((int)fp);
                    WriteLine(hp, "{\"ok\":true}");
                } else if (cmd == "stop-capture") {
                    g_cap.active.store(false);
                    WriteLine(hp, "{\"ok\":true}");
                } else if (cmd == "wake") {
                    WakeDisplayScreen();
                    WriteLine(hp, "{\"ok\":true}");
                } else if (cmd == "input") {
                    std::string t = JsonGetString(line, "t");
                    if (t == "mm" || t == "md" || t == "mu" || t == "wh") {
                        double px = JsonGetNumber(line, "px", -1e9);
                        double py = JsonGetNumber(line, "py", -1e9);
                        bool hasPhys = (px > -1e8 && py > -1e8);
                        SendMouseInput(
                            t,
                            (int)JsonGetNumber(line, "b", 0),
                            JsonGetNumber(line, "x", 0.0),
                            JsonGetNumber(line, "y", 0.0),
                            (int)JsonGetNumber(line, "dx", 0),
                            (int)JsonGetNumber(line, "dy", 0),
                            hasPhys, (int)px, (int)py);
                    } else if (t == "kd" || t == "ku") {
                        SendKeyInput(t == "kd", (WORD)JsonGetNumber(line, "vk", 0));
                    }
                    WriteLine(hp, "{\"ok\":true}");
                } else if (cmd == "quit") {
                    g_running.store(false);
                    WriteLine(hp, "{\"ok\":true}");
                    break;
                } else {
                    WriteLine(hp, "{\"ok\":false,\"err\":\"unknown\"}");
                }
            }
        }
        DisconnectNamedPipe(hp);
        CloseHandle(hp);
    }

    g_cap.active.store(false);
    g_running.store(false);
    if (capThread.joinable()) capThread.join();
    if (frameServer.joinable()) frameServer.detach();
    if (gdipToken) Gdiplus::GdiplusShutdown(gdipToken);
    return 0;
}

// -----------------------------------------------------------------------------
// Session 0 Windows 服务：拉起并看护当前控制台会话的 --agent 进程
// -----------------------------------------------------------------------------
static std::mutex g_agentMu;
static PROCESS_INFORMATION g_agentProc = {};
static DWORD g_agentSessionId = 0xFFFFFFFF;
static HANDLE g_agentPipe = INVALID_HANDLE_VALUE;

static void StopAgentLocked() {
    if (g_agentPipe != INVALID_HANDLE_VALUE) {
        WriteLine(g_agentPipe, "{\"cmd\":\"quit\"}");
        CloseHandle(g_agentPipe);
        g_agentPipe = INVALID_HANDLE_VALUE;
    }
    if (g_agentProc.hProcess) {
        if (WaitForSingleObject(g_agentProc.hProcess, 1500) != WAIT_OBJECT_0) {
            TerminateProcess(g_agentProc.hProcess, 0);
        }
        CloseHandle(g_agentProc.hProcess);
        CloseHandle(g_agentProc.hThread);
        g_agentProc = {};
    }
    g_agentSessionId = 0xFFFFFFFF;
}

static bool EnsureAgentRunningLocked(DWORD sessionId) {
    if (g_agentProc.hProcess) {
        DWORD code = 0;
        if (GetExitCodeProcess(g_agentProc.hProcess, &code) && code == STILL_ACTIVE && g_agentSessionId == sessionId) {
            return true;
        }
        StopAgentLocked();
    }

    HANDLE hSelfToken = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &hSelfToken)) {
        return false;
    }
    HANDLE hDupToken = nullptr;
    if (!DuplicateTokenEx(hSelfToken, MAXIMUM_ALLOWED, nullptr, SecurityIdentification, TokenPrimary, &hDupToken)) {
        CloseHandle(hSelfToken);
        return false;
    }
    CloseHandle(hSelfToken);

    if (!SetTokenInformation(hDupToken, TokenSessionId, &sessionId, sizeof(sessionId))) {
        CloseHandle(hDupToken);
        return false;
    }

    wchar_t exePath[MAX_PATH] = {};
    GetModuleFileNameW(nullptr, exePath, MAX_PATH);
    std::wstring cmdLine = std::wstring(L"\"") + exePath + L"\" --agent";

    STARTUPINFOW si = {};
    si.cb = sizeof(si);
    si.lpDesktop = const_cast<LPWSTR>(L"winsta0\\winlogon");

    PROCESS_INFORMATION pi = {};
    BOOL ok = CreateProcessAsUserW(
        hDupToken, nullptr, &cmdLine[0], nullptr, nullptr, FALSE,
        CREATE_NO_WINDOW | NORMAL_PRIORITY_CLASS, nullptr, nullptr, &si, &pi);
    CloseHandle(hDupToken);
    if (!ok) return false;

    g_agentProc = pi;
    g_agentSessionId = sessionId;
    return true;
}

static bool SendAgentCommand(const std::string& jsonLine, std::string& reply) {
    std::lock_guard<std::mutex> lk(g_agentMu);
    DWORD sid = WTSGetActiveConsoleSessionId();
    if (sid == 0xFFFFFFFF) return false;
    if (!EnsureAgentRunningLocked(sid)) return false;

    if (g_agentPipe == INVALID_HANDLE_VALUE) {
        for (int i = 0; i < 20; i++) {
            HANDLE hp = CreateFileW(kAgentPipe, GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
            if (hp != INVALID_HANDLE_VALUE) {
                g_agentPipe = hp;
                break;
            }
            Sleep(100);
        }
    }
    if (g_agentPipe == INVALID_HANDLE_VALUE) return false;

    if (!WriteLine(g_agentPipe, jsonLine) || !ReadLine(g_agentPipe, reply)) {
        CloseHandle(g_agentPipe);
        g_agentPipe = INVALID_HANDLE_VALUE;
        return false;
    }
    return true;
}

static void HandleCtrlClient(HANDLE hp) {
    PipeLineReader reader(hp);
    std::string line;
    while (g_running && reader.ReadLine(line)) {
        std::string cmd = JsonGetString(line, "cmd");
        if (cmd == "ping") {
            DWORD sid = WTSGetActiveConsoleSessionId();
            // Session 0 隔离下直接调 OpenInputDesktop 看不到 Session 1 的 Winlogon，必须向运行在 Session 1 的 --agent 查询真实桌面
            std::string agentReply;
            if (SendAgentCommand("{\"cmd\":\"query-desktop\"}", agentReply) && agentReply.find("\"ok\":true") != std::string::npos) {
                std::string desk = JsonGetString(agentReply, "desktop");
                bool locked = (desk == "Winlogon" || desk == "winlogon");
                char buf[256];
                std::snprintf(buf, sizeof(buf),
                    "{\"ok\":true,\"version\":\"3\",\"sessionId\":%lu,\"desktop\":\"%s\",\"locked\":%s,\"sas\":true,\"delta\":true}",
                    (unsigned long)sid, desk.c_str(), locked ? "true" : "false");
                WriteLine(hp, buf);
            } else {
                char buf[256];
                std::snprintf(buf, sizeof(buf),
                    "{\"ok\":true,\"version\":\"3\",\"sessionId\":%lu,\"desktop\":\"\",\"locked\":false,\"sas\":true,\"delta\":true}",
                    (unsigned long)sid);
                WriteLine(hp, buf);
            }
        } else if (cmd == "sas") {
            bool ok = TriggerSendSas();
            WriteLine(hp, ok ? "{\"ok\":true}" : "{\"ok\":false,\"err\":\"sas-failed\"}");
        } else if (cmd == "start-capture" || cmd == "update-capture" || cmd == "stop-capture" || cmd == "input" || cmd == "wake") {
            std::string reply;
            if (SendAgentCommand(line, reply)) {
                WriteLine(hp, reply);
            } else {
                WriteLine(hp, "{\"ok\":false,\"err\":\"agent-unavailable\"}");
            }
        } else {
            WriteLine(hp, "{\"ok\":false,\"err\":\"unknown\"}");
        }
    }
    DisconnectNamedPipe(hp);
    CloseHandle(hp);
}

static void ServiceWorker() {
    while (g_running) {
        SECURITY_ATTRIBUTES sa = {};
        PSECURITY_DESCRIPTOR sd = nullptr;
        CreatePipeSecurity(&sa, &sd);
        HANDLE hp = CreateNamedPipeW(
            kCtrlPipe,
            PIPE_ACCESS_DUPLEX,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
            PIPE_UNLIMITED_INSTANCES,
            65536, 65536, 0,
            sd ? &sa : nullptr);
        if (sd) LocalFree(sd);
        if (hp == INVALID_HANDLE_VALUE) {
            Sleep(500);
            continue;
        }
        if (ConnectNamedPipe(hp, nullptr) || GetLastError() == ERROR_PIPE_CONNECTED) {
            std::thread(HandleCtrlClient, hp).detach();
        } else {
            CloseHandle(hp);
        }
    }
}

static void WINAPI SvcCtrlHandler(DWORD ctrl) {
    if (ctrl == SERVICE_CONTROL_STOP || ctrl == SERVICE_CONTROL_SHUTDOWN) {
        g_svcStatus.dwCurrentState = SERVICE_STOP_PENDING;
        SetServiceStatus(g_svcHandle, &g_svcStatus);
        g_running.store(false);
        if (g_stopEvent) SetEvent(g_stopEvent);
        std::lock_guard<std::mutex> lk(g_agentMu);
        StopAgentLocked();
    }
}

static void WINAPI SvcMain(DWORD, LPWSTR*) {
    g_svcHandle = RegisterServiceCtrlHandlerW(kServiceName, SvcCtrlHandler);
    if (!g_svcHandle) return;

    g_svcStatus.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    g_svcStatus.dwControlsAccepted = SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN;
    g_svcStatus.dwCurrentState = SERVICE_START_PENDING;
    SetServiceStatus(g_svcHandle, &g_svcStatus);

    g_stopEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    std::thread worker(ServiceWorker);

    g_svcStatus.dwCurrentState = SERVICE_RUNNING;
    SetServiceStatus(g_svcHandle, &g_svcStatus);

    WaitForSingleObject(g_stopEvent, INFINITE);
    g_running.store(false);
    if (worker.joinable()) worker.detach();
    CloseHandle(g_stopEvent);

    g_svcStatus.dwCurrentState = SERVICE_STOPPED;
    SetServiceStatus(g_svcHandle, &g_svcStatus);
}

// -----------------------------------------------------------------------------
// 安装 / 卸载 / 状态 CLI
// -----------------------------------------------------------------------------
static int InstallService() {
    wchar_t exePath[MAX_PATH] = {};
    GetModuleFileNameW(nullptr, exePath, MAX_PATH);
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CREATE_SERVICE);
    if (!scm) { std::printf("OpenSCManager failed: %lu\n", GetLastError()); return 1; }

    SC_HANDLE svc = CreateServiceW(
        scm, kServiceName, kServiceDisplay,
        SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS,
        SERVICE_AUTO_START, SERVICE_ERROR_NORMAL,
        exePath, nullptr, nullptr, nullptr, nullptr, nullptr);
    if (!svc) {
        DWORD err = GetLastError();
        if (err == ERROR_SERVICE_EXISTS) {
            svc = OpenServiceW(scm, kServiceName, SERVICE_ALL_ACCESS);
        } else {
            CloseServiceHandle(scm);
            std::printf("CreateService failed: %lu\n", err);
            return 1;
        }
    }
    if (svc) {
        StartServiceW(svc, 0, nullptr);
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
    std::printf("StarryNightService installed.\n");
    return 0;
}

static int UninstallService() {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) { std::printf("OpenSCManager failed: %lu\n", GetLastError()); return 1; }
    SC_HANDLE svc = OpenServiceW(scm, kServiceName, SERVICE_STOP | DELETE | SERVICE_QUERY_STATUS);
    if (!svc) {
        CloseServiceHandle(scm);
        std::printf("Service not found.\n");
        return 0;
    }
    SERVICE_STATUS ss = {};
    ControlService(svc, SERVICE_CONTROL_STOP, &ss);
    Sleep(500);
    DeleteService(svc);
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    std::printf("StarryNightService uninstalled.\n");
    return 0;
}

static int StatusService() {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return 1;
    SC_HANDLE svc = OpenServiceW(scm, kServiceName, SERVICE_QUERY_STATUS);
    if (!svc) {
        CloseServiceHandle(scm);
        std::printf("not-installed\n");
        return 2;
    }
    SERVICE_STATUS ss = {};
    if (QueryServiceStatus(svc, &ss)) {
        std::printf("state=%lu\n", ss.dwCurrentState);
    }
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return 0;
}

int wmain(int argc, wchar_t* argv[]) {
    if (argc >= 2) {
        if (wcscmp(argv[1], L"--agent") == 0) return RunAgent();
        if (wcscmp(argv[1], L"--install") == 0) return InstallService();
        if (wcscmp(argv[1], L"--uninstall") == 0) return UninstallService();
        if (wcscmp(argv[1], L"--status") == 0) return StatusService();
    }
    SERVICE_TABLE_ENTRYW table[] = {
        { const_cast<LPWSTR>(kServiceName), SvcMain },
        { nullptr, nullptr }
    };
    if (!StartServiceCtrlDispatcherW(table)) {
        return 1;
    }
    return 0;
}
