// starry-night-service.cpp
// 繁星（Starry Night）Windows 系统服务与安全桌面（Winlogon / UAC）代理。
// 单文件纯 Win32 API，零第三方依赖；在 GitHub Actions windows-latest 使用 MSVC 直接编译：
//   cl /O2 /EHsc /DUNICODE /D_UNICODE /MT starry-night-service.cpp user32.lib gdi32.lib advapi32.lib wtsapi32.lib /Fe:starry-night-service.exe
//
// 运行模式：
//   (无参数)      Windows 服务模式（Session 0，LocalSystem），监听控制管道 \\.\pipe\starry-night-helper-v1
//   --agent       安全桌面代理（在活动控制台会话中由服务拉起），挂接当前输入桌面并抓屏/注入输入
//   --install     安装并启动 StarryNightService
//   --uninstall   停止并卸载 StarryNightService
//   --status      查询服务状态

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <windows.h>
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

static bool ReadLine(HANDLE h, std::string& out) {
    out.clear();
    char ch = 0;
    DWORD read = 0;
    while (ReadFile(h, &ch, 1, &read, nullptr) && read == 1) {
        if (ch == '\n') return true;
        if (ch != '\r') {
            out.push_back(ch);
            if (out.size() > 65536) return false;
        }
    }
    return !out.empty();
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
    std::atomic<int> fps{12};
};

static CaptureCfg g_cap;
static std::mutex g_framePipeMu;
static HANDLE g_framePipe = INVALID_HANDLE_VALUE;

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

static void SendMouseInput(const std::string& type, int btn, double nx, double ny, int dx, int dy) {
    int vx = GetSystemMetrics(SM_XVIRTUALSCREEN);
    int vy = GetSystemMetrics(SM_YVIRTUALSCREEN);
    int vw = GetSystemMetrics(SM_CXVIRTUALSCREEN);
    int vh = GetSystemMetrics(SM_CYVIRTUALSCREEN);
    if (vw <= 0) vw = GetSystemMetrics(SM_CXSCREEN);
    if (vh <= 0) vh = GetSystemMetrics(SM_CYSCREEN);

    INPUT inp = {};
    inp.type = INPUT_MOUSE;
    if (type == "mm") {
        int sw = GetSystemMetrics(SM_CXSCREEN);
        int sh = GetSystemMetrics(SM_CYSCREEN);
        if (sw <= 0) sw = vw;
        if (sh <= 0) sh = vh;
        int px = std::max(0, std::min(sw - 1, (int)(nx * sw)));
        int py = std::max(0, std::min(sh - 1, (int)(ny * sh)));
        SetCursorPos(px, py);
        inp.mi.dx = (LONG)((double)(px - vx) * 65535.0 / std::max(1, vw - 1));
        inp.mi.dy = (LONG)((double)(py - vy) * 65535.0 / std::max(1, vh - 1));
        inp.mi.dwFlags = MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK;
    } else if (type == "md" || type == "mu") {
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
    int capX, int capY, int srcW, int srcH, int outW, int outH,
    std::vector<uint8_t>& prevFrame, DWORD& lastSendTick) {
    HDC hScreen = GetDC(nullptr);
    if (!hScreen) return;
    HDC hMem = CreateCompatibleDC(hScreen);
    if (!hMem) {
        ReleaseDC(nullptr, hScreen);
        return;
    }

    BITMAPINFO bmi = {};
    bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bmi.bmiHeader.biWidth = outW;
    bmi.bmiHeader.biHeight = -outH; // top-down
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 32;
    bmi.bmiHeader.biCompression = BI_RGB;

    void* bits = nullptr;
    HBITMAP hBmp = CreateDIBSection(hScreen, &bmi, DIB_RGB_COLORS, &bits, nullptr, 0);
    if (hBmp && bits) {
        HGDIOBJ oldObj = SelectObject(hMem, hBmp);
        BOOL ok = FALSE;
        if (srcW == outW && srcH == outH) {
            ok = BitBlt(hMem, 0, 0, outW, outH, hScreen, capX, capY, SRCCOPY | CAPTUREBLT);
        } else {
            SetStretchBltMode(hMem, HALFTONE);
            ok = StretchBlt(hMem, 0, 0, outW, outH, hScreen, capX, capY, srcW, srcH, SRCCOPY | CAPTUREBLT);
        }
        if (ok) {
            // 合成硬件鼠标指针（对标 ToDesk/RustDesk：否则锁屏界面移动鼠标看不到指针）
            CURSORINFO ci = {};
            ci.cbSize = sizeof(ci);
            if (GetCursorInfo(&ci) && (ci.flags & CURSOR_SHOWING) && ci.hCursor) {
                ICONINFO ii = {};
                if (GetIconInfo(ci.hCursor, &ii)) {
                    int cx = (int)((double)(ci.ptScreenPos.x - capX - (int)ii.xHotspot) * outW / std::max(1, srcW));
                    int cy = (int)((double)(ci.ptScreenPos.y - capY - (int)ii.yHotspot) * outH / std::max(1, srcH));
                    DrawIconEx(hMem, cx, cy, ci.hCursor, 0, 0, 0, nullptr, DI_NORMAL);
                    if (ii.hbmMask) DeleteObject(ii.hbmMask);
                    if (ii.hbmColor) DeleteObject(ii.hbmColor);
                }
            }

            uint32_t payloadLen = (uint32_t)(outW * outH * 4);
            uint8_t* raw = static_cast<uint8_t*>(bits);
            // 静止帧跳过（每 1.5s 最多保活 1 帧，避免占满 IPC/带宽）
            DWORD now = GetTickCount();
            bool same = (prevFrame.size() == payloadLen && std::memcmp(prevFrame.data(), raw, payloadLen) == 0);
            if (!same || (now - lastSendTick) >= 1500) {
                // 直接在 C++ 端完成 BGRA -> RGBA 并把 Alpha 置 255（省掉 Electron JS 200 万次循环）
                prevFrame.assign(raw, raw + payloadLen);
                std::vector<uint8_t> rgba(payloadLen);
                for (uint32_t i = 0; i < payloadLen; i += 4) {
                    rgba[i] = raw[i + 2];
                    rgba[i + 1] = raw[i + 1];
                    rgba[i + 2] = raw[i];
                    rgba[i + 3] = 255;
                }
                uint8_t header[16];
                std::memcpy(header, "PPDF", 4);
                uint32_t uw = (uint32_t)outW;
                uint32_t uh = (uint32_t)outH;
                std::memcpy(header + 4, &uw, 4);
                std::memcpy(header + 8, &uh, 4);
                std::memcpy(header + 12, &payloadLen, 4);

                std::lock_guard<std::mutex> lk(g_framePipeMu);
                if (g_framePipe != INVALID_HANDLE_VALUE) {
                    if (!WriteAll(g_framePipe, header, 16) || !WriteAll(g_framePipe, rgba.data(), payloadLen)) {
                        CloseHandle(g_framePipe);
                        g_framePipe = INVALID_HANDLE_VALUE;
                    } else {
                        lastSendTick = now;
                    }
                }
            }
        }
        SelectObject(hMem, oldObj);
    }
    if (hBmp) DeleteObject(hBmp);
    DeleteDC(hMem);
    ReleaseDC(nullptr, hScreen);
}

static void CalcOutSize(int srcW, int srcH, int& outW, int& outH) {
    // 限制最大宽度 1280（720p），相比 1080p 字节数减少 56%，显著降低命名管道与 Electron IPC 延迟
    const int kMaxW = 1280;
    if (srcW > kMaxW) {
        outW = kMaxW;
        outH = std::max(2, (int)((double)srcH * kMaxW / srcW) & ~1);
    } else {
        outW = srcW;
        outH = srcH;
    }
}

static void CaptureLoop() {
    std::string attachedDesk;
    std::vector<uint8_t> prevFrame;
    DWORD lastSendTick = 0;
    while (g_running) {
        if (!g_cap.active.load()) {
            prevFrame.clear();
            Sleep(50);
            continue;
        }
        // 在独立短线程中先 SetThreadDesktop 再做 GDI 抓屏，避免桌面从 Winlogon 切回 Default 时报 ERROR_BUSY
        std::string curDesk = QueryInputDesktopName();
        if (!curDesk.empty() && curDesk != attachedDesk) {
            if (!AttachInputDesktop(attachedDesk)) {
                int capX = g_cap.x.load();
                int capY = g_cap.y.load();
                int capW = g_cap.w.load();
                int capH = g_cap.h.load();
                std::thread([capX, capY, capW, capH, &prevFrame, &lastSendTick]() {
                    std::string tmp;
                    AttachInputDesktop(tmp);
                    int sw = capW > 0 ? capW : GetSystemMetrics(SM_CXSCREEN);
                    int sh = capH > 0 ? capH : GetSystemMetrics(SM_CYSCREEN);
                    int ow = sw, oh = sh;
                    CalcOutSize(sw, sh, ow, oh);
                    if (sw > 0 && sh > 0) CaptureOneFrame(capX, capY, sw, sh, ow, oh, prevFrame, lastSendTick);
                }).join();
                Sleep(60);
                continue;
            }
        }

        int capX = g_cap.x.load();
        int capY = g_cap.y.load();
        int capW = g_cap.w.load();
        int capH = g_cap.h.load();
        int fps = std::max(1, std::min(30, g_cap.fps.load()));
        DWORD frameMs = (DWORD)(1000 / fps);
        DWORD t0 = GetTickCount();

        if (capW <= 0) capW = GetSystemMetrics(SM_CXSCREEN);
        if (capH <= 0) capH = GetSystemMetrics(SM_CYSCREEN);
        if (capW <= 0 || capH <= 0) {
            Sleep(100);
            continue;
        }

        int outW = capW, outH = capH;
        CalcOutSize(capW, capH, outW, outH);
        CaptureOneFrame(capX, capY, capW, capH, outW, outH, prevFrame, lastSendTick);

        DWORD elapsed = GetTickCount() - t0;
        if (elapsed < frameMs) Sleep(frameMs - elapsed);
    }
}

static int RunAgent() {
    // 连接帧输出管道（允许 Electron 端作为服务端等待，或代理作为服务端）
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
                1, 1024 * 1024, 1024 * 1024, 0,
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
            std::string line;
            while (g_running && ReadLine(hp, line)) {
                AttachInputDesktop(deskName);
                std::string cmd = JsonGetString(line, "cmd");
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
                    g_cap.fps.store((int)JsonGetNumber(line, "fps", 12));
                    g_cap.active.store(true);
                    WriteLine(hp, "{\"ok\":true}");
                } else if (cmd == "stop-capture") {
                    g_cap.active.store(false);
                    WriteLine(hp, "{\"ok\":true}");
                } else if (cmd == "input") {
                    std::string t = JsonGetString(line, "t");
                    if (t == "mm" || t == "md" || t == "mu" || t == "wh") {
                        SendMouseInput(
                            t,
                            (int)JsonGetNumber(line, "b", 0),
                            JsonGetNumber(line, "x", 0.0),
                            JsonGetNumber(line, "y", 0.0),
                            (int)JsonGetNumber(line, "dx", 0),
                            (int)JsonGetNumber(line, "dy", 0));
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
    std::string line;
    while (g_running && ReadLine(hp, line)) {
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
                    "{\"ok\":true,\"version\":\"2\",\"sessionId\":%lu,\"desktop\":\"%s\",\"locked\":%s}",
                    (unsigned long)sid, desk.c_str(), locked ? "true" : "false");
                WriteLine(hp, buf);
            } else {
                char buf[256];
                std::snprintf(buf, sizeof(buf),
                    "{\"ok\":true,\"version\":\"2\",\"sessionId\":%lu,\"desktop\":\"\",\"locked\":false}",
                    (unsigned long)sid);
                WriteLine(hp, buf);
            }
        } else if (cmd == "start-capture" || cmd == "stop-capture" || cmd == "input") {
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
