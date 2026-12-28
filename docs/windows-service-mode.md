# 繁星 Windows 系统服务模式（锁屏与安全桌面支持）

本方案为 繁星（Starry Night）增加了可选的 Windows 系统服务模式，用于解决锁屏（`Winlogon` 安全桌面）和 UAC 弹窗下普通用户态进程无法抓屏、无法注入键鼠的问题。

## 架构说明

```
Electron 主进程 (Session 1, 普通用户)
   │  控制管道 \\.\pipe\starry-night-helper-v1 (换行分隔 JSON)
   │  帧管道   \\.\pipe\starry-night-frame-v1  (PPDF 头 + 32bpp BGRA 帧)
   ▼
StarryNightService (Session 0, LocalSystem, starry-night-service.exe)
   │  WTSGetActiveConsoleSessionId + SetTokenInformation + CreateProcessAsUserW
   │  内部管道 \\.\pipe\starry-night-agent-v1
   ▼
starry-night-service.exe --agent (活动会话, winsta0\winlogon)
   ├─ OpenInputDesktop + SetThreadDesktop  (自动跟踪 Default / Winlogon 切换)
   ├─ GDI BitBlt + CreateDIBSection        (抓取锁屏/安全桌面画面)
   └─ SendInput                            (向锁屏/安全桌面注入键鼠)
```

- **自动降级**：若 `StarryNightService` 未安装或未运行，繁星 100% 回退到原有的 `desktopCapturer` + `nut-js` 通路，零侵入。
- **抓屏复用 WebRTC**：服务帧通过 `host-preload.js` 传入 `host.js`，绘制到离屏 `<canvas>` 并调用 `canvas.captureStream(12)` 输出为 `MediaStream`，直接复用现有 WebRTC 编码、传输、重连与 SPAKE2/DTLS 安全机制。

## 构建方式

### 1. GitHub Actions（推荐，无需本机安装 VS Build Tools）
已更新 `.github/workflows/release.yml`：推送 tag 或手动触发 `workflow_dispatch` 后，`windows-latest` Runner 会自动：
1. 启用 MSVC (`ilammy/msvc-dev-cmd@v1`)
2. 编译 `native/win-service/starry-night-service.cpp` → `native/win-service/starry-night-service.exe`
3. 打包包含服务程序的 `perMachine` 安装包（`npm run dist:win:service`）

### 2. 本地编译（需 Visual Studio Build Tools C++）
在 “x64 Native Tools Command Prompt for VS” 中执行：
```bat
npm run build:win-service
npm run dist:win:service
```

## 服务管理命令

安装包在管理员权限下会自动执行安装与卸载；如需手动调试（需管理员 CMD）：
```bat
starry-night-service.exe --install     # 安装并启动 StarryNightService
starry-night-service.exe --status      # 查询状态
starry-night-service.exe --uninstall   # 停止并卸载 StarryNightService
```

## 安全与已知限制
- **代码签名**：在企业域控 / EDR 环境下，未签名的自编译 `SYSTEM` 服务程序可能触发安全告警，建议先在个人测试机或非域控环境验证。
- **输入按键映射**：`src/main/service-bridge.js` 目前覆盖常用字母、数字、方向键、F1–F12、回车/退格/修饰键；特殊 IME/Unicode 文本输入暂未覆盖。
- **帧率与带宽**：安全桌面代理默认采用 `12 fps` GDI 抓屏以确保在 `Winlogon` 切换时的稳定性；解锁后如需更高帧率，建议在 `host.js` 中增加桌面切换自动回切 `desktopCapturer` 的逻辑。
