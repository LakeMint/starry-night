'use strict';
// Windows 系统服务模式桥接层（StarryNightService）：
// - 通过控制管道 \\.\pipe\starry-night-helper-v1 查询当前输入桌面（Default / Winlogon）、启停抓屏、转发输入；
// - 通过帧管道 \\.\pipe\starry-night-frame-v1 接收 BGRA 原始帧，交给 host 窗口绘制到 <canvas> 并通过 captureStream() 推给 WebRTC。
// - 服务未安装或非 Windows 平台时，所有检测自动返回不可用，100% 回退到原有的 desktopCapturer + nut-js 流程。
const net = require('net');

const CTRL_PIPE = '\\\\.\\pipe\\starry-night-helper-v1';
const FRAME_PIPE = '\\\\.\\pipe\\starry-night-frame-v1';
const FRAME_MAGIC = Buffer.from('PPDF', 'ascii');
const FRAME_HEADER_LEN = 16;

// 常见 Web KeyboardEvent.code → Windows Virtual-Key Code 映射（锁屏输入密码用）
const CODE_TO_VK = {
  Backspace: 0x08, Tab: 0x09, Enter: 0x0d, NumpadEnter: 0x0d,
  ShiftLeft: 0xa0, ShiftRight: 0xa1, ControlLeft: 0xa2, ControlRight: 0xa3,
  AltLeft: 0xa4, AltRight: 0xa5, Escape: 0x1b, Space: 0x20,
  CapsLock: 0x14, NumLock: 0x90, Delete: 0x2e, Insert: 0x2d,
  Home: 0x24, End: 0x23, PageUp: 0x21, PageDown: 0x22,
  ArrowLeft: 0x25, ArrowUp: 0x26, ArrowRight: 0x27, ArrowDown: 0x28,
  Minus: 0xbd, Equal: 0xbb, BracketLeft: 0xdb, BracketRight: 0xdd,
  Backslash: 0xdc, Semicolon: 0xba, Quote: 0xde, Backquote: 0xc0,
  Comma: 0xbc, Period: 0xbe, Slash: 0xbf,
  NumpadMultiply: 0x6a, NumpadAdd: 0x6b, NumpadSubtract: 0x6d,
  NumpadDecimal: 0x6e, NumpadDivide: 0x6f,
};

function codeToVk(code) {
  if (typeof code !== 'string' || !code) return 0;
  if (CODE_TO_VK[code]) return CODE_TO_VK[code];
  const mKey = /^Key([A-Z])$/.exec(code);
  if (mKey) return mKey[1].charCodeAt(0);
  const mDigit = /^Digit([0-9])$/.exec(code);
  if (mDigit) return mDigit[1].charCodeAt(0);
  const mNum = /^Numpad([0-9])$/.exec(code);
  if (mNum) return 0x60 + Number(mNum[1]);
  const mF = /^F([1-9]|1[0-2])$/.exec(code);
  if (mF) return 0x70 + (Number(mF[1]) - 1);
  return 0;
}

/**
 * 将事件缓冲解析为完整 PPDF 帧列表，返回 { frames, rest }。
 * 纯函数，便于单元测试。
 */
function parseFrames(buffer) {
  const frames = [];
  let offset = 0;
  while (buffer.length - offset >= FRAME_HEADER_LEN) {
    if (!buffer.subarray(offset, offset + 4).equals(FRAME_MAGIC)) {
      const next = buffer.indexOf(FRAME_MAGIC, offset + 1);
      if (next === -1) return { frames, rest: buffer.subarray(Math.max(offset, buffer.length - 3)) };
      offset = next;
      continue;
    }
    const width = buffer.readUInt32LE(offset + 4);
    const height = buffer.readUInt32LE(offset + 8);
    const payloadLen = buffer.readUInt32LE(offset + 12);
    if (width === 0 || height === 0 || payloadLen !== width * height * 4 || payloadLen > 64 * 1024 * 1024) {
      offset += 4;
      continue;
    }
    if (buffer.length - offset < FRAME_HEADER_LEN + payloadLen) break;
    const bgra = buffer.subarray(offset + FRAME_HEADER_LEN, offset + FRAME_HEADER_LEN + payloadLen);
    frames.push({ width, height, bgra: Buffer.from(bgra) });
    offset += FRAME_HEADER_LEN + payloadLen;
  }
  return { frames, rest: buffer.subarray(offset) };
}

function sendControl(payload, timeoutMs = 1500) {
  if (process.platform !== 'win32') return Promise.resolve(null);
  return new Promise((resolve) => {
    let settled = false;
    let buf = '';
    const done = (res) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try { sock.destroy(); } catch (_) { /* ignore */ }
      resolve(res);
    };
    const sock = net.createConnection(CTRL_PIPE);
    const timer = setTimeout(() => done(null), timeoutMs);
    sock.on('error', () => done(null));
    sock.on('connect', () => {
      try { sock.write(`${JSON.stringify(payload)}\n`); } catch (_) { done(null); }
    });
    sock.on('data', (chunk) => {
      buf += chunk.toString('utf8');
      const idx = buf.indexOf('\n');
      if (idx === -1) return;
      try {
        done(JSON.parse(buf.slice(0, idx)));
      } catch (_) {
        done(null);
      }
    });
    sock.on('close', () => done(null));
  });
}

let cachedInfo = { at: 0, info: null };
async function getDesktopInfo(maxAgeMs = 300) {
  if (process.platform !== 'win32') return null;
  const now = Date.now();
  if (now - cachedInfo.at < maxAgeMs) return cachedInfo.info;
  const res = await sendControl({ cmd: 'ping' }, 800);
  const info = res && res.ok ? res : null;
  cachedInfo = { at: now, info };
  return info;
}

async function isAvailable() {
  const info = await getDesktopInfo();
  return !!(info && info.ok);
}

async function isLockedDesktop() {
  const info = await getDesktopInfo(500);
  return !!(info && info.locked);
}

let frameSock = null;
let frameBuf = Buffer.alloc(0);
let frameListener = null;

function stopFramePipe() {
  if (frameSock) {
    try { frameSock.destroy(); } catch (_) { /* ignore */ }
    frameSock = null;
  }
  frameBuf = Buffer.alloc(0);
  frameListener = null;
}

function connectFramePipe(onFrame, retry = 10) {
  stopFramePipe();
  frameListener = onFrame;
  const tryConnect = (left) => {
    if (!frameListener) return;
    const s = net.createConnection(FRAME_PIPE);
    frameSock = s;
    s.on('error', () => {
      if (frameSock === s) frameSock = null;
      if (left > 0 && frameListener) {
        setTimeout(() => tryConnect(left - 1), 150);
      }
    });
    s.on('data', (chunk) => {
      if (!frameListener) return;
      frameBuf = frameBuf.length ? Buffer.concat([frameBuf, chunk]) : chunk;
      const { frames, rest } = parseFrames(frameBuf);
      frameBuf = rest;
      for (const f of frames) {
        try { frameListener(f); } catch (_) { /* ignore */ }
      }
    });
    s.on('close', () => {
      if (frameSock === s) frameSock = null;
    });
  };
  tryConnect(retry);
}

let isCapturingFlag = false;
function isCapturing() {
  return isCapturingFlag;
}

async function startCapture(opts, onFrame) {
  const { x = 0, y = 0, width = 1920, height = 1080, fps = 12 } = opts || {};
  const res = await sendControl({ cmd: 'start-capture', x, y, w: width, h: height, fps }, 2500);
  if (!res || !res.ok) return { ok: false, err: (res && res.err) || 'service-unavailable' };
  isCapturingFlag = true;
  connectFramePipe(onFrame);
  return { ok: true };
}

async function stopCapture() {
  isCapturingFlag = false;
  stopFramePipe();
  await sendControl({ cmd: 'stop-capture' }, 1000);
}

function formatInputCommand(evt) {
  if (!evt || typeof evt !== 'object') return null;
  if (evt.t === 'mm') return { cmd: 'input', t: 'mm', x: evt.x, y: evt.y };
  if (evt.t === 'md' || evt.t === 'mu') return { cmd: 'input', t: evt.t, b: evt.b };
  if (evt.t === 'wh') return { cmd: 'input', t: 'wh', dx: Math.round(evt.dx || 0), dy: Math.round(evt.dy || 0) };
  if (evt.t === 'kd' || evt.t === 'ku') {
    const vk = codeToVk(evt.code);
    if (!vk) return null;
    return { cmd: 'input', t: evt.t, vk };
  }
  return null;
}

// 串行化输入发送队列，确保锁屏下输密码（kd/ku）严格保序
let inputChain = Promise.resolve();
let inputSock = null;
let inputBuf = '';
let inputWaiters = [];

function resetInputSock() {
  if (inputSock) {
    try { inputSock.destroy(); } catch (_) { /* ignore */ }
    inputSock = null;
  }
  inputBuf = '';
  const ws = inputWaiters;
  inputWaiters = [];
  for (const w of ws) w(false);
}

function getInputSock() {
  if (inputSock && !inputSock.destroyed) return Promise.resolve(inputSock);
  return new Promise((resolve) => {
    const s = net.createConnection(CTRL_PIPE);
    let settled = false;
    const done = (val) => {
      if (settled) return;
      settled = true;
      resolve(val);
    };
    const timer = setTimeout(() => {
      try { s.destroy(); } catch (_) { /* ignore */ }
      done(null);
    }, 1000);
    s.on('connect', () => {
      clearTimeout(timer);
      inputSock = s;
      done(s);
    });
    s.on('data', (chunk) => {
      inputBuf += chunk.toString('utf8');
      let idx;
      while ((idx = inputBuf.indexOf('\n')) !== -1) {
        const line = inputBuf.slice(0, idx);
        inputBuf = inputBuf.slice(idx + 1);
        const w = inputWaiters.shift();
        if (w) {
          try {
            const parsed = JSON.parse(line);
            w(!!(parsed && parsed.ok));
          } catch (_) {
            w(false);
          }
        }
      }
    });
    s.on('error', () => {
      clearTimeout(timer);
      if (inputSock === s) resetInputSock();
      done(null);
    });
    s.on('close', () => {
      if (inputSock === s) resetInputSock();
    });
  });
}

function sendInputOne(cmd) {
  inputChain = inputChain.then(async () => {
    const s = await getInputSock();
    if (!s) return false;
    return new Promise((resolve) => {
      const timer = setTimeout(() => {
        const i = inputWaiters.indexOf(done);
        if (i !== -1) inputWaiters.splice(i, 1);
        resolve(false);
      }, 600);
      const done = (ok) => {
        clearTimeout(timer);
        resolve(ok);
      };
      inputWaiters.push(done);
      try {
        s.write(`${JSON.stringify(cmd)}\n`);
      } catch (_) {
        resetInputSock();
        done(false);
      }
    });
  });
  return inputChain;
}

async function sendInput(evt) {
  if (evt && evt.t === 'combo' && Array.isArray(evt.keys)) {
    const vks = evt.keys.map((k) => codeToVk(k)).filter((v) => v > 0);
    if (!vks.length) return false;
    let ok = true;
    for (const vk of vks) ok = (await sendInputOne({ cmd: 'input', t: 'kd', vk })) && ok;
    for (let i = vks.length - 1; i >= 0; i--) ok = (await sendInputOne({ cmd: 'input', t: 'ku', vk: vks[i] })) && ok;
    return ok;
  }
  const cmd = formatInputCommand(evt);
  if (!cmd) return false;
  return sendInputOne(cmd);
}

module.exports = {
  CTRL_PIPE,
  FRAME_PIPE,
  FRAME_HEADER_LEN,
  codeToVk,
  parseFrames,
  formatInputCommand,
  getDesktopInfo,
  isAvailable,
  isLockedDesktop,
  isCapturing,
  startCapture,
  stopCapture,
  sendInput,
};
