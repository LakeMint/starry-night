'use strict';
const test = require('node:test');
const assert = require('node:assert');
const { codeToVk, parseFrames, formatInputCommand, FRAME_HEADER_LEN } = require('../../src/main/service-bridge');

function makeFrame(width, height, fillByte) {
  const payload = Buffer.alloc(width * height * 4, fillByte);
  const header = Buffer.alloc(FRAME_HEADER_LEN);
  header.write('PPDF', 0, 'ascii');
  header.writeUInt32LE(width, 4);
  header.writeUInt32LE(height, 8);
  header.writeUInt32LE(payload.length, 12);
  return Buffer.concat([header, payload]);
}

test('codeToVk：常见按键与数字字母映射', () => {
  assert.strictEqual(codeToVk('KeyA'), 0x41);
  assert.strictEqual(codeToVk('Digit5'), 0x35);
  assert.strictEqual(codeToVk('Enter'), 0x0d);
  assert.strictEqual(codeToVk('Backspace'), 0x08);
  assert.strictEqual(codeToVk('F12'), 0x7b);
  assert.strictEqual(codeToVk('UnknownKey'), 0);
});

test('parseFrames：完整帧、半包与多帧', () => {
  const f1 = makeFrame(2, 2, 0x11);
  const f2 = makeFrame(1, 2, 0x22);
  const combined = Buffer.concat([Buffer.from('NOISE'), f1, f2.subarray(0, 10)]);
  const r1 = parseFrames(combined);
  assert.strictEqual(r1.frames.length, 1);
  assert.strictEqual(r1.frames[0].width, 2);
  assert.strictEqual(r1.frames[0].height, 2);
  assert.strictEqual(r1.frames[0].bgra[0], 0x11);

  const r2 = parseFrames(Buffer.concat([r1.rest, f2.subarray(10)]));
  assert.strictEqual(r2.frames.length, 1);
  assert.strictEqual(r2.frames[0].width, 1);
  assert.strictEqual(r2.frames[0].height, 2);
  assert.strictEqual(r2.frames[0].bgra[0], 0x22);
  assert.strictEqual(r2.rest.length, 0);
});

test('formatInputCommand：鼠标与键盘事件规整', () => {
  assert.deepStrictEqual(formatInputCommand({ t: 'mm', x: 0.5, y: 0.25 }), { cmd: 'input', t: 'mm', x: 0.5, y: 0.25 });
  assert.deepStrictEqual(formatInputCommand({ t: 'md', b: 0 }), { cmd: 'input', t: 'md', b: 0 });
  assert.deepStrictEqual(formatInputCommand({ t: 'kd', code: 'Enter' }), { cmd: 'input', t: 'kd', vk: 0x0d });
  assert.strictEqual(formatInputCommand({ t: 'kd', code: 'Unknown' }), null);
});

test('parseFrames：支持 PPDJ JPEG 压缩帧与分包', () => {
  const jpegData = Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0xff, 0xd9]);
  const header = Buffer.alloc(FRAME_HEADER_LEN);
  header.write('PPDJ', 0, 'ascii');
  header.writeUInt32LE(1280, 4);
  header.writeUInt32LE(720, 8);
  header.writeUInt32LE(jpegData.length, 12);
  const pkt = Buffer.concat([header, jpegData]);

  const r1 = parseFrames(pkt.subarray(0, 20));
  assert.strictEqual(r1.frames.length, 0);
  const r2 = parseFrames(Buffer.concat([r1.rest, pkt.subarray(20)]));
  assert.strictEqual(r2.frames.length, 1);
  assert.strictEqual(r2.frames[0].width, 1280);
  assert.strictEqual(r2.frames[0].height, 720);
  assert.ok(r2.frames[0].jpeg.equals(jpegData));
  assert.strictEqual(r2.rest.length, 0);
});

test('parseFrames：支持 PPDR 脏矩形增量帧', () => {
  const { DELTA_HEADER_LEN } = require('../../src/main/service-bridge');
  const rgba = Buffer.alloc(2 * 3 * 4, 0xaa);
  const hdr = Buffer.alloc(DELTA_HEADER_LEN);
  hdr.write('PPDR', 0, 'ascii');
  hdr.writeUInt32LE(1280, 4);
  hdr.writeUInt32LE(720, 8);
  hdr.writeUInt32LE(10, 12);
  hdr.writeUInt32LE(20, 16);
  hdr.writeUInt32LE(2, 20);
  hdr.writeUInt32LE(3, 24);
  hdr.writeUInt32LE(rgba.length, 28);
  const r = parseFrames(Buffer.concat([hdr, rgba]));
  assert.strictEqual(r.frames.length, 1);
  assert.strictEqual(r.frames[0].delta, true);
  assert.strictEqual(r.frames[0].x, 10);
  assert.strictEqual(r.frames[0].y, 20);
  assert.strictEqual(r.frames[0].w, 2);
  assert.strictEqual(r.frames[0].h, 3);
  assert.strictEqual(r.frames[0].rgba.length, rgba.length);
  assert.strictEqual(r.rest.length, 0);
});
