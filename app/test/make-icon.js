'use strict';
// Draws the app icon (three lines crossing one station) as PNG + ICO, without any image library.
const zlib = require('node:zlib');
const fs = require('node:fs');
const path = require('node:path');

function crc(buf) {
  let c = ~0;
  for (const b of buf) { c ^= b; for (let k = 0; k < 8; k++) c = (c >>> 1) ^ (0xedb88320 & -(c & 1)); }
  return ~c >>> 0;
}
function chunk(type, data) {
  const body = Buffer.concat([Buffer.from(type), data]);
  const out = Buffer.alloc(body.length + 8);
  out.writeUInt32BE(data.length); body.copy(out, 4); out.writeUInt32BE(crc(body), body.length + 4);
  return out;
}
const hex = (h) => [1, 3, 5].map((i) => parseInt(h.slice(i, i + 2), 16));
function color(x, y) {
  const r = 0.22, dx = Math.max(Math.abs(x - 0.5) - (0.5 - r), 0), dy = Math.max(Math.abs(y - 0.5) - (0.5 - r), 0);
  if (Math.hypot(dx, dy) > r) return null;
  const d = Math.hypot(x - 0.5, y - 0.5);
  if (d < 0.14) return hex('#17191c');
  if (d < 0.24) return hex('#f3f1ea');
  if (Math.abs(y - 0.5) < 0.055) return hex('#d9d5c7');
  if (Math.abs(x - y) * Math.SQRT1_2 < 0.055) return hex('#ff6b4a');
  if (Math.abs(x + y - 1) * Math.SQRT1_2 < 0.055) return hex('#4c9dff');
  return hex('#17191c');
}
function png(n) {
  const S = 4, raw = Buffer.alloc((n * 4 + 1) * n);
  for (let y = 0; y < n; y++) for (let x = 0; x < n; x++) {
    let a = 0; const sum = [0, 0, 0];
    for (let i = 0; i < S; i++) for (let j = 0; j < S; j++) {
      const c = color((x + (i + 0.5) / S) / n, (y + (j + 0.5) / S) / n);
      if (c) { a++; c.forEach((v, k) => { sum[k] += v; }); }
    }
    const o = y * (n * 4 + 1) + 1 + x * 4;
    if (a) { sum.forEach((v, k) => { raw[o + k] = v / a; }); raw[o + 3] = (a / (S * S)) * 255; }
  }
  const head = Buffer.alloc(13);
  head.writeUInt32BE(n, 0); head.writeUInt32BE(n, 4); head[8] = 8; head[9] = 6;
  return Buffer.concat([Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]), chunk('IHDR', head), chunk('IDAT', zlib.deflateSync(raw)), chunk('IEND', Buffer.alloc(0))]);
}
const ui = path.join(__dirname, '..', 'src', 'ui');
fs.writeFileSync(path.join(ui, 'icon.png'), png(256));
const sizes = [16, 24, 32, 48, 64, 256], imgs = sizes.map(png);
const dir = Buffer.alloc(6 + 16 * sizes.length);
dir.writeUInt16LE(1, 2); dir.writeUInt16LE(sizes.length, 4);
let off = dir.length;
sizes.forEach((s, i) => {
  const o = 6 + 16 * i;
  dir[o] = s % 256; dir[o + 1] = s % 256; dir.writeUInt16LE(1, o + 4); dir.writeUInt16LE(32, o + 6);
  dir.writeUInt32LE(imgs[i].length, o + 8); dir.writeUInt32LE(off, o + 12); off += imgs[i].length;
});
fs.writeFileSync(path.join(__dirname, '..', 'icon.ico'), Buffer.concat([dir, ...imgs]));
