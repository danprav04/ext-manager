#!/usr/bin/env node
/**
 * Generates crisp RGBA PNG placeholder icons (16, 32, 48, 128 px) with zero
 * external dependencies using Node's built-in zlib module.
 * Visual: rounded royal-blue badge with a clean geometric shield/puzzle mark.
 */
import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { deflateSync } from 'node:zlib';

const scriptDir = dirname(fileURLToPath(import.meta.url));
const outDir = resolve(scriptDir, '..', 'public', 'icons');
const SIZES = [16, 32, 48, 128];

const CRC_TABLE = new Uint32Array(256);
for (let n = 0; n < 256; n += 1) {
  let c = n;
  for (let k = 0; k < 8; k += 1) {
    c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  }
  CRC_TABLE[n] = c >>> 0;
}

function crc32(buf) {
  let crc = 0xffffffff;
  for (let i = 0; i < buf.length; i += 1) {
    crc = CRC_TABLE[(crc ^ buf[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function chunk(type, data) {
  const typeBuf = Buffer.from(type, 'ascii');
  const lenBuf = Buffer.alloc(4);
  lenBuf.writeUInt32BE(data.length, 0);
  const crcInput = Buffer.concat([typeBuf, data]);
  const crcBuf = Buffer.alloc(4);
  crcBuf.writeUInt32BE(crc32(crcInput), 0);
  return Buffer.concat([lenBuf, typeBuf, data, crcBuf]);
}

function encodePng(width, height, rgba) {
  const signature = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 6; // color type RGBA
  ihdr[10] = 0; // compression
  ihdr[11] = 0; // filter
  ihdr[12] = 0; // interlace

  const stride = width * 4;
  const raw = Buffer.alloc((stride + 1) * height);
  for (let y = 0; y < height; y += 1) {
    raw[y * (stride + 1)] = 0; // filter type None
    rgba.copy(raw, y * (stride + 1) + 1, y * stride, (y + 1) * stride);
  }

  const idat = deflateSync(raw, { level: 9 });
  return Buffer.concat([
    signature,
    chunk('IHDR', ihdr),
    chunk('IDAT', idat),
    chunk('IEND', Buffer.alloc(0)),
  ]);
}

function clamp01(v) {
  return Math.max(0, Math.min(1, v));
}

function roundedRectSdf(px, py, cx, cy, hw, hh, r) {
  const dx = Math.abs(px - cx) - hw + r;
  const dy = Math.abs(py - cy) - hh + r;
  return Math.hypot(Math.max(dx, 0), Math.max(dy, 0)) + Math.min(Math.max(dx, dy), 0) - r;
}

function renderIcon(size) {
  const buf = Buffer.alloc(size * size * 4);
  const sub = 4; // 4x4 supersampling for clean anti-aliased edges
  const invSub2 = 1 / (sub * sub);

  for (let y = 0; y < size; y += 1) {
    for (let x = 0; x < size; x += 1) {
      let sumR = 0;
      let sumG = 0;
      let sumB = 0;
      let sumA = 0;

      for (let sy = 0; sy < sub; sy += 1) {
        for (let sx = 0; sx < sub; sx += 1) {
          const nx = (x + (sx + 0.5) / sub) / size;
          const ny = (y + (sy + 0.5) / sub) / size;

          const bgDist = roundedRectSdf(nx, ny, 0.5, 0.5, 0.44, 0.44, 0.22);
          if (bgDist > 0) continue;

          // Deep indigo-to-blue gradient background
          const t = clamp01(nx * 0.45 + ny * 0.65);
          let r = 29 + t * (37 - 29);
          let g = 78 + t * (99 - 78);
          let b = 216 + t * (235 - 216);

          // Crisp geometric "2x2 modular grid" emblem representing managed extensions
          const topLeft = roundedRectSdf(nx, ny, 0.365, 0.365, 0.105, 0.105, 0.032) <= 0;
          const bottomLeft = roundedRectSdf(nx, ny, 0.365, 0.635, 0.105, 0.105, 0.032) <= 0;
          const bottomRight = roundedRectSdf(nx, ny, 0.635, 0.635, 0.105, 0.105, 0.032) <= 0;
          // Top-right tile slightly rotated/offset accent suggesting plugin insertion
          const cx = 0.655;
          const cy = 0.345;
          const rad = (Math.PI / 4) * -0.5;
          const rx = (nx - cx) * Math.cos(rad) - (ny - cy) * Math.sin(rad) + cx;
          const ry = (nx - cx) * Math.sin(rad) + (ny - cy) * Math.cos(rad) + cy;
          const topRight = roundedRectSdf(rx, ry, cx, cy, 0.095, 0.095, 0.032) <= 0;

          if (topLeft || bottomLeft || bottomRight) {
            r = 255;
            g = 255;
            b = 255;
          } else if (topRight) {
            r = 147;
            g = 197;
            b = 253;
          }

          sumR += r;
          sumG += g;
          sumB += b;
          sumA += 255;
        }
      }

      const idx = (y * size + x) * 4;
      const alpha = sumA * invSub2;
      if (alpha > 0) {
        const invAlpha = 1 / sumA;
        buf[idx] = Math.round((sumR * invAlpha) * 255);
        buf[idx + 1] = Math.round((sumG * invAlpha) * 255);
        buf[idx + 2] = Math.round((sumB * invAlpha) * 255);
        buf[idx + 3] = Math.round(alpha);
      }
    }
  }

  return encodePng(size, size, buf);
}

mkdirSync(outDir, { recursive: true });
for (const size of SIZES) {
  const png = renderIcon(size);
  const target = resolve(outDir, `icon-${size}.png`);
  writeFileSync(target, png);
  console.log(`Generated ${target} (${size}x${size}, ${png.length} bytes)`);
}
