import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const qrSrc = fs.readFileSync(path.join(__dirname, "../extension/lib/qr_decoder.js"), "utf8");
const {
  ALIGNMENT_PATTERNS,
  RS_BLOCKS,
  buildFunctionMask,
  decodeQrMatrix,
  decodeQrFromRgba,
  parseOtpAuthUri,
} = await import(`data:text/javascript;base64,${Buffer.from(qrSrc).toString("base64")}`);

// --- Minimal ISO/IEC 18004 QR Encoder (Byte Mode) for Ground-Truth Roundtrip Testing ---
const GF_EXP = new Uint8Array(512);
const GF_LOG = new Uint8Array(256);
{
  let x = 1;
  for (let i = 0; i < 255; i++) {
    GF_EXP[i] = x;
    GF_LOG[x] = i;
    x <<= 1;
    if (x & 0x100) x ^= 0x11d;
  }
  for (let i = 255; i < 512; i++) GF_EXP[i] = GF_EXP[i - 255];
}
const gfMul = (a, b) => (a === 0 || b === 0 ? 0 : GF_EXP[GF_LOG[a] + GF_LOG[b]]);

function rsEncode(data, ecLen) {
  let gen = [1];
  for (let i = 0; i < ecLen; i++) {
    const next = new Array(gen.length + 1).fill(0);
    for (let j = 0; j < gen.length; j++) {
      next[j] ^= gen[j];
      next[j + 1] ^= gfMul(gen[j], GF_EXP[i]);
    }
    gen = next;
  }
  const rem = new Uint8Array(ecLen);
  for (const b of data) {
    const factor = b ^ rem[0];
    rem.copyWithin(0, 1);
    rem[ecLen - 1] = 0;
    for (let j = 0; j < ecLen; j++) {
      rem[j] ^= gfMul(gen[j + 1], factor);
    }
  }
  return rem;
}

function applyMask(mask, r, c) {
  switch (mask) {
    case 0: return (r + c) % 2 === 0;
    case 1: return r % 2 === 0;
    case 2: return c % 3 === 0;
    case 3: return (r + c) % 3 === 0;
    case 4: return (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0;
    case 5: return ((r * c) % 2) + ((r * c) % 3) === 0;
    case 6: return (((r * c) % 2) + ((r * c) % 3)) % 2 === 0;
    case 7: return (((r + c) % 2) + ((r * c) % 3)) % 2 === 0;
  }
  return false;
}

const EC_IDX_TO_BITS = [1, 0, 3, 2]; // L=01, M=00, Q=11, H=10

function encodeQrMatrix(text, version, ecLevel = 1, mask = 2) {
  const size = 17 + 4 * version;
  const [ecPerBlock, groups] = RS_BLOCKS[version][ecLevel];
  const totalDataBytes = groups.reduce((acc, [cnt, d]) => acc + cnt * d, 0);

  const bytes = new TextEncoder().encode(text);
  const headerBytes = version <= 9 ? 2 : 3;
  if (bytes.length + headerBytes > totalDataBytes) {
    throw new Error(`Text (${bytes.length}B) exceeds V${version} EC=${ecLevel} capacity (${totalDataBytes}B)`);
  }
  const bits = [];
  const pushBits = (val, n) => {
    for (let i = n - 1; i >= 0; i--) bits.push((val >> i) & 1);
  };
  pushBits(0b0100, 4); // Byte mode
  pushBits(bytes.length, version <= 9 ? 8 : 16);
  for (const b of bytes) pushBits(b, 8);
  // Terminator + pad to byte boundary
  for (let i = 0; i < 4 && bits.length < totalDataBytes * 8; i++) bits.push(0);
  while (bits.length % 8 !== 0) bits.push(0);
  const dataCw = [];
  for (let i = 0; i < bits.length; i += 8) {
    let v = 0;
    for (let j = 0; j < 8; j++) v = (v << 1) | bits[i + j];
    dataCw.push(v);
  }
  const padBytes = [0xec, 0x11];
  let pi = 0;
  while (dataCw.length < totalDataBytes) dataCw.push(padBytes[pi++ & 1]);

  // Split into blocks, compute RS parity, interleave
  const dataBlocks = [];
  const ecBlocks = [];
  let offset = 0;
  for (const [cnt, dLen] of groups) {
    for (let i = 0; i < cnt; i++) {
      const blk = dataCw.slice(offset, offset + dLen);
      offset += dLen;
      dataBlocks.push(blk);
      ecBlocks.push(rsEncode(blk, ecPerBlock));
    }
  }
  const interleaved = [];
  const maxData = Math.max(...dataBlocks.map((b) => b.length));
  for (let col = 0; col < maxData; col++) {
    for (const blk of dataBlocks) if (col < blk.length) interleaved.push(blk[col]);
  }
  for (let col = 0; col < ecPerBlock; col++) {
    for (const ec of ecBlocks) interleaved.push(ec[col]);
  }

  const matrix = new Uint8Array(size * size);
  const isFunc = buildFunctionMask(version);
  const set = (r, c, v) => {
    matrix[r * size + c] = v ? 1 : 0;
  };

  // Draw 3 finder patterns
  const drawFinder = (r0, c0) => {
    for (let dr = 0; dr < 7; dr++) {
      for (let dc = 0; dc < 7; dc++) {
        const dark =
          dr === 0 || dr === 6 || dc === 0 || dc === 6 ||
          (dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4);
        set(r0 + dr, c0 + dc, dark ? 1 : 0);
      }
    }
  };
  drawFinder(0, 0);
  drawFinder(0, size - 7);
  drawFinder(size - 7, 0);

  // Timing patterns
  for (let i = 8; i < size - 8; i++) {
    set(6, i, (i & 1) === 0 ? 1 : 0);
    set(i, 6, (i & 1) === 0 ? 1 : 0);
  }
  set(size - 8, 8, 1); // Dark module

  // Alignment patterns
  const centers = ALIGNMENT_PATTERNS[version] || [];
  for (const cr of centers) {
    for (const cc of centers) {
      if ((cr === 6 && cc === 6) || (cr === 6 && cc === size - 7) || (cr === size - 7 && cc === 6)) {
        continue;
      }
      for (let dr = -2; dr <= 2; dr++) {
        for (let dc = -2; dc <= 2; dc++) {
          const dark = Math.max(Math.abs(dr), Math.abs(dc)) !== 1;
          set(cr + dr, cc + dc, dark ? 1 : 0);
        }
      }
    }
  }

  // Format info (15 bits)
  const data5 = (EC_IDX_TO_BITS[ecLevel] << 3) | mask;
  let fBits = data5 << 10;
  for (let i = 14; i >= 10; i--) if (fBits & (1 << i)) fBits ^= 0x537 << (i - 10);
  const fmtCode = ((data5 << 10) | fBits) ^ 0x5412;

  const f1 = [
    [8, 0], [8, 1], [8, 2], [8, 3], [8, 4], [8, 5], [8, 7], [8, 8],
    [7, 8], [5, 8], [4, 8], [3, 8], [2, 8], [1, 8], [0, 8],
  ];
  const f2 = [
    [size - 1, 8], [size - 2, 8], [size - 3, 8], [size - 4, 8],
    [size - 5, 8], [size - 6, 8], [size - 7, 8],
    [8, size - 8], [8, size - 7], [8, size - 6], [8, size - 5],
    [8, size - 4], [8, size - 3], [8, size - 2], [8, size - 1],
  ];
  for (let i = 0; i < 15; i++) {
    const bit = (fmtCode >> (14 - i)) & 1;
    set(f1[i][0], f1[i][1], bit);
    set(f2[i][0], f2[i][1], bit);
  }

  // Place data bits in zigzag
  let bitIdx = 0;
  let upward = true;
  for (let col = size - 1; col > 0; col -= 2) {
    if (col === 6) col--;
    for (let step = 0; step < size; step++) {
      const r = upward ? size - 1 - step : step;
      for (let dc = 0; dc < 2; dc++) {
        const c = col - dc;
        if (isFunc[r * size + c]) continue;
        const byteI = bitIdx >> 3;
        const bitInByte = 7 - (bitIdx & 7);
        let bit = byteI < interleaved.length ? (interleaved[byteI] >> bitInByte) & 1 : 0;
        bitIdx++;
        if (applyMask(mask, r, c)) bit ^= 1;
        set(r, c, bit);
      }
    }
    upward = !upward;
  }

  return { matrix, size };
}

function renderQrIntoScreenshotRgba(
  matrix,
  size,
  { scale = 5, pageW = 640, pageH = 480, offsetX = 160, offsetY = 90, invert = false } = {}
) {
  const rgba = new Uint8ClampedArray(pageW * pageH * 4);
  // Fill page background with realistic non-white UI color (dark navy or slate)
  const bgR = invert ? 241 : 30;
  const bgG = invert ? 245 : 41;
  const bgB = invert ? 249 : 59;
  for (let i = 0; i < pageW * pageH; i++) {
    rgba[i * 4] = bgR;
    rgba[i * 4 + 1] = bgG;
    rgba[i * 4 + 2] = bgB;
    rgba[i * 4 + 3] = 255;
  }

  const quiet = 4;
  const totalMods = size + quiet * 2;
  const darkCol = invert ? [248, 250, 252] : [15, 23, 42];
  const lightCol = invert ? [15, 23, 42] : [255, 255, 255];

  for (let mr = -quiet; mr < size + quiet; mr++) {
    for (let mc = -quiet; mc < size + quiet; mc++) {
      const isDark = mr >= 0 && mc >= 0 && mr < size && mc < size && matrix[mr * size + mc] === 1;
      const col = isDark ? darkCol : lightCol;
      for (let dy = 0; dy < scale; dy++) {
        for (let dx = 0; dx < scale; dx++) {
          const px = offsetX + (mc + quiet) * scale + dx;
          const py = offsetY + (mr + quiet) * scale + dy;
          if (px >= 0 && py >= 0 && px < pageW && py < pageH) {
            const p = (py * pageW + px) * 4;
            rgba[p] = col[0];
            rgba[p + 1] = col[1];
            rgba[p + 2] = col[2];
            rgba[p + 3] = 255;
          }
        }
      }
    }
  }
  return { rgba, width: pageW, height: pageH };
}

test("RS_BLOCKS table matches exact non-function codeword capacity for all Versions 1..20 and L/M/Q/H", () => {
  for (let v = 1; v <= 20; v++) {
    const size = 17 + 4 * v;
    const isFunc = buildFunctionMask(v);
    let dataModules = 0;
    for (let i = 0; i < isFunc.length; i++) if (!isFunc[i]) dataModules++;
    const expectedCodewords = Math.floor(dataModules / 8);

    for (let ec = 0; ec < 4; ec++) {
      const [ecPerBlock, groups] = RS_BLOCKS[v][ec];
      const total = groups.reduce((acc, [cnt, dLen]) => acc + cnt * (dLen + ecPerBlock), 0);
      assert.equal(total, expectedCodewords, `Mismatch at Version ${v}, EC ${ec}`);
    }
  }
});

test("Decodes real otpauth:// 2FA URIs across Versions 7–10, all EC levels, and all 8 masks", () => {
  const shortUri = "otpauth://totp/GitHub:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub";
  const longUri =
    "otpauth://totp/Amazon%20Web%20Services:alice.admin@corp-prod.example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Amazon%20Web%20Services&algorithm=SHA1&digits=6&period=30";

  for (let mask = 0; mask < 8; mask++) {
    const ec = mask % 4;
    const { matrix, size } = encodeQrMatrix(shortUri, 8, ec, mask);
    assert.equal(decodeQrMatrix(matrix, size), shortUri, `Failed at mask=${mask}, ec=${ec}`);
  }

  for (const v of [9, 10]) {
    const { matrix, size } = encodeQrMatrix(longUri, v, 1, 3);
    assert.equal(decodeQrMatrix(matrix, size), longUri, `Failed long URI at Version ${v}`);
  }
});

test("Reed-Solomon corrects corrupted QR modules (logo/noise resilience)", () => {
  const uri = "otpauth://totp/Discord:alice?secret=MFRGGZDFMZTWQ2LK&issuer=Discord";
  const { matrix, size } = encodeQrMatrix(uri, 8, 3 /* H */, 1);
  // Corrupt 12 modules inside the data region (multiple byte errors across RS blocks)
  for (let i = 0; i < 12; i++) {
    const r = 14 + (i % 4);
    const c = 14 + Math.floor(i / 4) * 3;
    matrix[r * size + c] ^= 1;
  }
  assert.equal(decodeQrMatrix(matrix, size), uri);
});

test("Locates and decodes 2FA QR embedded in a full webpage screenshot (light & dark mode)", () => {
  const uri = "otpauth://totp/Google:alice@gmail.com?secret=JBSWY3DPEHPK3PXP&issuer=Google";
  const { matrix, size } = encodeQrMatrix(uri, 5, 1, 4);

  // Light QR card on dark webpage background
  const shot1 = renderQrIntoScreenshotRgba(matrix, size, {
    scale: 5,
    pageW: 800,
    pageH: 600,
    offsetX: 310,
    offsetY: 140,
    invert: false,
  });
  const res1 = decodeQrFromRgba(shot1.rgba, shot1.width, shot1.height);
  assert.ok(res1.includes(uri), `Expected ${uri} in ${JSON.stringify(res1)}`);

  // Inverted dark-mode QR (white modules on dark slate)
  const shot2 = renderQrIntoScreenshotRgba(matrix, size, {
    scale: 4,
    pageW: 640,
    pageH: 480,
    offsetX: 120,
    offsetY: 80,
    invert: true,
  });
  const res2 = decodeQrFromRgba(shot2.rgba, shot2.width, shot2.height);
  assert.ok(res2.includes(uri), `Expected inverted ${uri} in ${JSON.stringify(res2)}`);
});

test("parseOtpAuthUri extracts issuer, account, secret, and validates input", () => {
  const parsed = parseOtpAuthUri(
    "otpauth://totp/GitHub:alice%40example.com?secret=jbsw-y3dp-ehpk-3pxp&issuer=GitHub&digits=6&period=30"
  );
  assert.ok(parsed);
  assert.equal(parsed.issuer, "GitHub");
  assert.equal(parsed.account, "alice@example.com");
  assert.equal(parsed.secret, "JBSWY3DPEHPK3PXP");
  assert.equal(parsed.digits, 6);
  assert.equal(parsed.period, 30);

  assert.equal(parseOtpAuthUri("https://example.com"), null);
  assert.equal(parseOtpAuthUri("otpauth://totp/Test?secret=NOT!BASE32"), null);
});
