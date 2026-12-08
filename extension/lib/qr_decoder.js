/**
 * LocalVault 100% Offline ISO/IEC 18004 QR Code Decoder (Versions 1–20)
 * - Zero external dependencies, zero network access.
 * - Full GF(256) Reed-Solomon error correction (Berlekamp-Massey + Chien + Forney).
 * - Multi-threshold + inverted dark-mode detection on RGBA ImageData pixels.
 * - Includes otpauth:// URI metadata parser for 1Password-style 2FA setup.
 */

// --- GF(256) arithmetic with primitive polynomial 0x11D ---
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
  for (let i = 255; i < 512; i++) {
    GF_EXP[i] = GF_EXP[i - 255];
  }
}

function gfMul(a, b) {
  if (a === 0 || b === 0) return 0;
  return GF_EXP[GF_LOG[a] + GF_LOG[b]];
}

function gfDiv(a, b) {
  if (b === 0) throw new Error("GF division by zero");
  if (a === 0) return 0;
  return GF_EXP[(GF_LOG[a] + 255 - GF_LOG[b]) % 255];
}

function gfPolyEval(poly, x) {
  let y = poly[0];
  for (let i = 1; i < poly.length; i++) {
    y = gfMul(y, x) ^ poly[i];
  }
  return y;
}

function rsCorrectBlock(codewords, ecLen) {
  const n = codewords.length;
  const syndromes = new Uint8Array(ecLen);
  let hasError = false;
  for (let i = 0; i < ecLen; i++) {
    const s = gfPolyEval(codewords, GF_EXP[i]);
    syndromes[i] = s;
    if (s !== 0) hasError = true;
  }
  if (!hasError) return codewords.slice(0, n - ecLen);

  // Berlekamp-Massey to find error locator polynomial C(x)
  let C = [1];
  let B = [1];
  let L = 0;
  let m = 1;
  let b = 1;

  for (let i = 0; i < ecLen; i++) {
    let d = syndromes[i];
    for (let j = 1; j <= L; j++) {
      d ^= gfMul(C[j], syndromes[i - j]);
    }
    if (d === 0) {
      m++;
    } else {
      const T = C.slice();
      const coef = gfDiv(d, b);
      while (C.length < B.length + m) C.push(0);
      for (let j = 0; j < B.length; j++) {
        C[j + m] ^= gfMul(coef, B[j]);
      }
      if (2 * L <= i) {
        L = i + 1 - L;
        B = T;
        b = d;
        m = 1;
      } else {
        m++;
      }
    }
  }

  if (L === 0 || L > Math.floor(ecLen / 2)) return null;

  // Chien search for roots of C(x)
  const errPos = [];
  for (let i = 0; i < n; i++) {
    const invX = GF_EXP[(255 - i) % 255];
    let val = 0;
    let pow = 1;
    for (let j = 0; j < C.length; j++) {
      val ^= gfMul(C[j], pow);
      pow = gfMul(pow, invX);
    }
    if (val === 0) {
      errPos.push(n - 1 - i);
    }
  }
  if (errPos.length !== L) return null;

  // Error evaluator polynomial Omega(x) = (S(x) * C(x)) mod x^ecLen
  const omega = new Uint8Array(ecLen);
  for (let i = 0; i < ecLen; i++) {
    let sum = 0;
    for (let j = 0; j < C.length && j <= i; j++) {
      sum ^= gfMul(C[j], syndromes[i - j]);
    }
    omega[i] = sum;
  }

  // Forney algorithm for error magnitudes
  const corrected = codewords.slice();
  for (const pos of errPos) {
    const power = n - 1 - pos;
    const xInv = GF_EXP[(255 - power) % 255];
    // Evaluate Omega(xInv)
    let num = 0;
    let p = 1;
    for (let j = 0; j < ecLen; j++) {
      num ^= gfMul(omega[j], p);
      p = gfMul(p, xInv);
    }
    // Formal derivative C'(xInv) (odd indices in GF(2^m))
    let den = 0;
    p = 1;
    for (let j = 1; j < C.length; j += 2) {
      den ^= gfMul(C[j], p);
      p = gfMul(p, gfMul(xInv, xInv));
    }
    if (den === 0) return null;
    // Standard QR RS generator starts at alpha^0, so magnitude = X * Omega(X^-1) / C'(X^-1)
    const x = GF_EXP[power % 255];
    const mag = gfMul(x, gfDiv(num, den));
    corrected[pos] ^= mag;
  }

  // Re-verify syndromes are all zero
  for (let i = 0; i < ecLen; i++) {
    if (gfPolyEval(corrected, GF_EXP[i]) !== 0) return null;
  }
  return corrected.slice(0, n - ecLen);
}

// --- ISO/IEC 18004 Format Info BCH(15,5) Lookup ---
const FORMAT_MASK = 0x5412;
const VALID_FORMAT_CODES = [];
for (let data5 = 0; data5 < 32; data5++) {
  let bits = data5 << 10;
  for (let i = 14; i >= 10; i--) {
    if (bits & (1 << i)) bits ^= 0x537 << (i - 10);
  }
  const code = ((data5 << 10) | bits) ^ FORMAT_MASK;
  VALID_FORMAT_CODES.push({
    code,
    ecBits: (data5 >> 3) & 3,
    mask: data5 & 7,
  });
}

// Map format EC bits -> index: 0=L, 1=M, 2=Q, 3=H
const EC_BITS_TO_IDX = { 1: 0, 0: 1, 3: 2, 2: 3 };

function popcount15(n) {
  let c = 0;
  while (n) {
    c += n & 1;
    n >>= 1;
  }
  return c;
}

function decodeFormatInfo(bits1, bits2) {
  let best = null;
  let bestDist = 4;
  for (const entry of VALID_FORMAT_CODES) {
    const d1 = popcount15(bits1 ^ entry.code);
    if (d1 < bestDist) {
      bestDist = d1;
      best = entry;
    }
    const d2 = popcount15(bits2 ^ entry.code);
    if (d2 < bestDist) {
      bestDist = d2;
      best = entry;
    }
  }
  if (!best) return null;
  return { ecLevel: EC_BITS_TO_IDX[best.ecBits], mask: best.mask };
}

// --- ISO/IEC 18004 Alignment Pattern Centers (Versions 1..20) ---
export const ALIGNMENT_PATTERNS = {
  1: [],
  2: [6, 18],
  3: [6, 22],
  4: [6, 26],
  5: [6, 30],
  6: [6, 34],
  7: [6, 22, 38],
  8: [6, 24, 42],
  9: [6, 26, 46],
  10: [6, 28, 50],
  11: [6, 30, 54],
  12: [6, 32, 58],
  13: [6, 34, 62],
  14: [6, 26, 46, 66],
  15: [6, 26, 48, 70],
  16: [6, 26, 50, 74],
  17: [6, 30, 54, 78],
  18: [6, 30, 56, 82],
  19: [6, 30, 58, 86],
  20: [6, 34, 62, 90],
};

// --- ISO/IEC 18004 RS Block Table (Versions 1..20, EC levels [L, M, Q, H]) ---
// Each entry: [ecPerBlock, [[count, dataCw], ...]]
export const RS_BLOCKS = {
  1: [[7, [[1, 19]]], [10, [[1, 16]]], [13, [[1, 13]]], [17, [[1, 9]]]],
  2: [[10, [[1, 34]]], [16, [[1, 28]]], [22, [[1, 22]]], [28, [[1, 16]]]],
  3: [[15, [[1, 55]]], [26, [[1, 44]]], [18, [[2, 17]]], [22, [[2, 13]]]],
  4: [[20, [[1, 80]]], [18, [[2, 32]]], [26, [[2, 24]]], [16, [[4, 9]]]],
  5: [[26, [[1, 108]]], [24, [[2, 43]]], [18, [[2, 15], [2, 16]]], [22, [[2, 11], [2, 12]]]],
  6: [[18, [[2, 68]]], [16, [[4, 27]]], [24, [[4, 19]]], [28, [[4, 15]]]],
  7: [[20, [[2, 78]]], [18, [[4, 31]]], [18, [[2, 14], [4, 15]]], [26, [[4, 13], [1, 14]]]],
  8: [[24, [[2, 97]]], [22, [[2, 38], [2, 39]]], [22, [[4, 18], [2, 19]]], [26, [[4, 14], [2, 15]]]],
  9: [[30, [[2, 116]]], [22, [[3, 36], [2, 37]]], [20, [[4, 16], [4, 17]]], [24, [[4, 12], [4, 13]]]],
  10: [[18, [[2, 68], [2, 69]]], [26, [[4, 43], [1, 44]]], [24, [[6, 19], [2, 20]]], [28, [[6, 15], [2, 16]]]],
  11: [[20, [[4, 81]]], [30, [[1, 50], [4, 51]]], [28, [[4, 22], [4, 23]]], [24, [[3, 12], [8, 13]]]],
  12: [[24, [[2, 92], [2, 93]]], [22, [[6, 36], [2, 37]]], [26, [[4, 20], [6, 21]]], [28, [[7, 14], [4, 15]]]],
  13: [[26, [[4, 107]]], [22, [[8, 37], [1, 38]]], [24, [[8, 20], [4, 21]]], [22, [[12, 11], [4, 12]]]],
  14: [[30, [[3, 115], [1, 116]]], [24, [[4, 40], [5, 41]]], [20, [[11, 16], [5, 17]]], [24, [[11, 12], [5, 13]]]],
  15: [[22, [[5, 87], [1, 88]]], [24, [[5, 41], [5, 42]]], [30, [[5, 24], [7, 25]]], [24, [[11, 12], [7, 13]]]],
  16: [[24, [[5, 98], [1, 99]]], [28, [[7, 45], [3, 46]]], [24, [[15, 19], [2, 20]]], [30, [[3, 15], [13, 16]]]],
  17: [[28, [[1, 107], [5, 108]]], [28, [[10, 46], [1, 47]]], [28, [[1, 22], [15, 23]]], [28, [[2, 14], [17, 15]]]],
  18: [[30, [[5, 120], [1, 121]]], [26, [[9, 43], [4, 44]]], [28, [[17, 22], [1, 23]]], [28, [[2, 14], [19, 15]]]],
  19: [[28, [[3, 113], [4, 114]]], [26, [[3, 44], [11, 45]]], [26, [[17, 21], [4, 22]]], [26, [[9, 13], [16, 14]]]],
  20: [[28, [[3, 107], [5, 108]]], [26, [[3, 41], [13, 42]]], [30, [[15, 24], [5, 25]]], [28, [[15, 15], [10, 16]]]],
};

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
    default: return false;
  }
}

export function buildFunctionMask(version) {
  const size = 17 + 4 * version;
  const isFunc = new Uint8Array(size * size);
  const markRect = (r0, c0, h, w) => {
    for (let r = r0; r < r0 + h; r++) {
      if (r < 0 || r >= size) continue;
      for (let c = c0; c < c0 + w; c++) {
        if (c < 0 || c >= size) continue;
        isFunc[r * size + c] = 1;
      }
    }
  };

  // Three 7x7 finder patterns + separators + format info strips
  markRect(0, 0, 9, 9);
  markRect(0, size - 8, 9, 8);
  markRect(size - 8, 0, 8, 9);

  // Timing patterns
  for (let i = 0; i < size; i++) {
    isFunc[6 * size + i] = 1;
    isFunc[i * size + 6] = 1;
  }

  // Alignment patterns
  const centers = ALIGNMENT_PATTERNS[version] || [];
  for (const r of centers) {
    for (const c of centers) {
      if (
        (r === 6 && c === 6) ||
        (r === 6 && c === size - 7) ||
        (r === size - 7 && c === 6)
      ) {
        continue;
      }
      markRect(r - 2, c - 2, 5, 5);
    }
  }

  // Version info blocks (version >= 7)
  if (version >= 7) {
    markRect(0, size - 11, 6, 3);
    markRect(size - 11, 0, 3, 6);
  }
  return isFunc;
}

const ALPHANUM = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:";

function decodeDataBits(dataBytes, version) {
  let bitPos = 0;
  const totalBits = dataBytes.length * 8;
  const readBits = (n) => {
    if (bitPos + n > totalBits) return -1;
    let val = 0;
    for (let i = 0; i < n; i++) {
      const byteIdx = bitPos >> 3;
      const bitIdx = 7 - (bitPos & 7);
      val = (val << 1) | ((dataBytes[byteIdx] >> bitIdx) & 1);
      bitPos++;
    }
    return val;
  };

  const outBytes = [];
  const utf8Decoder = new TextDecoder("utf-8");

  while (bitPos + 4 <= totalBits) {
    const mode = readBits(4);
    if (mode === 0) break; // Terminator

    if (mode === 1) {
      // Numeric
      const countBits = version <= 9 ? 10 : 12;
      let count = readBits(countBits);
      if (count < 0) return null;
      while (count >= 3) {
        const v = readBits(10);
        if (v < 0 || v >= 1000) return null;
        const s = String(v).padStart(3, "0");
        for (let i = 0; i < 3; i++) outBytes.push(s.charCodeAt(i));
        count -= 3;
      }
      if (count === 2) {
        const v = readBits(7);
        if (v < 0 || v >= 100) return null;
        const s = String(v).padStart(2, "0");
        outBytes.push(s.charCodeAt(0), s.charCodeAt(1));
      } else if (count === 1) {
        const v = readBits(4);
        if (v < 0 || v >= 10) return null;
        outBytes.push(48 + v);
      }
    } else if (mode === 2) {
      // Alphanumeric
      const countBits = version <= 9 ? 9 : 11;
      let count = readBits(countBits);
      if (count < 0) return null;
      while (count >= 2) {
        const v = readBits(11);
        if (v < 0) return null;
        const a = Math.floor(v / 45);
        const b = v % 45;
        if (a >= ALPHANUM.length || b >= ALPHANUM.length) return null;
        outBytes.push(ALPHANUM.charCodeAt(a), ALPHANUM.charCodeAt(b));
        count -= 2;
      }
      if (count === 1) {
        const v = readBits(6);
        if (v < 0 || v >= ALPHANUM.length) return null;
        outBytes.push(ALPHANUM.charCodeAt(v));
      }
    } else if (mode === 4) {
      // Byte (UTF-8 / ISO-8859-1)
      const countBits = version <= 9 ? 8 : 16;
      const count = readBits(countBits);
      if (count < 0 || bitPos + count * 8 > totalBits) return null;
      for (let i = 0; i < count; i++) {
        outBytes.push(readBits(8));
      }
    } else if (mode === 7) {
      // ECI header
      const b1 = readBits(8);
      if (b1 < 0) return null;
      if ((b1 & 0x80) !== 0) {
        if ((b1 & 0x40) === 0) {
          if (readBits(8) < 0) return null;
        } else if ((b1 & 0x20) === 0) {
          if (readBits(16) < 0) return null;
        }
      }
    } else {
      return null;
    }
  }

  if (outBytes.length === 0) return null;
  return utf8Decoder.decode(new Uint8Array(outBytes));
}

/**
 * Decode an already-sampled NxN binary module matrix (1 = dark, 0 = light).
 */
export function decodeQrMatrix(matrix, size) {
  const version = (size - 17) / 4;
  if (!Number.isInteger(version) || version < 1 || version > 20) return null;

  const bit = (r, c) => matrix[r * size + c] & 1;

  // Read both copies of the 15-bit format information
  const f1Coords = [
    [8, 0], [8, 1], [8, 2], [8, 3], [8, 4], [8, 5], [8, 7], [8, 8],
    [7, 8], [5, 8], [4, 8], [3, 8], [2, 8], [1, 8], [0, 8],
  ];
  const f2Coords = [
    [size - 1, 8], [size - 2, 8], [size - 3, 8], [size - 4, 8],
    [size - 5, 8], [size - 6, 8], [size - 7, 8],
    [8, size - 8], [8, size - 7], [8, size - 6], [8, size - 5],
    [8, size - 4], [8, size - 3], [8, size - 2], [8, size - 1],
  ];

  let bits1 = 0;
  let bits2 = 0;
  for (let i = 0; i < 15; i++) {
    bits1 = (bits1 << 1) | bit(f1Coords[i][0], f1Coords[i][1]);
    bits2 = (bits2 << 1) | bit(f2Coords[i][0], f2Coords[i][1]);
  }

  const fmt = decodeFormatInfo(bits1, bits2);
  if (!fmt) return null;

  const isFunc = buildFunctionMask(version);
  const rawCodewords = [];
  let curByte = 0;
  let bitCount = 0;
  let upward = true;

  for (let col = size - 1; col > 0; col -= 2) {
    if (col === 6) col--; // Skip vertical timing pattern column
    for (let step = 0; step < size; step++) {
      const r = upward ? size - 1 - step : step;
      for (let dc = 0; dc < 2; dc++) {
        const c = col - dc;
        if (isFunc[r * size + c]) continue;
        let v = bit(r, c);
        if (applyMask(fmt.mask, r, c)) v ^= 1;
        curByte = (curByte << 1) | v;
        bitCount++;
        if (bitCount === 8) {
          rawCodewords.push(curByte);
          curByte = 0;
          bitCount = 0;
        }
      }
    }
    upward = !upward;
  }

  const rsSpec = RS_BLOCKS[version]?.[fmt.ecLevel];
  if (!rsSpec) return null;
  const [ecPerBlock, groups] = rsSpec;

  const blocks = [];
  let maxDataLen = 0;
  for (const [count, dataLen] of groups) {
    for (let i = 0; i < count; i++) {
      blocks.push(new Uint8Array(dataLen + ecPerBlock));
      if (dataLen > maxDataLen) maxDataLen = dataLen;
    }
  }

  const totalExpected = blocks.reduce((acc, b) => acc + b.length, 0);
  if (rawCodewords.length < totalExpected) return null;

  // De-interleave data codewords, then EC codewords
  let idx = 0;
  for (let col = 0; col < maxDataLen; col++) {
    for (const blk of blocks) {
      const dataLen = blk.length - ecPerBlock;
      if (col < dataLen) {
        blk[col] = rawCodewords[idx++];
      }
    }
  }
  for (let col = 0; col < ecPerBlock; col++) {
    for (const blk of blocks) {
      const dataLen = blk.length - ecPerBlock;
      blk[dataLen + col] = rawCodewords[idx++];
    }
  }

  // Reed-Solomon error-correct every block
  const finalData = [];
  for (const blk of blocks) {
    const corrected = rsCorrectBlock(blk, ecPerBlock);
    if (!corrected) return null;
    for (let i = 0; i < corrected.length; i++) finalData.push(corrected[i]);
  }

  return decodeDataBits(new Uint8Array(finalData), version);
}

// --- Image Binarization & Finder Pattern Locator ---
function rgbaToGrayscale(rgba, width, height) {
  const gray = new Uint8Array(width * height);
  for (let i = 0, p = 0; i < gray.length; i++, p += 4) {
    // Handle transparent backgrounds as white (common in SVG/PNG QR codes)
    const a = rgba[p + 3];
    if (a < 128) {
      gray[i] = 255;
    } else {
      gray[i] = (rgba[p] * 77 + rgba[p + 1] * 150 + rgba[p + 2] * 29) >> 8;
    }
  }
  return gray;
}

function computeOtsuThreshold(gray) {
  const hist = new Uint32Array(256);
  for (let i = 0; i < gray.length; i++) hist[gray[i]]++;
  const total = gray.length;
  let sum = 0;
  for (let t = 0; t < 256; t++) sum += t * hist[t];
  let sumB = 0;
  let wB = 0;
  let maxVar = -1;
  let bestT = 128;
  for (let t = 0; t < 256; t++) {
    wB += hist[t];
    if (wB === 0) continue;
    const wF = total - wB;
    if (wF === 0) break;
    sumB += t * hist[t];
    const mB = sumB / wB;
    const mF = (sum - sumB) / wF;
    const diff = mB - mF;
    const between = wB * wF * diff * diff;
    if (between > maxVar) {
      maxVar = between;
      bestT = t;
    }
  }
  return bestT;
}

function binarizeGlobal(gray, threshold, invert = false) {
  const bin = new Uint8Array(gray.length);
  if (invert) {
    for (let i = 0; i < gray.length; i++) bin[i] = gray[i] >= threshold ? 1 : 0;
  } else {
    for (let i = 0; i < gray.length; i++) bin[i] = gray[i] < threshold ? 1 : 0;
  }
  return bin;
}

function binarizeAdaptive(gray, width, height, invert = false) {
  // Fast integral-image local mean threshold (block ~ 1/16th of min dim, clamped 15..61)
  const integral = new Uint32Array((width + 1) * (height + 1));
  const stride = width + 1;
  for (let y = 0; y < height; y++) {
    let rowSum = 0;
    const gOff = y * width;
    const iOff = (y + 1) * stride;
    const pOff = y * stride;
    for (let x = 0; x < width; x++) {
      rowSum += gray[gOff + x];
      integral[iOff + x + 1] = integral[pOff + x + 1] + rowSum;
    }
  }

  const r = Math.max(8, Math.min(32, Math.floor(Math.min(width, height) / 20)));
  const bin = new Uint8Array(width * height);
  for (let y = 0; y < height; y++) {
    const y0 = Math.max(0, y - r);
    const y1 = Math.min(height, y + r + 1);
    for (let x = 0; x < width; x++) {
      const x0 = Math.max(0, x - r);
      const x1 = Math.min(width, x + r + 1);
      const area = (y1 - y0) * (x1 - x0);
      const s =
        integral[y1 * stride + x1] -
        integral[y0 * stride + x1] -
        integral[y1 * stride + x0] +
        integral[y0 * stride + x0];
      const mean = s / area;
      const px = gray[y * width + x];
      bin[y * width + x] = invert ? (px > mean + 8 ? 1 : 0) : (px < mean - 8 ? 1 : 0);
    }
  }
  return bin;
}

function matchesFinderRatio(counts) {
  let total = 0;
  for (let i = 0; i < 5; i++) {
    if (counts[i] === 0) return false;
    total += counts[i];
  }
  if (total < 7) return false;
  const mod = total / 7.0;
  const tol = mod * 0.55;
  return (
    Math.abs(counts[0] - mod) <= tol &&
    Math.abs(counts[1] - mod) <= tol &&
    Math.abs(counts[2] - 3 * mod) <= 3 * tol * 0.65 &&
    Math.abs(counts[3] - mod) <= tol &&
    Math.abs(counts[4] - mod) <= tol
  );
}

function crossCheckAxis(bin, width, height, startX, startY, dx, dy, maxCount) {
  const counts = [0, 0, 0, 0, 0];
  let x = startX;
  let y = startY;

  // Walk backward from center dark module
  while (x >= 0 && y >= 0 && x < width && y < height && bin[y * width + x] === 1) {
    counts[2]++;
    x -= dx;
    y -= dy;
  }
  if (counts[2] === 0) return null;
  while (x >= 0 && y >= 0 && x < width && y < height && bin[y * width + x] === 0 && counts[1] <= maxCount) {
    counts[1]++;
    x -= dx;
    y -= dy;
  }
  if (counts[1] === 0 || counts[1] > maxCount) return null;
  while (x >= 0 && y >= 0 && x < width && y < height && bin[y * width + x] === 1 && counts[0] <= maxCount) {
    counts[0]++;
    x -= dx;
    y -= dy;
  }
  if (counts[0] === 0 || counts[0] > maxCount) return null;

  // Walk forward from center+1
  x = startX + dx;
  y = startY + dy;
  while (x >= 0 && y >= 0 && x < width && y < height && bin[y * width + x] === 1) {
    counts[2]++;
    x += dx;
    y += dy;
  }
  while (x >= 0 && y >= 0 && x < width && y < height && bin[y * width + x] === 0 && counts[3] <= maxCount) {
    counts[3]++;
    x += dx;
    y += dy;
  }
  if (counts[3] === 0 || counts[3] > maxCount) return null;
  while (x >= 0 && y >= 0 && x < width && y < height && bin[y * width + x] === 1 && counts[4] <= maxCount) {
    counts[4]++;
    x += dx;
    y += dy;
  }
  if (counts[4] === 0 || counts[4] > maxCount) return null;

  if (!matchesFinderRatio(counts)) return null;
  const total = counts[0] + counts[1] + counts[2] + counts[3] + counts[4];
  const endCoord = (dx !== 0 ? x : y) - counts[4] - counts[3] - counts[2] / 2.0;
  return { center: endCoord, modSize: total / 7.0 };
}

function findFinderCenters(bin, width, height) {
  const centers = [];
  const stepY = Math.max(1, Math.min(3, Math.floor(height / 300)));

  for (let y = 0; y < height; y += stepY) {
    const counts = [0, 0, 0, 0, 0];
    let state = 0;
    const rowOff = y * width;

    for (let x = 0; x < width; x++) {
      const dark = bin[rowOff + x] === 1;
      if (dark) {
        if ((state & 1) === 1) state++;
        counts[state]++;
      } else {
        if ((state & 1) === 0) {
          if (state === 4) {
            if (matchesFinderRatio(counts)) {
              const total = counts[0] + counts[1] + counts[2] + counts[3] + counts[4];
              const estX = Math.round(x - counts[4] - counts[3] - counts[2] / 2.0);
              const vCheck = crossCheckAxis(bin, width, height, estX, y, 0, 1, counts[2]);
              if (vCheck) {
                const cy = Math.round(vCheck.center);
                const hCheck = crossCheckAxis(bin, width, height, estX, cy, 1, 0, counts[2]);
                if (hCheck) {
                  const modSize = (total / 7.0 + vCheck.modSize + hCheck.modSize) / 3.0;
                  const cx = hCheck.center;
                  const fy = vCheck.center;
                  // Cluster into existing center if nearby
                  let merged = false;
                  for (const c of centers) {
                    if (
                      Math.abs(c.x - cx) <= modSize * 2 &&
                      Math.abs(c.y - fy) <= modSize * 2 &&
                      Math.abs(c.mod - modSize) <= Math.max(1.5, modSize * 0.4)
                    ) {
                      const n = c.count + 1;
                      c.x = (c.x * c.count + cx) / n;
                      c.y = (c.y * c.count + fy) / n;
                      c.mod = (c.mod * c.count + modSize) / n;
                      c.count = n;
                      merged = true;
                      break;
                    }
                  }
                  if (!merged) {
                    centers.push({ x: cx, y: fy, mod: modSize, count: 1 });
                  }
                }
              }
              counts[0] = counts[2];
              counts[1] = counts[3];
              counts[2] = counts[4];
              counts[3] = 1;
              counts[4] = 0;
              state = 3;
            } else {
              counts[0] = counts[2];
              counts[1] = counts[3];
              counts[2] = counts[4];
              counts[3] = 1;
              counts[4] = 0;
              state = 3;
            }
          } else {
            state++;
            counts[state]++;
          }
        } else {
          counts[state]++;
        }
      }
    }
  }

  centers.sort((a, b) => b.count - a.count);
  return centers.slice(0, 24);
}

function sampleQrFromTriple(bin, width, height, tl, tr, bl) {
  const avgMod = (tl.mod + tr.mod + bl.mod) / 3.0;
  const distTop = Math.hypot(tr.x - tl.x, tr.y - tl.y);
  const distLeft = Math.hypot(bl.x - tl.x, bl.y - tl.y);
  const avgDist = (distTop + distLeft) / 2.0;

  // Estimate grid dimension N = round(avgDist / avgMod) + 7, snap to nearest 4k+1
  const rawDim = avgDist / avgMod + 7.0;
  const baseVersion = Math.max(1, Math.min(20, Math.round((rawDim - 17) / 4)));

  // Try baseVersion and +-1 in case module size estimation drifted slightly
  const candidateVersions = [baseVersion];
  if (baseVersion > 1) candidateVersions.push(baseVersion - 1);
  if (baseVersion < 20) candidateVersions.push(baseVersion + 1);

  for (const version of candidateVersions) {
    const dim = 17 + 4 * version;
    const span = dim - 7; // Distance in modules between finder centers (3.5 -> dim-3.5)
    const ux = (tr.x - tl.x) / span;
    const uy = (tr.y - tl.y) / span;
    const vx = (bl.x - tl.x) / span;
    const vy = (bl.y - tl.y) / span;

    // Origin of module (0, 0) center is at TL - 3*u - 3*v
    const ox = tl.x - 3 * ux - 3 * vx;
    const oy = tl.y - 3 * uy - 3 * vy;

    const matrix = new Uint8Array(dim * dim);
    const subOffsets = avgMod >= 4 ? [-0.2, 0, 0.2] : [0];

    for (let r = 0; r < dim; r++) {
      for (let c = 0; c < dim; c++) {
        let darkVotes = 0;
        let totalVotes = 0;
        for (const dr of subOffsets) {
          for (const dc of subOffsets) {
            const px = Math.round(ox + (c + dc) * ux + (r + dr) * vx);
            const py = Math.round(oy + (c + dc) * uy + (r + dr) * vy);
            if (px >= 0 && py >= 0 && px < width && py < height) {
              darkVotes += bin[py * width + px];
              totalVotes++;
            }
          }
        }
        matrix[r * dim + c] = darkVotes * 2 >= totalVotes ? 1 : 0;
      }
    }

    const decoded = decodeQrMatrix(matrix, dim);
    if (decoded) return decoded;
  }
  return null;
}

function tryDecodeBinary(bin, width, height) {
  const centers = findFinderCenters(bin, width, height);
  if (centers.length < 3) return [];

  const results = [];
  const seen = new Set();

  for (let i = 0; i < centers.length; i++) {
    for (let j = i + 1; j < centers.length; j++) {
      for (let k = j + 1; k < centers.length; k++) {
        const pts = [centers[i], centers[j], centers[k]];
        // Ensure compatible module sizes
        const mods = pts.map((p) => p.mod);
        const minM = Math.min(...mods);
        const maxM = Math.max(...mods);
        if (maxM / minM > 1.55) continue;

        // Identify right-angle vertex (TL) via longest opposite side (hypotenuse = TR..BL)
        const d01 = Math.hypot(pts[0].x - pts[1].x, pts[0].y - pts[1].y);
        const d12 = Math.hypot(pts[1].x - pts[2].x, pts[1].y - pts[2].y);
        const d02 = Math.hypot(pts[0].x - pts[2].x, pts[0].y - pts[2].y);

        let tl, pA, pB, side1, side2, hyp;
        if (d12 >= d01 && d12 >= d02) {
          tl = pts[0]; pA = pts[1]; pB = pts[2]; side1 = d01; side2 = d02; hyp = d12;
        } else if (d02 >= d01 && d02 >= d12) {
          tl = pts[1]; pA = pts[0]; pB = pts[2]; side1 = d01; side2 = d12; hyp = d02;
        } else {
          tl = pts[2]; pA = pts[0]; pB = pts[1]; side1 = d02; side2 = d12; hyp = d01;
        }

        if (side1 < minM * 10 || side2 < minM * 10) continue;
        // Must be approximately isosceles right triangle
        if (Math.abs(side1 - side2) / Math.max(side1, side2) > 0.22) continue;
        const expectedHyp = Math.hypot(side1, side2);
        if (Math.abs(hyp - expectedHyp) / expectedHyp > 0.15) continue;

        // Order TR and BL using 2D cross product (in screen coords y-down, (TR-TL) x (BL-TL) > 0)
        const cross = (pA.x - tl.x) * (pB.y - tl.y) - (pA.y - tl.y) * (pB.x - tl.x);
        const tr = cross > 0 ? pA : pB;
        const bl = cross > 0 ? pB : pA;

        const text = sampleQrFromTriple(bin, width, height, tl, tr, bl);
        if (text && !seen.has(text)) {
          seen.add(text);
          results.push(text);
        }
      }
    }
  }
  return results;
}

/**
 * Decode all QR codes found in an RGBA pixel buffer (e.g. Canvas ImageData).
 * Tries Otsu global, adaptive local, and inverted dark-mode passes.
 */
export function decodeQrFromRgba(rgba, width, height) {
  if (!rgba || width < 21 || height < 21) return [];
  const gray = rgbaToGrayscale(rgba, width, height);
  const otsu = computeOtsuThreshold(gray);

  const passes = [
    () => binarizeGlobal(gray, otsu, false),
    () => binarizeAdaptive(gray, width, height, false),
    () => binarizeGlobal(gray, 128, false),
    () => binarizeGlobal(gray, otsu, true),
    () => binarizeAdaptive(gray, width, height, true),
  ];

  const found = [];
  const seen = new Set();
  for (const makeBin of passes) {
    const decoded = tryDecodeBinary(makeBin(), width, height);
    for (const text of decoded) {
      if (!seen.has(text)) {
        seen.add(text);
        found.push(text);
      }
    }
    // Prefer returning immediately once an otpauth:// URI is found
    if (found.some((s) => s.toLowerCase().startsWith("otpauth://totp/"))) {
      break;
    }
  }
  return found;
}

/**
 * Parse an otpauth://totp/<issuer>:<account>?secret=... URI into structured metadata.
 */
export function parseOtpAuthUri(raw) {
  if (typeof raw !== "string") return null;
  const text = raw.trim();
  if (!text.toLowerCase().startsWith("otpauth://totp/")) return null;
  try {
    const rest = text.slice("otpauth://totp/".length);
    const qIdx = rest.indexOf("?");
    if (qIdx < 0) return null;
    const rawLabel = decodeURIComponent(rest.slice(0, qIdx));
    const params = new URLSearchParams(rest.slice(qIdx + 1));
    const secret = (params.get("secret") || "").replace(/[\s-]+/g, "").toUpperCase();
    if (!secret || !/^[A-Z2-7]+=*$/.test(secret)) return null;

    let issuer = (params.get("issuer") || "").trim();
    let account = rawLabel.trim();
    if (rawLabel.includes(":")) {
      const colonIdx = rawLabel.indexOf(":");
      const labelIssuer = rawLabel.slice(0, colonIdx).trim();
      account = rawLabel.slice(colonIdx + 1).trim();
      if (!issuer) issuer = labelIssuer;
    }

    return {
      uri: text,
      secret,
      issuer,
      account,
      digits: parseInt(params.get("digits") || "6", 10) || 6,
      period: parseInt(params.get("period") || "30", 10) || 30,
      algorithm: (params.get("algorithm") || "SHA1").toUpperCase(),
    };
  } catch {
    return null;
  }
}
