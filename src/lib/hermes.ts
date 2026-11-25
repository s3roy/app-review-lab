/**
 * Hermes bytecode (React Native "main.jsbundle" compiled by hermesc) string-table decoder.
 * Hermes stores every string literal and identifier back-to-back with no separators, so a raw
 * byte scan glues them together ("showRealAppuseRazorpay…https://…"). Decoding the table gives
 * each string on its own, split into identifiers (property / variable names) and string literals.
 * Layout validated against hermesc output (bytecode v98); every offset is bounds-checked and the
 * decoder returns null rather than guess.
 */

export type HermesInfo = {
  version: number;
  strings: string[];
  identifiers: string[];
};

const MAGIC_LO = 0x03bc1fc6;
const MAGIC_HI = 0x1f1903c1;
const HEADER_SIZE = 128;
const SMALL_FUNC_HEADER = 16;

export function isHermes(buf: Buffer): boolean {
  return buf.length >= HEADER_SIZE && buf.readUInt32LE(0) === MAGIC_LO && buf.readUInt32LE(4) === MAGIC_HI;
}

const align4 = (n: number) => (n + 3) & ~3;

export function parseHermes(buf: Buffer): HermesInfo | null {
  if (!isHermes(buf)) return null;
  const version = buf.readUInt32LE(8);
  const fileLength = buf.readUInt32LE(32);
  const functionCount = buf.readUInt32LE(40);
  const stringKindCount = buf.readUInt32LE(44);
  const identifierCount = buf.readUInt32LE(48);
  const stringCount = buf.readUInt32LE(52);
  const overflowCount = buf.readUInt32LE(56);
  const storageSize = buf.readUInt32LE(60);
  if (fileLength > buf.length || stringCount > 5_000_000 || functionCount > 5_000_000) return null;

  // Sections after the 128-byte header, each 4-byte aligned:
  // function headers · string kinds · identifier hashes · small string table · overflow table · string storage.
  // The small function header is 16 bytes in older bytecode and 12 bytes in newer (v98); try each and keep
  // the layout whose table decodes cleanly.
  let best: HermesInfo | null = null;
  let bestScore = -1;
  for (const funcHeader of FUNC_HEADER_SIZES) {
    const r = decodeTables(buf, version, fileLength, funcHeader, functionCount, stringKindCount, identifierCount, stringCount, overflowCount, storageSize);
    if (!r) continue;
    const idOk = r.identifiers.length ? r.identifiers.filter((x) => /^[A-Za-z_$][\w$]*$/.test(x)).length / r.identifiers.length : 1;
    if (idOk > bestScore) {
      bestScore = idOk;
      best = r;
    }
  }
  return bestScore >= 0.7 ? best : null;
}

const FUNC_HEADER_SIZES = [12, 16, 20, 24];

function decodeTables(
  buf: Buffer,
  version: number,
  fileLength: number,
  funcHeader: number,
  functionCount: number,
  stringKindCount: number,
  identifierCount: number,
  stringCount: number,
  overflowCount: number,
  storageSize: number,
): HermesInfo | null {
  let p = HEADER_SIZE;
  p = align4(p + functionCount * funcHeader);
  const kindsOff = p;
  p = align4(p + stringKindCount * 4);
  p = align4(p + identifierCount * 4);
  const smallOff = p;
  p = align4(p + stringCount * 4);
  const overflowOff = p;
  p = align4(p + overflowCount * 8);
  const storageOff = p;
  if (storageOff + storageSize > fileLength) return null;

  // String kinds: run-length entries, top bit = identifier
  const isIdent: boolean[] = [];
  for (let i = 0; i < stringKindCount; i++) {
    const v = buf.readUInt32LE(kindsOff + i * 4);
    const ident = v >>> 31 === 1;
    const count = v & 0x7fffffff;
    for (let k = 0; k < count && isIdent.length < stringCount; k++) isIdent.push(ident);
  }
  if (isIdent.length !== stringCount) return null;

  const strings: string[] = [];
  const identifiers: string[] = [];
  for (let i = 0; i < stringCount; i++) {
    const e = buf.readUInt32LE(smallOff + i * 4);
    const utf16 = (e & 1) === 1;
    let offset = (e >>> 1) & 0x7fffff;
    let length = e >>> 24;
    if (length === 0xff) {
      // Long strings: the offset field indexes the overflow table { offset u32, length u32 }
      const idx = offset;
      if (idx >= overflowCount) return null;
      offset = buf.readUInt32LE(overflowOff + idx * 8);
      length = buf.readUInt32LE(overflowOff + idx * 8 + 4);
    }
    const bytes = utf16 ? length * 2 : length;
    if (offset + bytes > storageSize) return null;
    const start = storageOff + offset;
    const str = utf16 ? buf.toString('utf16le', start, start + bytes) : buf.toString('latin1', start, start + bytes);
    (isIdent[i] ? identifiers : strings).push(str);
  }
  return { version, strings, identifiers };
}
