/**
 * Tells when static checks can't be trusted: the main binary is FairPlay-encrypted
 * (an App Store download) or obfuscated (renamed symbols, encrypted strings).
 * An obfuscated build should not quietly score well — every string-based check is blind on it.
 */

import { analyzeSwiftConfidential, swiftConfidentialReason, type SwiftConfidential } from './swift-confidential';

export type Obfuscation = {
  /** FairPlay: LC_ENCRYPTION_INFO cryptid = 1 — code/strings are ciphertext until decrypted on device. */
  encrypted: boolean;
  /** Bytes in printable runs (≥ 6 chars) / file size. */
  stringDensity: number;
  identifiersSampled: number;
  /** Share of identifier-like strings that do not look like words. */
  randomIdentifierRatio: number;
  /** lIlIlI / O0O0O0-style names used by homoglyph obfuscators. */
  homoglyphIdentifiers: number;
  /** Commercial / open-source protectors named in the binary. */
  obfuscators: string[];
  /** String-decryption routines inserted by obfuscating compilers. */
  decryptStubs: string[];
  verdict: 'none' | 'possible' | 'likely' | 'encrypted';
  reasons: string[];
  /** Present when the swift-confidential library is detected — selected literals hidden, not the whole binary. */
  swiftConfidential?: SwiftConfidential;
};

const PROTECTORS: [RegExp, string][] = [
  [/ixguard|guardsquare/i, 'iXGuard (Guardsquare)'],
  [/arxan|digital\.ai/i, 'Arxan / Digital.ai'],
  [/promon/i, 'Promon SHIELD'],
  [/hikari/i, 'Hikari (obfuscating LLVM)'],
  [/obfuscator-llvm|ollvm/i, 'Obfuscator-LLVM'],
  [/appdome/i, 'Appdome'],
  [/zimperium|zshield/i, 'Zimperium zShield'],
  [/verimatrix|inside[-_ ]?secure/i, 'Verimatrix'],
  [/liapp/i, 'LIAPP'],
  [/jscrambler/i, 'Jscrambler'],
  [/swiftshield/i, 'SwiftShield'],
  [/dexprotector/i, 'DexProtector'],
];

const STUBS = ['datadiv_decode', '.datadiv', 'decrypt_string', 'decryptString', 'StringDecrypt', 'xor_decrypt', 'deobfuscate', 'obf_str', 'OBFUSCATED_STRING'];

const LC_ENCRYPTION_INFO = 0x21;
const LC_ENCRYPTION_INFO_64 = 0x2c;

/** Read cryptid from the (first slice of a fat) Mach-O. */
export function fairPlayEncrypted(buf: Buffer): boolean {
  if (buf.length < 32) return false;
  let base = 0;
  const fat = buf.readUInt32BE(0);
  if (fat === 0xcafebabe || fat === 0xcafebabf) {
    const n = buf.readUInt32BE(4);
    if (n < 1 || n > 16) return false;
    base = fat === 0xcafebabe ? buf.readUInt32BE(8 + 8) : Number(buf.readBigUInt64BE(8 + 8));
  }
  if (base + 32 > buf.length) return false;
  const magic = buf.readUInt32LE(base);
  const is64 = magic === 0xfeedfacf;
  if (!is64 && magic !== 0xfeedface) return false;
  const ncmds = buf.readUInt32LE(base + 16);
  let p = base + (is64 ? 32 : 28);
  for (let i = 0; i < ncmds && i < 512 && p + 20 <= buf.length; i++) {
    const cmd = buf.readUInt32LE(p);
    const size = buf.readUInt32LE(p + 4);
    if ((cmd === LC_ENCRYPTION_INFO_64 || cmd === LC_ENCRYPTION_INFO) && buf.readUInt32LE(p + 16) !== 0) return true;
    if (size < 8) break;
    p += size;
  }
  return false;
}

/** Mangled / runtime names that legitimately look random. */
const MANGLED = /^_?(\$s|\$S|_T0|_\$s|OBJC_|_Z|__Z|block_|globalinit|objc_|swift_|__swift|got\.|l_|ltmp|lCPI|LCPI)/;

function wordLike(id: string): boolean {
  const parts = id
    .replace(/^[_$]+/, '')
    .replace(/([a-z])([A-Z])/g, '$1 $2')
    .replace(/([A-Z]+)([A-Z][a-z])/g, '$1 $2')
    .split(/[\s_\d]+/)
    .filter((x) => x.length >= 2);
  if (!parts.length) return false;
  const ok = parts.filter((w) => {
    const l = w.toLowerCase();
    if (/^[A-Z]{2,5}$/.test(w)) return true; // acronyms: URL, HTTP, UI, NS
    const vowels = (l.match(/[aeiouy]/g) ?? []).length;
    return vowels > 0 && vowels / l.length >= 0.2 && !/[bcdfghjklmnpqrstvwxz]{5,}/.test(l);
  });
  return ok.length / parts.length >= 0.6;
}

export function analyzeObfuscation(buf: Buffer): Obfuscation {
  const reasons: string[] = [];
  const encrypted = fairPlayEncrypted(buf);

  // One pass: printable-run density + identifier sample
  let printable = 0;
  let run = -1;
  let sampled = 0;
  let random = 0;
  let homoglyph = 0;
  const seenHomoglyph = new Set<string>();
  const SAMPLE_EVERY = Math.max(1, Math.floor(buf.length / (64 * 1024 * 1024))); // keep ~constant work on huge binaries
  let runIndex = 0;
  for (let i = 0; i <= buf.length; i++) {
    const c = i < buf.length ? buf[i]! : 0;
    if (c >= 0x20 && c <= 0x7e) {
      if (run < 0) run = i;
      continue;
    }
    if (run >= 0) {
      const len = i - run;
      if (len >= 6) {
        printable += len;
        if (len <= 48 && runIndex++ % SAMPLE_EVERY === 0) {
          const s = buf.toString('latin1', run, i);
          if (/^[A-Za-z_$][A-Za-z0-9_$]{5,47}$/.test(s) && !MANGLED.test(s)) {
            sampled++;
            if (/(?=[Il1]*l)(?=[Il1]*I)[Il1]{6,}|(?=[O0]*O)(?=[O0]*0)[O0]{6,}/.test(s)) {
              if (!seenHomoglyph.has(s)) {
                seenHomoglyph.add(s);
                homoglyph++;
              }
              random++;
            } else if (!wordLike(s)) random++;
          }
        }
      }
      run = -1;
    }
  }
  const stringDensity = buf.length ? printable / buf.length : 0;
  const randomIdentifierRatio = sampled ? random / sampled : 0;

  const obfuscators = PROTECTORS.filter(([re]) => re.test(probe(buf, re))).map(([, n]) => n);
  // swift-confidential (ConfidentialCore) hides only the literals a developer marks — usually keys / URLs.
  // Its "deobfuscate" functions are not a sign that every string is encrypted.
  const swiftConfidential = analyzeSwiftConfidential(buf);
  const decryptStubs = STUBS.filter((s) => buf.indexOf(s, 0, 'latin1') !== -1).filter((s) => !(swiftConfidential && s === 'deobfuscate'));

  let verdict: Obfuscation['verdict'] = 'none';
  if (encrypted) {
    verdict = 'encrypted';
    reasons.push('Main binary is FairPlay-encrypted (cryptid = 1) — this is an App Store download, so code and strings are ciphertext.');
  } else {
    if (obfuscators.length) reasons.push(`Protector named in binary: ${obfuscators.join(', ')}.`);
    if (swiftConfidential) reasons.push(swiftConfidentialReason(swiftConfidential));
    if (decryptStubs.length) reasons.push(`String-decryption routine(s): ${decryptStubs.join(', ')}.`);
    if (homoglyph >= 20) reasons.push(`${homoglyph} look-alike identifiers (lIlIlI / O0O0O0) — homoglyph renaming.`);
    const strong = obfuscators.length > 0 || decryptStubs.length > 0 || homoglyph >= 20;
    const sparse = buf.length > 5 * 1024 * 1024 && stringDensity < 0.02;
    const randomish = sampled >= 500 && randomIdentifierRatio > 0.45;
    if (sparse) reasons.push(`Very few readable strings for a ${(buf.length / 1024 ** 2).toFixed(0)} MB binary (${(stringDensity * 100).toFixed(1)} % of bytes) — strings may be encrypted.`);
    if (randomish) reasons.push(`${Math.round(randomIdentifierRatio * 100)} % of ${sampled} sampled identifiers look random — symbols may be renamed.`);
    verdict = strong || (sparse && randomish) ? 'likely' : sparse || randomish || swiftConfidential ? 'possible' : 'none';
  }

  return { encrypted, stringDensity, identifiersSampled: sampled, randomIdentifierRatio, homoglyphIdentifiers: homoglyph, obfuscators, decryptStubs, verdict, reasons, swiftConfidential };
}

/** Cheap pre-check: only build a string when the protector's first letters exist. */
function probe(buf: Buffer, re: RegExp): string {
  const key = re.source.replace(/[^a-z]/gi, '').slice(0, 4);
  for (const k of [key.toLowerCase(), key[0]!.toUpperCase() + key.slice(1).toLowerCase(), key.toUpperCase()]) {
    const i = buf.indexOf(k, 0, 'latin1');
    if (i !== -1) return buf.toString('latin1', Math.max(0, i - 4), Math.min(buf.length, i + 40));
  }
  return '';
}
