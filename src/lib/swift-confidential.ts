/**
 * swift-confidential (github.com/securevale/swift-confidential) hides selected string literals.
 * It is NOT whole-binary obfuscation: each marked literal becomes an `Obfuscation.Secret`
 * (a `[UInt8]` blob + a UInt64 nonce) plus a compiled "deobfuscate" closure that, at access time,
 * reverses one or more techniques — DataShuffler (de-shuffle), DataCrypter (AES-GCM / ChaChaPoly
 * decrypt) and/or DataCompressor (zlib / lzfse / lz4 / lzma) — then JSON-decodes the result into a
 * String or [String].
 *
 * Static recovery is unreliable: the per-secret step order and algorithm are compiled as code, the
 * enclosing enum / property names are stripped, and the blobs are materialised by code rather than
 * stored as one tagged record. The dependable route is to read each value the moment the app itself
 * deobfuscates it — which is what the runtime snippets below do. Because every secret is JSON-decoded
 * at the end, one hook on the deobfuscated bytes reveals all of them.
 */
export type SwiftConfidential = {
  present: boolean;
  /** Techniques whose implementation is linked into this binary. */
  techniques: ('randomization' | 'encryption' | 'compression')[];
  /** Symmetric-encryption algorithms the DataCrypter switch can use (all are linked together). */
  cryptoAlgorithms: string[];
  /** Compression algorithms referenced. */
  compressionAlgorithms: string[];
  /** Best-effort count of distinct de-obfuscation pipelines compiled in (≈ number of secret groups). */
  pipelineHint: number;
};

const has = (buf: Buffer, s: string) => buf.indexOf(s, 0, 'latin1') !== -1;
const count = (buf: Buffer, s: string) => {
  let n = 0;
  for (let i = buf.indexOf(s, 0, 'latin1'); i !== -1 && n < 1000; i = buf.indexOf(s, i + s.length, 'latin1')) n++;
  return n;
};

export function analyzeSwiftConfidential(buf: Buffer): SwiftConfidential | undefined {
  // Identity: the core protocol + at least one technique type must be present.
  const core = has(buf, 'ConfidentialCore') && has(buf, 'DeobfuscationStep');
  const techniques: SwiftConfidential['techniques'] = [];
  if (has(buf, 'DataShuffler')) techniques.push('randomization');
  if (has(buf, 'DataCrypter')) techniques.push('encryption');
  if (has(buf, 'DataCompressor')) techniques.push('compression');
  if (!core || !techniques.length) return undefined;

  const cryptoAlgorithms = ['aes128GCM', 'aes192GCM', 'aes256GCM', 'chaChaPoly'].filter((a) => has(buf, a));
  const compressionAlgorithms = ['zlib', 'lzfse', 'lz4', 'lzma'].filter((a) => has(buf, a));
  // Each secret group compiles its own `deobfuscate(_:nonce:)` trampoline; counting them approximates
  // how many obfuscated literal groups exist (noisy — the library's own symbol appears too).
  const pipelineHint = Math.max(0, count(buf, 'deobfuscate') - 4);

  return { present: true, techniques, cryptoAlgorithms, compressionAlgorithms, pipelineHint };
}

/** A line describing what was found, for the obfuscation check's reasons. */
export function swiftConfidentialReason(sc: SwiftConfidential): string {
  const tnames: Record<string, string> = { randomization: 'byte-shuffle', encryption: 'AES/ChaCha encrypt', compression: 'compress' };
  const steps = sc.techniques.map((t) => tnames[t]).join(' + ');
  return (
    `swift-confidential hides selected string literals (keys / hosts / URLs). Techniques linked: ${steps}` +
    `${sc.cryptoAlgorithms.length ? ` · ciphers ${sc.cryptoAlgorithms.join(', ')}` : ''}. ` +
    'The other strings are plain text so string checks still work, but these hidden values are not seen. ' +
    'Reveal them on your own build with the runtime snippet in this report — no value needs to leave the device.'
  );
}

export type RevealStep = { cmd?: string; text: string };
export type RevealMethod = {
  id: 'lldb' | 'frida';
  title: string;
  best: boolean;
  when: string;
  needs: string[];
  steps: RevealStep[];
  /** A file the UI offers to download (Frida script). */
  file?: { name: string; body: string };
};

/**
 * Two ways to read the hidden values, built for this specific build (bundle id filled in).
 * The app itself holds the key, so we let the app do the decoding and read the result.
 */
export function revealGuide(bundleId?: string): RevealMethod[] {
  const bid = bundleId && /^[\w.-]+$/.test(bundleId) ? bundleId : 'YOUR.BUNDLE.ID';

  // Reliable path — your own app: the $-projection runs the app's own deobfuscation and returns the plain value.
  const lldb: RevealMethod = {
    id: 'lldb',
    title: 'With Xcode / LLDB — your own app',
    best: true,
    when: 'You built the app (you have the source). Works on the Simulator — no jailbreak, no device.',
    needs: ['Xcode', 'the app project'],
    steps: [
      { text: 'Run the app from Xcode (▶). Any scheme, Simulator is fine.' },
      { text: 'When it is running, click Pause (⏸) in the debug bar to drop into LLDB.' },
      {
        text: 'Print each obfuscated value by its projection name — the $ accessor runs the app\'s own decoder. Replace the enum and property with the ones from your #Obfuscate block:',
        cmd: 'po YourObfuscatedLiterals.$apiKey',
      },
      {
        text: 'To list them all at once, print the whole enum\'s projections, or set a one-line breakpoint that dumps every secret as it is first read:',
        cmd: "expr -l swift -- import Foundation\npo [YourObfuscatedLiterals.$apiKey, YourObfuscatedLiterals.$baseURL]",
      },
      { text: 'Each printed "…" or ["…","…"] is a revealed literal. Confirm none is a stray payment URL or live key you did not mean to ship.' },
    ],
  };

  // No-source path — an installed build on a jailbroken device, using Frida. Best-effort.
  const frida: RevealMethod = {
    id: 'frida',
    title: 'With Frida — installed app, no source',
    best: false,
    when: 'You only have the installed .ipa on a jailbroken device (or a Frida-gadget build). Best-effort — tune the hook to your Foundation version.',
    needs: ['a jailbroken device', 'frida-tools on your Mac', 'Frida server running on the device'],
    steps: [
      { text: 'Save the script (button below) as reveal-secrets.js.' },
      { text: 'Launch the app under Frida with the script loaded:', cmd: `frida -U -f ${bid} -l reveal-secrets.js --no-pause` },
      { text: 'Walk through the app. Each screen prints its secrets as it reads them, tagged [secret].' },
      { text: 'If nothing prints, widen SIZE_MAX in the script or switch the hook to CryptoKit AES.GCM.open (noted at the top of the file).' },
    ],
    file: { name: 'reveal-secrets.js', body: FRIDA_SCRIPT(bid) },
  };

  return [lldb, frida];
}

/**
 * Frida script tailored to one bundle id. Kept in sync with frida/reveal-secrets.js (the standalone kit).
 * Best-effort: runs three hook strategies and prints only JSON the library actually produces (no false
 * positives), but may need per-iOS tuning. See frida/README.md.
 */
function FRIDA_SCRIPT(bid: string): string {
  return String.raw`'use strict';
// reveal-secrets.js — dump swift-confidential string literals at runtime (best-effort).
//   frida -U -f ${bid} -l reveal-secrets.js --no-pause
//   # already running:   frida -U -n <AppName> -l reveal-secrets.js
// The key, nonce and step order live in the app, so we watch it decode and print the plaintext. Three
// strategies run at once; whichever your iOS build routes through prints the value. If nothing prints,
// raise SIZE_MAX, then see the TUNING notes at the bottom. Test only an app you are authorised to.

const SIZE_MAX = 8192;
const seen = new Set();

function looksSecret(txt) {
  if (!txt || txt.length < 2 || txt.length > SIZE_MAX) return false;
  const t = txt.trim();
  if (!((t[0] === '"' && t[t.length - 1] === '"') || (t[0] === '[' && t[t.length - 1] === ']'))) return false;
  try { const v = JSON.parse(t); return typeof v === 'string' || (Array.isArray(v) && v.length > 0 && v.every((x) => typeof x === 'string')); }
  catch (_) { return false; }
}
function emit(tag, bytes) {
  if (!bytes) return;
  let txt; try { txt = new TextDecoder('utf-8', { fatal: false }).decode(new Uint8Array(bytes)); } catch (_) { return; }
  if (!looksSecret(txt) || seen.has(txt)) return;
  seen.add(txt); console.log('[secret ' + tag + '] ' + txt.trim());
}
function readMaybeData(p) {
  if (!p || p.isNull()) return [];
  const out = []; const P = Process.pointerSize;
  const tryBuf = (bufPtr, len) => { try { if (bufPtr.isNull()) return; const n = len.toNumber ? len.toNumber() : Number(len); if (n > 0 && n < SIZE_MAX) out.push(bufPtr.readByteArray(n)); } catch (_) {} };
  try { tryBuf(p.readPointer(), p.add(P).readU64()); } catch (_) {}
  try { const s = p.readPointer(); tryBuf(s.add(P).readPointer(), s.add(2 * P).readU64()); } catch (_) {}
  try { tryBuf(p.add(P).readPointer(), p.readU64()); } catch (_) {}
  return out;
}
let hooks = 0;
function attach(addr, onEnter, onLeave) { try { Interceptor.attach(addr, { onEnter, onLeave }); hooks++; return true; } catch (_) { return false; } }

for (const m of Process.enumerateModules()) {
  const sys = /Foundation|CoreFoundation|CryptoKit|libswift/.test(m.name);
  let symbols; try { symbols = Module.enumerateSymbols(m.name); } catch (_) { continue; }
  for (const s of symbols) {
    const name = s.name;
    // Strategy 1 — JSONDecoder sees the plaintext JSON of every secret.
    if (/JSONDecoder.*decode|JSONScanner|_JSONDecoder.*unwrap/.test(name)) {
      attach(s.address, function (args) { for (let i = 1; i < 8; i++) for (const b of readMaybeData(args[i])) emit('json', b); });
      continue;
    }
    // Strategy 2 — CryptoKit decrypt output (plaintext for encrypt-last pipelines).
    if (sys && /(AES\.GCM|ChaChaPoly).*open|decryptData/.test(name)) {
      attach(s.address, function () {}, function (ret) {
        for (const r of [ret, this.context.x0, this.context.x1, this.context.x8]) for (const b of readMaybeData(r)) emit('crypto', b);
      });
      continue;
    }
  }
}
console.log('[reveal] attached ' + hooks + ' hook(s). Walk every screen so each secret is read at least once.');

// TUNING — nothing printed? Raise SIZE_MAX; confirm 'frida-ps -U | grep <app>'; dump decode symbols with
//   frida -U -n <App> -e 'Process.enumerateModules().forEach(m=>{try{Module.enumerateSymbols(m.name).forEach(s=>{if(/[Dd]ecode|JSON/.test(s.name))console.log(m.name,s.name)})}catch(e){}})'
// and add the symbol to Strategy 1. Most exact route: frida-swift-bridge (call the $-projection accessors).
`;
}
