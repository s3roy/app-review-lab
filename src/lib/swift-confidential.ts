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

/** Frida script tailored to one bundle id. Best-effort; prints JSON-shaped plaintext at the JSON-decode step. */
function FRIDA_SCRIPT(bid: string): string {
  return String.raw`// reveal-secrets.js — swift-confidential string reveal (best-effort)
// Run: frida -U -f ${bid} -l reveal-secrets.js --no-pause
//
// How it works: every obfuscated literal is JSON-decoded from its deobfuscated bytes the moment the
// app reads it. We watch Foundation's JSON entry points and print short payloads that look like a
// JSON string or array of strings. If your Foundation build decodes elsewhere, switch to the
// CryptoKit fallback at the bottom (uncomment) — the decrypt output is the plaintext for
// encrypt-last pipelines.
'use strict';
const SIZE_MAX = 4096;            // raise if a secret is longer
const JSONish = /^\s*(".*"|\[.*\])\s*$/s;
const seen = new Set();

function report(bytes) {
  try {
    const txt = new TextDecoder().decode(new Uint8Array(bytes));
    if (JSONish.test(txt) && !seen.has(txt)) { seen.add(txt); console.log('[secret]', txt); }
  } catch (e) {}
}

// Scan a pointer that may be the start of a Foundation.Data backing buffer.
function tryData(p) {
  if (!p || p.isNull()) return;
  try {
    const buf = p.readPointer();
    const len = p.add(Process.pointerSize).readU64().toNumber();
    if (len > 0 && len < SIZE_MAX && !buf.isNull()) report(buf.readByteArray(len));
  } catch (e) {}
}

let hooks = 0;
for (const m of Process.enumerateModules()) {
  if (!/Foundation|CoreFoundation|${bid.replace(/[.*+?^<>${}()|[\]\\]/g, '\\$&')}/.test(m.name) && hooks > 0) continue;
  for (const s of Module.enumerateSymbols(m.name)) {
    if (!/JSONDecoder.*decode|JSONScanner|__JSONDecoder.*unwrap/.test(s.name)) continue;
    try {
      Interceptor.attach(s.address, { onEnter(args) { for (let i = 1; i < 6; i++) tryData(args[i]); } });
      hooks++;
    } catch (e) {}
  }
}
console.log('[reveal] hooks:', hooks, '— exercise every screen so each secret is read at least once.');

// —— Fallback: uncomment to print CryptoKit decrypt output directly (encrypt-last pipelines) ——
// for (const m of Process.enumerateModules()) for (const s of Module.enumerateSymbols(m.name)) {
//   if (!/CryptoKit.*(AES|ChaChaPoly).*open|decryptData/.test(s.name)) continue;
//   try { Interceptor.attach(s.address, { onLeave(ret) { tryData(ret); } }); } catch (e) {}
// }
`;
}
