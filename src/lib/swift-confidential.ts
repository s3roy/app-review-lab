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

/**
 * Frida snippet (the reliable route): every secret is JSON-decoded from its deobfuscated bytes, so we
 * intercept Foundation's JSON decode and print short payloads that are a quoted string or array of
 * strings. Runs on a jailbroken device or an iOS Simulator build. For the user's OWN app only.
 */
export const FRIDA_SNIPPET = String.raw`// frida -U -f <your.bundle.id> -l reveal-secrets.js
// Each swift-confidential secret ends as JSON (a "quoted string" or ["array","of","strings"]).
// JSONDecoder.decode(_:from:) receives that plaintext — we print only small JSON-string payloads.
const sym = Process.enumerateSymbols ? null : null;
Process.enumerateModules().forEach(m => {
  Module.enumerateSymbols(m.name).forEach(s => {
    if (!/JSONDecoder.*decode|_JSONDecoder.*unwrap/.test(s.name)) return;
    try {
      Interceptor.attach(s.address, { onEnter(args) {
        // Foundation Data is passed by value; scan a few argument registers for a Data buffer.
        for (let i = 2; i < 6; i++) {
          try {
            const p = args[i];
            if (p.isNull()) continue;
            const len = p.add(Process.pointerSize).readU64 ? Number(p.add(Process.pointerSize).readU64()) : 0;
            if (len > 0 && len < 4096) {
              const bytes = p.readPointer().readByteArray(len);
              const txt = new TextDecoder().decode(new Uint8Array(bytes));
              if (/^\s*(".*"|\[.*\])\s*$/s.test(txt)) console.log('[secret]', txt);
            }
          } catch (e) {}
        }
      }});
    } catch (e) {}
  });
});
console.log('Hooked. Exercise the app so each screen reads its secrets.');`;

/**
 * LLDB alternative: break where the deobfuscated Data is JSON-decoded and print it as a string.
 * Build the app from source (or use a debuggable build) so the symbol resolves.
 */
export const LLDB_SNIPPET = String.raw`# lldb, attached to your own debug build:
# Each secret is JSON-decoded right after deobfuscation. Break on the decoder and print the input.
(lldb) rbreak -l swift 'JSONDecoder.*decode'
(lldb) breakpoint command add
> # 'from:' Data is the plaintext JSON of one secret
> po String(data: from, encoding: .utf8) as Any
> continue
> DONE
(lldb) continue
# Walk every screen; each printed "..." / ["..."] is a revealed secret.`;
