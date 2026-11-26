'use strict';
/*
 * reveal-secrets.js — dump swift-confidential string literals at runtime.
 *
 *   frida -U -f <bundle.id> -l reveal-secrets.js --no-pause
 *   # already running:   frida -U -n <AppName> -l reveal-secrets.js
 *
 * Why this works: swift-confidential stores each literal obfuscated (shuffle / AES-GCM / compress) and
 * decodes it the moment the app reads it, ending with JSONDecoder.decode(String|[String], from: Data).
 * The key, nonce and step order all live in the app, so instead of cracking the file we watch the app
 * decode and print the plaintext. Three strategies run at once — whichever your iOS build routes through
 * prints the value. Run only against an app you are authorised to test.
 *
 * If nothing prints: raise SIZE_MAX, then read the TUNING notes at the bottom.
 */

const SIZE_MAX = 8192; // longest secret payload to print
const seen = new Set();

// A deobfuscated secret is JSON: a quoted string or an array of strings.
function looksSecret(txt) {
  if (!txt || txt.length < 2 || txt.length > SIZE_MAX) return false;
  const t = txt.trim();
  if (!((t[0] === '"' && t[t.length - 1] === '"') || (t[0] === '[' && t[t.length - 1] === ']'))) return false;
  try {
    const v = JSON.parse(t);
    return typeof v === 'string' || (Array.isArray(v) && v.length > 0 && v.every((x) => typeof x === 'string'));
  } catch (_) {
    return false;
  }
}

function emit(tag, bytes) {
  if (!bytes) return;
  let txt;
  try {
    txt = new TextDecoder('utf-8', { fatal: false }).decode(new Uint8Array(bytes));
  } catch (_) {
    return;
  }
  if (!looksSecret(txt) || seen.has(txt)) return;
  seen.add(txt);
  console.log('[secret ' + tag + '] ' + txt.trim());
}

// Read raw bytes from a pointer that may be (a) a {ptr,len} buffer, or (b) a Foundation.Data value whose
// backing store is {... , bytesPtr, length}. Tolerant: tries a few shapes, never throws.
function readMaybeData(p) {
  if (!p || p.isNull()) return null;
  const out = [];
  const tryBuf = (bufPtr, len) => {
    try {
      if (bufPtr.isNull()) return;
      const n = len.toNumber ? len.toNumber() : Number(len);
      if (n > 0 && n < SIZE_MAX) out.push(bufPtr.readByteArray(n));
    } catch (_) {}
  };
  const P = Process.pointerSize;
  try { tryBuf(p.readPointer(), p.add(P).readU64()); } catch (_) {}               // {ptr,len} at p
  try { const s = p.readPointer(); tryBuf(s.add(P).readPointer(), s.add(2 * P).readU64()); } catch (_) {} // Data -> __DataStorage{refcount, bytes, length}
  try { tryBuf(p.add(P).readPointer(), p.readU64()); } catch (_) {}               // {len,ptr}
  return out;
}

let hooks = 0;
function attach(addr, onEnter, onLeave) {
  try { Interceptor.attach(addr, { onEnter, onLeave }); hooks++; return true; } catch (_) { return false; }
}

for (const m of Process.enumerateModules()) {
  // Keep the scan cheap: app binary + the Foundation / CryptoKit system libs only.
  const sys = /Foundation|CoreFoundation|CryptoKit|libswift/.test(m.name);
  let symbols;
  try { symbols = Module.enumerateSymbols(m.name); } catch (_) { continue; }

  for (const s of symbols) {
    const name = s.name;

    // Strategy 1 — JSONDecoder sees the plaintext JSON of EVERY secret (most universal).
    if (/JSONDecoder.*decode|JSONScanner|_JSONDecoder.*unwrap/.test(name)) {
      attach(s.address, function (args) {
        for (let i = 1; i < 8; i++) for (const b of readMaybeData(args[i])) emit('json', b);
      });
      continue;
    }

    // Strategy 2 — CryptoKit decrypt output (plaintext for encrypt-last pipelines).
    if (sys && /(AES\.GCM|ChaChaPoly).*open|decryptData/.test(name)) {
      attach(
        s.address,
        function (args) { this._sp = this.context.sp; },
        function (ret) {
          // Swift returns a 16-byte Data in x0:x1; also probe the indirect-result pointer (x8).
          for (const r of [ret, this.context.x0, this.context.x1, this.context.x8]) for (const b of readMaybeData(r)) emit('crypto', b);
        },
      );
      continue;
    }
  }
}

console.log('[reveal] attached ' + hooks + ' hook(s). Walk every screen so each secret is read at least once.');

/* —— TUNING ————————————————————————————————————————————————————————————————
 * Nothing printed?
 *  1) Confirm Frida is in: `frida-ps -U | grep -i <app>`.
 *  2) Raise SIZE_MAX (top of file) if a secret is long (e.g. a certificate).
 *  3) Your Foundation may decode via a different symbol. List what is there:
 *       frida -U -n <App> -e 'Process.enumerateModules().forEach(m=>{try{Module.enumerateSymbols(m.name).forEach(s=>{if(/[Dd]ecode|JSON/.test(s.name))console.log(m.name,s.name)})}catch(e){}})'
 *     then add the symbol to Strategy 1's regex.
 *  4) Advanced: frida-swift-bridge (https://github.com/frida/frida-swift-bridge) can enumerate Swift
 *     types and call the generated `$`-projection accessors directly — the most exact route when the
 *     hooks above miss. See the kit README.
 * ———————————————————————————————————————————————————————————————————————— */
