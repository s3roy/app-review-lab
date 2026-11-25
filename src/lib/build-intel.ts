/**
 * Extra build intelligence, all from the archive itself:
 *  - reviewer / region gating (IP-geolocation services, hard-coded time zones, Apple IP ranges, VPN / TestFlight checks)
 *  - backend endpoint map (API paths the app calls, tagged payment / games / calls / config…)
 *  - asset catalogue names (Assets.car renditions + bundled Lottie / images): payment-app logos, top-up art, other brands
 *  - app extensions (PlugIns/*.appex): type, bundle id, version, privacy manifest
 *  - on-screen text scripts (Hindi, Bengali, Tamil…) hidden in code, with payment wording
 */
import { splitIdentifier } from './config-schema';
import type { BinaryFindings } from './types';

type Strength = 'strong' | 'medium' | 'weak';
export type GateSignal = { kind: 'geo-ip' | 'timezone' | 'apple-ip' | 'vpn' | 'testflight' | 'jailbreak' | 'field'; value: string; why: string; strength: Strength; files: string[] };
export type Endpoint = { path: string; tags: string[]; files: string[] };

// ——— Reviewer / region gating ———

const GEO_SERVICES: [RegExp, string, Strength][] = [
  [/\b(ipinfo\.io|ip-api\.com|ipapi\.co|ipapi\.com|ipapi\.is|ipgeolocation\.io|freegeoip\.(?:app|live|net)|geoplugin\.net|ipwho\.is|ipwhois\.(?:app|io)|ipdata\.co|api\.country\.is|ipregistry\.co|ip2location\.io|extreme-ip-lookup\.com|db-ip\.com|geolocation-db\.com|get\.geojs\.io|bigdatacloud\.net|ipstack\.com|ipgeolocationapi\.com|iplocate\.io|ipbase\.com|ip\.nf|keycdn\.com\/tools\/geo|geoip\.[a-z0-9-]+\.[a-z]{2,})\b/gi, 'IP-geolocation service — tells the app which country the user (or reviewer) is in', 'strong'],
  [/cdn-cgi\/trace\b/g, 'Cloudflare trace endpoint — returns the caller\'s country ("loc=")', 'strong'],
  [/\b(api\.ipify\.org|api64\.ipify\.org|ifconfig\.me|icanhazip\.com|checkip\.amazonaws\.com|api\.myip\.com|ident\.me)\b/gi, 'public-IP lookup — the IP is usually sent to the server to decide what to show', 'medium'],
];
const TZ = /\b(Asia\/(?:Kolkata|Calcutta|Dhaka|Karachi|Jakarta|Manila|Shanghai|Ho_Chi_Minh|Riyadh|Dubai|Kathmandu|Colombo)|America\/(?:Los_Angeles|New_York|Chicago|Denver)|US\/Pacific)\b/g;
const APPLE_IP = /\b(17\.0\.0\.0\/8|17\.\d{1,3}\.\d{1,3}\.\d{1,3}\/\d{1,2}|AS714|ASN ?714|Cupertino)\b/g;
const JAILBREAK = /(\/Applications\/Cydia\.app|\/private\/var\/lib\/apt|cydia:\/\/|\/Library\/MobileSubstrate|\/usr\/sbin\/sshd|\/bin\/bash|Sileo\.app|\/var\/jb\b)/g;
/** Swift fields of the app's own types that only exist to treat reviewers / regions differently. */
const GATE_FIELD = /^_?(is|in|has)?(Reviewer|ReviewMode|ReviewBuild|ReviewDevice|ReviewUser|AppleReview|AppStoreReview|Testflight|TestFlight|SandboxUser|SandboxReceipt|Vpn|VPN|VpnConnected|Proxy|UsingProxy|Jailbroken|Jailbreak|FromIndia|Indian|India|IndianUser|AllowedCountry|BlockedCountry|RestrictedCountry|RestrictedRegion|Us|USUser|UsUser|UsRegion)$|^_?(vpn(Connected|Enabled|Detected|Status|Active)|proxy(Enabled|Detected)|ip(Country|Region|Address|Location|Info)|sim(Country|CountryCode|Carrier|Mcc)|carrier(Country|Name|Mcc|Code)|mcc|mnc|deviceTime(Zone|zone)|timeZone(Name|Id|Identifier)|timezone(Name|Id)|storefront(Country|Code)?|allowedCountries|blockedCountries|restrictedCountries|reviewerEmails?|reviewerIds?|reviewVersion|reviewBuildNumber|auditVersion|hideForReview|showForReview)$/i;

export class IntelScanner {
  gates = new Map<string, GateSignal>();
  endpoints = new Map<string, Endpoint>();
  scripts = new Map<string, { samples: Set<string>; files: Set<string>; payWords: Set<string> }>();

  private gate(kind: GateSignal['kind'], value: string, why: string, strength: Strength, where: string) {
    const key = `${kind}|${value.toLowerCase()}`;
    let g = this.gates.get(key);
    if (!g) {
      if (this.gates.size >= 60) return;
      this.gates.set(key, (g = { kind, value, why, strength, files: [] }));
    }
    if (g.files.length < 4 && !g.files.includes(where)) g.files.push(where);
  }

  /** App-level printable text (one string per line) from binaries / bundles / JS. */
  scan(text: string, where: string) {
    for (const [re, why, strength] of GEO_SERVICES) {
      re.lastIndex = 0;
      for (const m of text.matchAll(re)) this.gate('geo-ip', m[0].toLowerCase(), why, strength, where);
    }
    // Time-zone databases (abseil / ICU) list hundreds of zones — only isolated literals mean something
    const tz = [...new Set([...text.matchAll(TZ)].map((m) => m[0]))];
    const zoneCount = (text.match(/\b(?:Africa|America|Asia|Europe|Pacific|Australia)\/[A-Z][a-z_]+/g) ?? []).length;
    if (tz.length && zoneCount <= 12) for (const z of tz) this.gate('timezone', z, 'hard-coded time zone — used to tell users in one country from reviewers in another', /^Asia/.test(z) ? 'medium' : 'strong', where);
    for (const m of text.matchAll(APPLE_IP)) this.gate('apple-ip', m[0], m[0].startsWith('17.') ? "Apple's own IP range (17.0.0.0/8) — the network App Review tests from" : 'Apple network / headquarters marker', 'strong', where);
    if (/(^|\n)utun\d?($|\n)/.test(text) && /(^|\n)(ppp\d?|ipsec\d?|tap\d?|tun\d?)($|\n)/.test(text) && /__SCOPED__/.test(text)) {
      this.gate('vpn', 'utun / ppp / ipsec + __SCOPED__', 'VPN detection (network interface names read from the system proxy settings)', 'medium', where);
    }
    const jb = [...new Set([...text.matchAll(JAILBREAK)].map((m) => m[0]))];
    if (jb.length >= 2) this.gate('jailbreak', jb.slice(0, 3).join(', '), 'jailbreak / tamper checks — anti-analysis, not a rejection by itself', 'weak', where);
    this.scanEndpoints(text, where);
  }

  /** Stored property of one of the app's own Swift types. */
  addField(owner: string, field: string, where: string) {
    if (!GATE_FIELD.test(field)) return;
    const name = field.replace(/^_+/, '');
    const w = splitIdentifier(name);
    const kind: GateSignal['kind'] = w.some((x) => /^(vpn|proxy)$/.test(x)) ? 'vpn' : w.some((x) => /^(testflight|sandbox)$/.test(x)) ? 'testflight' : 'field';
    this.gate(kind, `${owner}.${name}`, 'property of an app type used to treat reviewers / regions / VPN users differently', 'strong', where);
  }

  // ——— Endpoints ———

  private scanEndpoints(text: string, where: string) {
    for (const line of text.split(/[\n"'`]/)) {
      if (line.length < 5 || line.length > 120 || !line.includes('/')) continue;
      const p = normaliseEndpoint(line);
      if (!p) continue;
      let e = this.endpoints.get(p);
      if (!e) {
        if (this.endpoints.size >= 400) return;
        this.endpoints.set(p, (e = { path: p, tags: endpointTags(p), files: [] }));
      }
      if (e.files.length < 3 && !e.files.includes(where)) e.files.push(where);
    }
  }

  /** Full first-party URLs (host + path). */
  addUrl(url: string, where: string) {
    try {
      const u = new URL(url);
      if (u.pathname.length < 3) return;
      const p = `${u.host}${u.pathname.replace(/\/+$/, '')}`;
      if (this.endpoints.has(p) || this.endpoints.size >= 400) return;
      this.endpoints.set(p, { path: p, tags: endpointTags(u.pathname), files: [where] });
    } catch {
      /* not a URL */
    }
  }

  // ——— Scripts (UI text in Indian / other non-Latin scripts) ———

  scanScripts(buf: Buffer, where: string) {
    for (const run of scriptRuns(buf)) {
      const s = this.scripts.get(run.script) ?? this.scripts.set(run.script, { samples: new Set(), files: new Set(), payWords: new Set() }).get(run.script)!;
      if (s.samples.size < 12) s.samples.add(run.text);
      if (s.files.size < 4) s.files.add(where);
      for (const [word, meaning] of INDIC_PAY_WORDS) if (run.text.includes(word)) s.payWords.add(`${word} (${meaning})`);
    }
  }

  result(): Pick<BinaryFindings, 'reviewGates' | 'endpoints' | 'uiScripts'> {
    const rank = { strong: 0, medium: 1, weak: 2 } as const;
    const endpoints = [...this.endpoints.values()].sort((a, b) => Number(b.tags.length > 0) - Number(a.tags.length > 0) || a.path.localeCompare(b.path));
    return {
      reviewGates: [...this.gates.values()].sort((a, b) => rank[a.strength] - rank[b.strength]),
      endpoints: endpoints.slice(0, 250),
      uiScripts: [...this.scripts]
        .filter(([, s]) => s.samples.size >= 2 || s.payWords.size > 0)
        .map(([script, s]) => ({ script, samples: [...s.samples], files: [...s.files], payWords: [...s.payWords] })),
    };
  }
}

/** SDK paths that ship in every app (Firebase, Google Measurement, Facebook, Adjust, gRPC, system). */
const SDK_PATH = /^\/?(google\/|spi\/|computeMetadata|config\/data|proto\d?\/|.*computeMetadata|zoneinfo|tzdata|envoy\/|apex\/|config\/tzdata|data\/|pkg\/|proc\/|system\/|identitytoolkit|emulator\/|accounts\/mfa|auth\/|ios\/|v\d+\/projects|projects\/|me\/|graph\/|dialog\/|oauth|sdk\/|appleinternal|private\/|usr\/|var\/|etc\/|dev\/|bin\/|library\/|applications\/|tmp\/|cdn-cgi|grpc\.|opt\/|v2\/purchase$|api\/v1\/(in)?secure\/submit$|firebase|crashlytics|measurement|fbsdk|adjust|sessions?$|attribution$|event$|sdk_click$|third_party_sharing$|ad_revenue$|purchase_verification|app_events|activities$|batch$|logging_|token$|v\d+\/token$|o\/oauth2|\.well-known)/i;
const MIME = /^(application|text|image|audio|video|font|multipart|message|model)\//i;
const SEGMENT = /^([a-z][a-zA-Z0-9_-]{0,40}|v\d{1,2}|\{[a-zA-Z_]+\}|:[a-zA-Z_]+|\d{1,4})$/;

function normaliseEndpoint(raw: string): string | null {
  let s = raw.trim();
  const q = s.indexOf('?');
  const query = q >= 0 ? s.slice(q) : '';
  if (q >= 0) s = s.slice(0, q);
  if (query && !/^\?[a-zA-Z_]+=[^&]*(&[a-zA-Z_]+=[^&]*)*$/.test(query)) return null;
  s = s.replace(/\/+$/, '');
  if (MIME.test(s) || SDK_PATH.test(s)) return null;
  const parts = s.replace(/^\//, '').split('/');
  if (parts.length < 2 || parts.length > 7) return null;
  if (!parts.every((x) => SEGMENT.test(x))) return null;
  // camelCase-heavy segments are base64 / identifiers, not routes
  if (parts.some((x) => (x.match(/[A-Z]/g) ?? []).length > 3)) return null;
  // need at least one real word segment of 3+ letters
  if (!parts.some((x) => /^[a-z]{3,}/.test(x))) return null;
  // file paths / bundle resources
  if (/\.(h|m|mm|c|cc|cpp|swift|png|jpe?g|gif|plist|json|nib|storyboardc|framework|dylib|bundle|car|ttf|otf|js|css|html?)$/i.test(parts.at(-1)!)) return null;
  return `/${parts.join('/')}${query ? query.replace(/=[^&]*/g, '=') : ''}`;
}

const TAGS: [string, RegExp][] = [
  ['payment', /recharge|top-?up|payment|\bpay\b|checkout|order|wallet|coin|diamond|bean|talktime|plan|purchase|transaction|invoice|razorpay|phonepe|paytm|easebuzz|cashfree|upi|subscription|pg\b|gateway/],
  ['cash-out', /withdraw|payout|redeem|cash-?out|earning|bank|kyc|settle/],
  ['games', /game|bet\b|bets|spin|wheel|lucky|jackpot|ludo|teen-?patti|rummy|poker|slot|lottery/],
  ['calls / live', /call|live|stream|room|agora|trtc|zego|rtc|match|random|pk\b|battle/],
  ['auth', /login|otp|sign-?up|register|auth|verify/],
  ['config', /config|setting|meta|app-details|bootstrap|init\b|version|feature|flag|remote/],
  ['review / region', /reviewer|audit|review-?mode|is-?review|vpn|ip-?info|ip-?lookup|geo-?ip|geo-?location|country-?check|region-?check/],
];
function endpointTags(path: string): string[] {
  const p = path.toLowerCase().replace(/_/g, '-');
  return TAGS.filter(([, re]) => re.test(p)).map(([t]) => t);
}

// ——— Script detection (UTF-8 byte scan) ———

const SCRIPTS: { name: string; lead: number; lo: number; hi: number }[] = [
  { name: 'Devanagari (Hindi / Marathi)', lead: 0xe0, lo: 0xa4, hi: 0xa5 },
  { name: 'Bengali', lead: 0xe0, lo: 0xa6, hi: 0xa7 },
  { name: 'Gurmukhi (Punjabi)', lead: 0xe0, lo: 0xa8, hi: 0xa9 },
  { name: 'Gujarati', lead: 0xe0, lo: 0xaa, hi: 0xab },
  { name: 'Odia', lead: 0xe0, lo: 0xac, hi: 0xad },
  { name: 'Tamil', lead: 0xe0, lo: 0xae, hi: 0xaf },
  { name: 'Telugu', lead: 0xe0, lo: 0xb0, hi: 0xb1 },
  { name: 'Kannada', lead: 0xe0, lo: 0xb2, hi: 0xb3 },
  { name: 'Malayalam', lead: 0xe0, lo: 0xb4, hi: 0xb5 },
  { name: 'Thai', lead: 0xe0, lo: 0xb8, hi: 0xb9 },
];

/** Top-up / earning words in Indian scripts (transliterated English and native). */
const INDIC_PAY_WORDS: [string, string][] = [
  ['टॉकटाइम', 'talktime'], ['रिचार्ज', 'recharge'], ['वॉलेट', 'wallet'], ['कॉइन', 'coins'], ['डायमंड', 'diamonds'], ['विड्रॉ', 'withdraw'], ['निकासी', 'withdrawal'], ['बैलेंस', 'balance'], ['कमाई', 'earnings'], ['कमाएं', 'earn'], ['सट्टा', 'betting'], ['दांव', 'bet'], ['जीतें', 'win'], ['भुगतान', 'payment'],
  ['টকটাইম', 'talktime'], ['রিচার্জ', 'recharge'], ['ওয়ালেট', 'wallet'],
  ['டாக் டைம்', 'talktime'], ['டாக்டைம்', 'talktime'], ['ரீசார்ஜ்', 'recharge'], ['வாலட்', 'wallet'],
  ['టాక్‌టైమ్', 'talktime'], ['టాక్టైమ్', 'talktime'], ['రీఛార్జ్', 'recharge'], ['వాలెట్', 'wallet'],
  ['ਟਾਕਟਾਈਮ', 'talktime'], ['ટોકટાઇમ', 'talktime'], ['ಟಾಕ್‌ಟೈಮ್', 'talktime'], ['ടോക്ക്ടൈം', 'talktime'],
];

/** Runs of ≥4 characters of one script (spaces / ZWJ / ZWNJ / digits / punctuation allowed between). */
function scriptRuns(buf: Buffer): { script: string; text: string }[] {
  const out: { script: string; text: string }[] = [];
  const n = buf.length;
  let i = buf.indexOf(0xe0);
  while (i !== -1 && i < n - 2 && out.length < 400) {
    const b1 = buf[i + 1]!;
    const sc = SCRIPTS.find((s) => b1 >= s.lo && b1 <= s.hi);
    if (!sc || (buf[i + 2]! & 0xc0) !== 0x80) {
      i = buf.indexOf(0xe0, i + 1);
      continue;
    }
    let j = i;
    let letters = 0;
    while (j < n) {
      const c = buf[j]!;
      if (c === 0xe0 && j + 2 < n && buf[j + 1]! >= sc.lo && buf[j + 1]! <= sc.hi && (buf[j + 2]! & 0xc0) === 0x80) {
        letters++;
        j += 3;
      } else if (c === 0xe2 && buf[j + 1] === 0x80 && (buf[j + 2] === 0x8c || buf[j + 2] === 0x8d)) j += 3;
      else if (c === 0x20 || (c >= 0x30 && c <= 0x39) || c === 0x21 || c === 0x2c || c === 0x2e || c === 0x3f || c === 0x2d) j++;
      else break;
    }
    if (letters >= 4) {
      const text = buf.toString('utf8', i, j).trim();
      if (text.length >= 4) out.push({ script: sc.name, text: text.slice(0, 80) });
    }
    i = buf.indexOf(0xe0, Math.max(j, i + 1));
  }
  return out;
}

// ——— Asset catalogue ———

/** Rendition names from a compiled asset catalogue (BOMStore): each CSI header ("ISTC") holds a 128-byte name at +40. */
export function readCarNames(buf: Buffer): string[] {
  if (buf.subarray(0, 8).toString('latin1') !== 'BOMStore') return [];
  const names = new Set<string>();
  let pos = 0;
  for (let n = 0; n < 20000; n++) {
    const i = buf.indexOf('ISTC', pos, 'latin1');
    if (i === -1 || i + 168 > buf.length) break;
    pos = i + 4;
    const end = buf.indexOf(0, i + 40);
    const raw = buf.toString('latin1', i + 40, Math.min(end === -1 ? i + 168 : end, i + 168));
    if (!/^[\x20-\x7e]{1,128}$/.test(raw)) continue;
    const name = raw.replace(/(@\dx)?(~(iphone|ipad))?\.(png|jpe?g|pdf|svg|heic|gif)$/i, '').replace(/_\d+$/, '');
    if (!/^ZZZZPackedAsset|^(AppIcon|AccentColor)$/.test(name)) names.add(name);
  }
  // Image-set names ("paytm", "gpay") are the keys of the FACETKEYS tree; rendition file names can differ
  for (const n of readCarFacetNames(buf)) if (!/^ZZZZPackedAsset|^(AppIcon|AccentColor)$/.test(n)) names.add(n);
  return [...names];
}

/** Keys of the BOMStore "FACETKEYS" tree — the asset names as written in Xcode's asset catalogue. */
function readCarFacetNames(buf: Buffer): string[] {
  try {
    const u32 = (o: number) => buf.readUInt32BE(o);
    const indexOff = u32(16);
    const varsOff = u32(24);
    const blockCount = u32(indexOff);
    const block = (i: number): [number, number] | null =>
      i > 0 && i < blockCount ? [u32(indexOff + 4 + i * 8), u32(indexOff + 8 + i * 8)] : null;
    let tree: number | undefined;
    const nVars = u32(varsOff);
    for (let v = 0, p = varsOff + 4; v < nVars && v < 64; v++) {
      const idx = u32(p);
      const len = buf[p + 4]!;
      if (buf.toString('latin1', p + 5, p + 5 + len) === 'FACETKEYS') tree = idx;
      p += 5 + len;
    }
    const t = tree === undefined ? null : block(tree);
    if (!t || buf.toString('latin1', t[0], t[0] + 4) !== 'tree') return [];
    let paths = block(u32(t[0] + 8));
    // descend to the first leaf, then walk the leaf chain
    for (let d = 0; paths && d < 16 && buf.readUInt16BE(paths[0]) === 0; d++) paths = block(u32(paths[0] + 12));
    const out: string[] = [];
    for (let guard = 0; paths && guard < 5000 && out.length < 20000; guard++) {
      const [o] = paths;
      const count = buf.readUInt16BE(o + 2);
      for (let k = 0; k < count; k++) {
        const key = block(u32(o + 12 + k * 8 + 4));
        if (!key) continue;
        const end = buf.indexOf(0, key[0]);
        const s = buf.toString('utf8', key[0], Math.min(end === -1 ? key[0] + key[1] : end, key[0] + key[1], key[0] + 128));
        if (s && /^[^\x00-\x1f]{1,128}$/.test(s)) out.push(s);
      }
      paths = block(u32(o + 4));
    }
    return out;
  } catch {
    return [];
  }
}

/** Icon-pack / design-tool export names ("famicons_cloud", "iconamoon_profile", "icons8-google-pay", "uil_missed-call"). */
const ICON_SET = /^(famicons|iconamoon|icons8|uil|mdi|material|ion|ionicons|fa|fluent|tabler|heroicons|ph|ri|bi|carbon|mingcute|solar|lucide|feather|grommet-icons|ic|akar-icons|basil|ep|eva|gg|humbleicons|jam|la|line-md|majesticons|octicon|pepicons|prime|quill|radix|si|streamline|teenyicons|typcn|uiw|vaadin|wpf|zondicons|Vector|Group|Frame|Rectangle|Ellipse|Mask|Subtract|Union|Container|image|SVG)[_ -]?/i;
const PAY_APP_LOGO = /(google.?pay|g.?pay|phone.?pe|paytm|amazon.?pay|bhim|\bupi\b|razorpay|cred\b|mobikwik|freecharge|paypal|apple.?pay)/i;
const TOPUP_ART = /(recharge|top.?up|talk.?time|wallet|coins?|diamonds?|beans?|withdraw|payout|redeem|vip|gift)/i;
const GAMBLING_ART = /(casino|jackpot|ludo|teen.?patti|rummy|poker|slots?|lottery|spin.?wheel|lucky.?(draw|wheel|spin)|\bbet(s|ting)?\b|dice)/i;

export function classifyAssets(names: string[], appName?: string): NonNullable<BinaryFindings['assetNames']> {
  const words = (n: string) => n.replace(/[-_ .]+/g, ' ').replace(/([a-z])([A-Z])/g, '$1 $2');
  const pick = (re: RegExp) => names.filter((n) => re.test(words(n)) || re.test(n)).slice(0, 20);
  // Random names: long consonant clusters or few vowels ("AaxqIcnjGwvy", "BmtfTnbbgZmn")
  const random = names.filter((n) => {
    const l = n.toLowerCase().replace(/[^a-z]/g, '');
    if (l.length < 8) return false;
    const vowels = (l.match(/[aeiou]/g) ?? []).length / l.length;
    return /[^aeiou]{5,}/.test(l) || vowels < 0.2;
  });
  // Other brands: "Zera_logo", "BokoKulowaLogin" — a capitalised first word next to logo / splash / login
  const app = (appName ?? '').toLowerCase();
  const brands = new Map<string, string[]>();
  for (const n of names) {
    // Capitalised brand word, then logo / splash / login… ("Zera_logo", "BokoKulowaLogin"); icon-set file names are not brands
    if (ICON_SET.test(n)) continue;
    const m = n.match(/^([A-Z][a-z]{2,15})(?:[_ -]?[A-Z][a-z]+)?[_ -]?([Ll]ogo|[Ss]plash|[Ll]ogin|[Ll]aunch|[Bb]rand|[Ww]ordmark|AppIcon)/);
    const b = m?.[1];
    if (!b || b.toLowerCase() === app || app.startsWith(b.toLowerCase()) || /^(App|Main|Home|Default|Login|Splash|Launch|Icon|Logo|New|Old|White|Black|Dark|Light|Small|Big|Round|Rounded|Social|Google|Apple|Facebook|Gmail|Email|Phone|Mobile|User|Profile|Header|Footer|Background|Bg|Top|Bottom|Full|Text|Color|Gradient)$/.test(b)) continue;
    (brands.get(b) ?? brands.set(b, []).get(b)!).push(n);
  }
  return {
    total: names.length,
    paymentAppLogos: pick(PAY_APP_LOGO),
    topUpArt: pick(TOPUP_ART),
    gamblingArt: pick(GAMBLING_ART),
    otherBrands: [...brands].map(([brand, files]) => ({ brand, files: files.slice(0, 4) })).slice(0, 8),
    randomNames: random.length,
    sample: names.slice(0, 60),
  };
}

// ——— Extensions ———

const EXTENSION_POINTS: Record<string, string> = {
  'com.apple.broadcast-services-upload': 'Broadcast upload (screen sharing via ReplayKit)',
  'com.apple.broadcast-services-setupui': 'Broadcast setup UI',
  'com.apple.usernotifications.service': 'Notification service (rich / decrypted push)',
  'com.apple.usernotifications.content-extension': 'Notification content (custom push UI)',
  'com.apple.widgetkit-extension': 'Widget',
  'com.apple.share-services': 'Share extension',
  'com.apple.callkit.call-directory': 'Call directory (caller ID / blocking)',
  'com.apple.networkextension.packet-tunnel': 'VPN (packet tunnel)',
  'com.apple.intents-service': 'Siri intents',
  'com.apple.keyboard-service': 'Custom keyboard (full access can read typing)',
  'com.apple.Safari.web-extension': 'Safari web extension',
  'com.apple.message-payload-provider': 'iMessage app',
  'com.apple.FileProvider-nonUI': 'File provider',
  'com.apple.photo-editing': 'Photo editing',
  'com.apple.authentication-services-credential-provider-ui': 'Password AutoFill provider',
};
export function extensionLabel(point?: string): string {
  return (point && EXTENSION_POINTS[point]) ?? point ?? 'unknown';
}
