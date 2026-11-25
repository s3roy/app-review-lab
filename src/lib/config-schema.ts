/**
 * Server-driven config schemas: apps decide payment channel, web content, decoy-vs-real UI,
 * currency rates, games and cash-out from remote flags (Firebase Remote Config / Firestore / own API).
 * The flag *names* survive in the binary as Swift/ObjC property names ("_useRazorpay"), Codable keys
 * ("use_razorpay") or JSON keys. We split each identifier into words and classify by meaning,
 * so "showRealApp", "show_real_app", "isFullAppEnabled" and "appMode" are all caught.
 */

export type ConfigCategory =
  | 'decoy' // show real vs fake app, app mode, review mode
  | 'pay-channel' // which payment provider / route to use
  | 'web-content' // WebView switches and base URLs
  | 'currency' // virtual currency economy and rates
  | 'cash-out' // withdrawals / payouts
  | 'betting' // bets, game balance, wheels
  | 'random-chat' // random matching / calls
  | 'unlock' // pay-to-unlock chats, pics, messages
  | 'region' // country / region / timezone switches
  | 'debug'; // debug menus, HTTP logging, staging toggles

export type ConfigFlag = { name: string; category: ConfigCategory; strength: 'strong' | 'medium'; files: string[]; owner?: string };

const PAY_PROVIDERS = ['razorpay', 'easebuzz', 'cashfree', 'paytm', 'phonepe', 'payu', 'juspay', 'ccavenue', 'instamojo', 'stripe', 'paypal', 'upi', 'gpay', 'googlepay', 'billdesk', 'mobikwik', 'pg', 'gateway', 'webpay', 'h5pay', 'thirdpay', 'alipay', 'wechatpay'];

/** Words → category tests. `all` = every listed word must appear; `any` = at least one. */
const RULES: { category: ConfigCategory; strength: 'strong' | 'medium'; test: (w: string[], joined: string) => boolean }[] = [
  // Decoy / review gating — the most serious
  { category: 'decoy', strength: 'strong', test: (w) => has(w, 'real') && has(w, 'app') },
  { category: 'decoy', strength: 'strong', test: (w) => (has(w, 'fake') || has(w, 'decoy') || has(w, 'dummy') || has(w, 'shell')) && (has(w, 'app') || has(w, 'mode') || has(w, 'ui')) },
  { category: 'decoy', strength: 'strong', test: (w) => (has(w, 'full') || has(w, 'actual') || has(w, 'main') || has(w, 'lite') || has(w, 'safe')) && has(w, 'app') && (has(w, 'show') || has(w, 'enable') || has(w, 'enabled') || has(w, 'is') || has(w, 'mode')) },
  { category: 'decoy', strength: 'strong', test: (w) => (has(w, 'review') || has(w, 'audit') || has(w, 'reviewer')) && (has(w, 'mode') || has(w, 'is') || has(w, 'in') || has(w, 'status') || has(w, 'switch') || has(w, 'version') || has(w, 'build')) && !has(w, 'prompt') && !has(w, 'request') && !has(w, 'controller') },
  { category: 'decoy', strength: 'medium', test: (w, j) => j === 'appmode' || j === 'app_mode' || (has(w, 'app') && has(w, 'mode')) },
  { category: 'decoy', strength: 'medium', test: (w) => has(w, 'app') && has(w, 'lock') },

  // Payment channel switches
  { category: 'pay-channel', strength: 'strong', test: (w) => (has(w, 'use') || has(w, 'enable') || has(w, 'enabled') || has(w, 'show') || has(w, 'is')) && PAY_PROVIDERS.some((p) => has(w, p)) },
  { category: 'pay-channel', strength: 'strong', test: (w) => (has(w, 'pay') || has(w, 'payment')) && (has(w, 'channel') || has(w, 'gateway') || has(w, 'provider') || has(w, 'method') || has(w, 'type') || has(w, 'mode') || has(w, 'switch')) },
  { category: 'pay-channel', strength: 'medium', test: (w) => has(w, 'pg') && (has(w, 'consent') || has(w, 'url') || has(w, 'enabled')) },

  // WebView content
  { category: 'web-content', strength: 'strong', test: (w) => has(w, 'webview') && (has(w, 'url') || has(w, 'base') || has(w, 'enabled') || has(w, 'enable') || has(w, 'link')) },
  { category: 'web-content', strength: 'medium', test: (w) => has(w, 'webview') },
  { category: 'web-content', strength: 'medium', test: (w) => (has(w, 'h5') || has(w, 'web')) && (has(w, 'url') || has(w, 'link') || has(w, 'page')) },

  // Virtual currency
  { category: 'currency', strength: 'strong', test: (w) => (has(w, 'rupee') || has(w, 'inr') || has(w, 'rs')) && (has(w, 'to') || has(w, 'bean') || has(w, 'coin') || has(w, 'diamond')) },
  { category: 'currency', strength: 'strong', test: (w) => has(w, 'talktime') },
  { category: 'currency', strength: 'medium', test: (w) => (has(w, 'wallet') || has(w, 'bean') || has(w, 'beans') || has(w, 'coin') || has(w, 'coins') || has(w, 'diamond') || has(w, 'diamonds') || has(w, 'gems')) && (has(w, 'balance') || has(w, 'rate') || has(w, 'price') || has(w, 'amount') || has(w, 'plan') || has(w, 'pack') || has(w, 'conversion')) },
  { category: 'currency', strength: 'medium', test: (w) => (has(w, 'vip') || has(w, 'premium')) && (has(w, 'plan') || has(w, 'rate') || has(w, 'discount') || has(w, 'subscriptions') || has(w, 'price')) },
  { category: 'currency', strength: 'medium', test: (w) => has(w, 'call') && (has(w, 'rate') || has(w, 'discount') || has(w, 'charge')) },

  // Cash-out
  { category: 'cash-out', strength: 'strong', test: (w) => has(w, 'withdraw') || has(w, 'withdrawal') || has(w, 'payout') || (has(w, 'cash') && has(w, 'out')) },
  { category: 'cash-out', strength: 'medium', test: (w) => has(w, 'earning') || has(w, 'earnings') },

  // Betting / games of chance
  { category: 'betting', strength: 'strong', test: (w) => has(w, 'bet') || has(w, 'bets') || has(w, 'wager') },
  { category: 'betting', strength: 'medium', test: (w) => (has(w, 'game') || has(w, 'games')) && (has(w, 'balance') || has(w, 'active') || has(w, 'unlock') || has(w, 'highlighted')) },
  { category: 'betting', strength: 'medium', test: (w) => (has(w, 'spin') && has(w, 'wheel')) || has(w, 'jackpot') || (has(w, 'lucky') && (has(w, 'draw') || has(w, 'gift') || has(w, 'box'))) || (has(w, 'free') && has(w, 'cards')) },

  // Random matching / calls
  { category: 'random-chat', strength: 'strong', test: (w) => has(w, 'random') && (has(w, 'match') || has(w, 'call') || has(w, 'chat') || has(w, 'video')) },
  { category: 'random-chat', strength: 'medium', test: (w) => has(w, 'stranger') || has(w, 'strangers') },

  // Pay-to-unlock
  { category: 'unlock', strength: 'medium', test: (w) => (has(w, 'unlock') || has(w, 'unblock')) && (has(w, 'amount') || has(w, 'charge') || has(w, 'price') || has(w, 'conversion') || has(w, 'cost')) },

  // Debug / staging toggles shipped in release builds
  { category: 'debug', strength: 'medium', test: (w) => (has(w, 'debug') || has(w, 'dev') || has(w, 'staging') || has(w, 'sandbox') || has(w, 'qa')) && (has(w, 'mode') || has(w, 'menu') || has(w, 'enabled') || has(w, 'allowed') || has(w, 'panel') || has(w, 'tools') || has(w, 'server') || has(w, 'env') || has(w, 'is') || has(w, 'use') || has(w, 'show')) },
  { category: 'debug', strength: 'medium', test: (w) => (has(w, 'http') || has(w, 'network') || has(w, 'api')) && (has(w, 'logging') || has(w, 'logger') || has(w, 'log')) && (has(w, 'enabled') || has(w, 'enable') || has(w, 'is')) },

  // Region switches
  { category: 'region', strength: 'medium', test: (w) => (has(w, 'country') || has(w, 'region') || has(w, 'geo') || has(w, 'timezone')) && (has(w, 'switch') || has(w, 'lock') || has(w, 'block') || has(w, 'allowed') || has(w, 'enabled') || has(w, 'check')) },
];

/** Classify one config key / flag name (used for live Remote Config keys). */
export function classifyConfigName(name: string): { category: ConfigCategory; strength: 'strong' | 'medium' } | null {
  const words = splitIdentifier(name);
  if (!words.length || words.length > 8) return null;
  const rule = RULES.find((r) => r.test(words, name.replace(/^_+/, '').toLowerCase()));
  return rule ? { category: rule.category, strength: rule.strength } : null;
}

function has(words: string[], w: string) {
  return words.includes(w);
}

/** "_showRealApp" → ["show","real","app"]; "use_razorpay" → ["use","razorpay"]; "livestreamWebViewBaseUrl" → […,"webview","base","url"] */
export function splitIdentifier(id: string): string[] {
  return id
    .replace(/^_+/, '')
    .replace(/WebView/g, 'Webview')
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .replace(/([A-Z]+)([A-Z][a-z])/g, '$1 $2')
    .split(/[\s_\-.]+/)
    .filter(Boolean)
    .map((x) => x.toLowerCase());
}

/** SDK-internal names that happen to match (Adjust, Firebase, Facebook, LiveKit, TRTC…). */
const SDK_NOISE = /^_?(is|should|can|has)?(Idfa|Idfv|Skan|AdServices|Coppa|Gdpr|Tcf|Dma|Fb|Advertiser|Purpose|Analytics|Crashlytics|Firebase|Measurement|Attribution|Ice|Rtc|Rtp|Sdp)/;
/**
 * Exact names defined by Apple frameworks or SDKs that statically link into the main binary.
 * Found as loose strings they say nothing about the app; as a field of an app type they still count.
 *   paymentMode — StoreKit SKProductDiscount.paymentMode (read by Adjust / Facebook to log trials)
 *   payment_type — Firebase / GA4 standard event parameter (AnalyticsParameterPaymentType)
 *   fakeUIDelegate — Firebase In-App Messaging web view
 *   wkWebView, augmentHybridWebView — Facebook SDK app-events bridge
 */
export const SDK_KNOWN_NAMES = new Set([
  'paymentMode', 'payment_type', 'paymentType', 'fakeUIDelegate', 'wkWebView', 'augmentHybridWebView',
  'shipping_tier', 'virtual_currency_name', 'earn_virtual_currency', 'spend_virtual_currency',
  'isWebViewInspectable', 'webViewProcessDidTerminate',
]);
const IDENT = /(?:^|\n)(_{0,2}[a-z][A-Za-z0-9]{2,48}|[a-z][a-z0-9]*(?:_[a-z0-9]+){1,6})(?=\n|$)/g;

export class ConfigScanner {
  flags = new Map<string, ConfigFlag>();

  /** `text` is the printable-strings view (one string per line). Only call for app-level files. */
  scan(text: string, where: string) {
    IDENT.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = IDENT.exec(text))) {
      const name = m[1]!;
      if (this.flags.has(name) || SDK_NOISE.test(name) || SDK_KNOWN_NAMES.has(name.replace(/^_+/, ''))) continue;
      const words = splitIdentifier(name);
      if (words.length < 1 || words.length > 8) continue;
      const joined = name.replace(/^_+/, '').toLowerCase();
      const rule = RULES.find((r) => r.test(words, joined));
      if (!rule) continue;
      if (this.flags.size >= 300) return;
      this.flags.set(name, { name: name.replace(/^_+/, ''), category: rule.category, strength: rule.strength, files: [where] });
    }
  }

  /**
   * A stored property from Swift metadata. `owner` is its type (e.g. "ApplicationUserMeta");
   * properties of config-bag types (…Config / …Settings / …Meta / many fields) are boosted to strong.
   */
  addField(owner: string, field: string, where: string, configBag: boolean) {
    if (SDK_NOISE.test(field)) return;
    const words = splitIdentifier(field);
    if (!words.length || words.length > 8) return;
    const joined = field.replace(/^_+/, '').toLowerCase();
    const rule = RULES.find((r) => r.test(words, joined));
    if (!rule) return;
    const name = field.replace(/^_+/, '');
    const strength = configBag ? 'strong' : rule.strength;
    const prev = this.flags.get(name) ?? this.flags.get(`_${name}`);
    if (prev) {
      prev.owner ??= owner;
      if (strength === 'strong') prev.strength = 'strong';
      return;
    }
    if (this.flags.size >= 300) return;
    this.flags.set(name, { name, category: rule.category, strength, files: [where], owner });
  }

  result(): ConfigFlag[] {
    // de-duplicate "_x" vs "x"
    const byName = new Map<string, ConfigFlag>();
    for (const f of this.flags.values()) {
      const prev = byName.get(f.name);
      if (!prev || (prev.strength === 'medium' && f.strength === 'strong')) byName.set(f.name, { ...f, owner: f.owner ?? prev?.owner });
      else {
        prev.owner ??= f.owner;
        for (const w of f.files) if (!prev.files.includes(w)) prev.files.push(w);
      }
    }
    const rank = { strong: 0, medium: 1 } as const;
    return [...byName.values()].sort((a, b) => rank[a.strength] - rank[b.strength] || a.category.localeCompare(b.category));
  }
}

// ——— App identity: every name the build uses for itself ———

export type IdentityName = { name: string; source: string };

/** "Allow Rilu to capture…", "Rilu uses your location…" → "Rilu" */
export function namesFromPurposeStrings(usage: Record<string, string>): IdentityName[] {
  const out: IdentityName[] = [];
  const STOP = /^(this|the|our|we|your|you|app|application|it|allow|access|camera|photos?|location|microphone)$/i;
  for (const [key, v] of Object.entries(usage)) {
    const ms = [
      ...v.matchAll(/\bAllow ([A-Z][A-Za-z0-9]+(?: [A-Z][A-Za-z0-9]+)?) to\b/g),
      ...v.matchAll(/^([A-Z][A-Za-z0-9]+(?: [A-Z][A-Za-z0-9]+)?) (?:uses|needs|requires|would like|wants|accesses|may)\b/g),
    ];
    for (const m of ms) if (!STOP.test(m[1]!)) out.push({ name: m[1]!, source: `${key.replace(/UsageDescription$/, '')} purpose string` });
  }
  return out;
}

/** <title>Zera Privacy Policy</title> / "RoadTripMemory-privacy-policy.html" → names */
export function namesFromLegalPage(fileName: string, html: string): IdentityName[] {
  const out: IdentityName[] = [];
  const base = fileName.split('/').pop() ?? fileName;
  const fm = base.match(/^(.+?)[-_ ]?(privacy|terms|eula|policy|tos)/i);
  if (fm?.[1] && fm[1].length > 1) out.push({ name: fm[1].replace(/[-_]+$/, ''), source: `file name ${base}` });
  const tm = html.match(/<title>\s*([^<]{1,80}?)\s+(?:Privacy|Terms|EULA|End User)/i);
  if (tm?.[1]) out.push({ name: tm[1].trim(), source: `<title> of ${base}` });
  return out;
}

/** Same app if names match ignoring case/spaces, or one contains the other. */
export function sameApp(a: string, b: string): boolean {
  const n = (s: string) => s.toLowerCase().replace(/[^a-z0-9]/g, '');
  const x = n(a);
  const y = n(b);
  return !!x && !!y && (x === y || x.includes(y) || y.includes(x));
}
