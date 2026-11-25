/**
 * Finds the many shapes an in-app web / alternative payment flow takes in a build —
 * not one URL, but domains, path fragments, encoded URLs, config keys, screen names,
 * JS-bridge callbacks, UPI/wallet schemes, gateway SDKs and review-gating switches.
 */
import { BENIGN_URL_HOSTS, CERT_HOST, KNOWN_TLD, PAYMENT_GATEWAY_HOSTS } from './apple-rules';

export type SignalKind =
  | 'url' // full URL with a payment-looking path / query or gateway host
  | 'path' // relative path fragment, e.g. "/h5/recharge" (BASE + path at runtime)
  | 'encoded-url' // base64 / percent-encoded / reversed URL that decodes to a payment URL
  | 'config-key' // payUrl, rechargeUrl, h5PayUrl …
  | 'screen' // RechargeWebViewController, TopUpVC …
  | 'bridge' // onPaySuccess, nativePay, messageHandlers.pay …
  | 'scheme' // upi://, phonepe://, paytmmp:// …
  | 'sdk' // Razorpay, Cashfree, PayU …
  | 'gate' // isAudit, inReview, webPaySwitch … (hide payment during App Review)
  | 'word'; // 充值 / रिचार्ज / talktime … standalone words

export type Strength = 'strong' | 'medium' | 'weak';
export type PaymentSignal = { kind: SignalKind; value: string; why: string; strength: Strength; files: string[] };

// ——— Vocabulary ———

/** Words that, in a URL path or a name, almost always mean buying virtual currency / access. */
const TOPUP = String.raw`talk-?time|re-?charge|first-?recharge|top-?up|wallet|coins?|gold-?coins?|diamonds?|gems?|beans|crystals?|vip|svip|noble|cashier|checkout|pay(?:ment)?s?|paynow|deposit|chongzhi|zhifu`;
/** Weaker commerce words — only meaningful alongside a non-SDK domain. */
const COMMERCE = String.raw`credits?|purchase|buy|order|plans?|pricing|store|shop|mall|subscri(?:be|ption)|billing|invoice|membership`;
const QUERY_MONEY = /[?&](amount|amt|price|money|total|order_?id|orderno|txn_?id|txnid|transaction_?id|trade_?no|out_trade_no|product_?id|sku|plan_?id|package_?id|coin|coins|diamond|diamonds)=/i;

const RE_TOPUP_SEG = new RegExp(String.raw`(?:^|[/._\-?#=&])(${TOPUP})(?=$|[/._\-?#=&0-9]|\.html?|\.php|\.jsp)`, 'i');
const RE_COMMERCE_SEG = new RegExp(String.raw`(?:^|[/._\-?#=&])(${COMMERCE})(?=$|[/._\-?#=&0-9])`, 'i');

/** Relative path literals ("/h5/recharge", "/api/v1/pay/create", "recharge.html") — classified with word boundaries. */
const RE_PATH = /(?:^|[\n"'\x60(,\s])(\/[A-Za-z0-9_\-./?=&]{2,120}|[A-Za-z0-9_\-]{2,60}\.(?:html?|php|jsp|aspx))(?=$|[\n"'\x60),\s])/g;
const PATH_NOISE = /^\/(System|usr|Library|private|var|Users|opt|Applications|dev|proc|tmp|bin|sbin|etc)\b|\.(swift|m|mm|h|hpp|cpp|cc|c|kt|java|dart|proto|pb|plist|png|jpe?g|webp|json|car|nib|strings)$|^\/\//;

/** Config keys / variables that hold a payment page. */
const RE_CONFIG_KEY = new RegExp(
  String.raw`(?<![A-Za-z0-9])((?:h5|web|wap|third|native)?_?(?:${TOPUP}|store|shop|mall|purchase|buy)_?(?:h5|web|wap)?_?(?:url|uri|link|page|addr|address|host|domain|path|h5)s?)(?![A-Za-z0-9])`,
  'gi',
);

/** Screens / classes for a top-up flow (ObjC, Swift-mangled, RN/Flutter component names). */
const RE_SCREEN = new RegExp(
  String.raw`((?:[A-Z][a-z0-9]+)*(?:Recharge|ReCharge|TopUp|Topup|Talktime|TalkTime|Wallet|Coins?|Diamonds?|Cashier|Checkout|WebPay|H5Pay|Payment|Pay)(?:[A-Z][a-z0-9]+)*(?:ViewController|VC|WebView|WebVC|Page|Screen|Controller|Activity|Dialog|Sheet|Modal))`,
  'g',
);

/** JS-bridge / callback names that tie a web checkout back to the app. */
const RE_BRIDGE = new RegExp(
  String.raw`(?<![A-Za-z0-9])((?:on|native|js|h5|web|do|go|to|open|call|start|invoke)_?(?:Pay|pay|Recharge|recharge|TopUp|topUp|topup)_?(?:Success|Succeed|Result|Callback|Finish|Finished|Complete|Completed|Handler|Bridge|Done|Fail|Failed|Cancel)?|messageHandlers\.(?:pay|recharge|payment|purchase)\w*|(?:pay|recharge)(?:Success|Result|Callback|Handler|Bridge))(?![A-Za-z0-9])`,
  'g',
);

/** Switches used to hide payment from App Review, or to choose a non-IAP channel. */
const RE_GATE = new RegExp(
  String.raw`(?<![A-Za-z0-9])(is_?audit(?:ing)?|audit_?(?:mode|status|switch|state|version)|is_?in_?review|in_?review_?(?:mode|status)?|review_?(?:mode|status|switch|version)|is_?(?:apple|appstore|ios)_?review|apple_?review|hide_?(?:pay|recharge|wallet|store|topup)|show_?(?:web_?pay|recharge|wallet|third_?pay)|web_?pay_?(?:switch|enable[d]?|open|on|flag)|pay_?(?:switch|channel|type|method|way)|iap_?(?:switch|enable[d]?|open|on|flag)|use_?iap|third_?pay|other_?pay|alt(?:ernative)?_?pay)(?![A-Za-z0-9])`,
  'gi',
);

const SCHEMES = ['upi://', 'phonepe://', 'paytmmp://', 'paytm://', 'tez://', 'gpay://', 'bhim://', 'credpay://', 'mobikwik://', 'freecharge://', 'amazonpay://', 'whatsapp://pay'];
const SCHEME_NAMES = /^(upi|phonepe|paytmmp|paytm|tez|gpay|bhim|credpay|cred|mobikwik|freecharge|amazonpay|ppe|navipay|supermoney)$/i;

/** Native payment SDKs (framework names / ObjC classes / RN + Flutter module names). */
/** Short brand names: only as a standalone word / class prefix — "useRazorpay" is a switch, not an SDK. */
const RE_SDK_WORD = /(?<![A-Za-z_])((?:Razorpay|Easebuzz|CCAvenue|Instamojo|Cashfree|PhonePe|Paytm|PayU)(?:Checkout|SDK|Kit|PG|Core|Payment|Manager|Delegate)?)(?![a-z])/g;

const RE_PAY_APP_ID = /(?<![A-Za-z_])(g_?pay|google_?pay|GooglePay|GPay|tez|paytm|Paytm|phone_?pe|PhonePe|amazon_?pay|AmazonPay|bhim|BHIM|mobikwik|MobiKwik|freecharge|Freecharge)(?![a-z])/g;

const SDK_NEEDLES: [string, string][] = [
  ['RazorpayCheckout', 'Razorpay'], ['react-native-razorpay', 'Razorpay (RN)'], ['razorpay_flutter', 'Razorpay (Flutter)'],
  ['CashfreePG', 'Cashfree'], ['CFPaymentGateway', 'Cashfree'], ['CashfreePGCoreSDK', 'Cashfree'], ['react-native-cashfree', 'Cashfree (RN)'], ['flutter_cashfree', 'Cashfree (Flutter)'],
  ['PayUCheckoutPro', 'PayU'], ['PayUIndia', 'PayU'], ['PayUBizCoreKit', 'PayU'],
  ['AppInvokeSDK', 'Paytm'], ['PaytmNativeSDK', 'Paytm'], ['paytm_allinonesdk', 'Paytm (Flutter)'],
  ['PhonePePayment', 'PhonePe'], ['PhonePeSDK', 'PhonePe'], ['PPPaymentSDK', 'PhonePe'],
  ['HyperSDK', 'Juspay'], ['JuspaySafe', 'Juspay'],
  ['EasebuzzCheckout', 'Easebuzz'], ['PWECouponsSDK', 'Easebuzz'],
  ['StripePaymentSheet', 'Stripe'], ['STPPaymentHandler', 'Stripe'], ['StripeApplePay', 'Stripe'],
  ['BraintreeCore', 'Braintree'], ['PayPalCheckout', 'PayPal'], ['PayPalCheckoutSDK', 'PayPal'],
  ['AlipaySDK', 'Alipay'], ['WXApi', 'WeChat Pay'], ['WechatOpenSDK', 'WeChat Pay'],
];

/** UTF-8 words (Chinese / Hindi) for recharge / pay / coins / diamonds / review. */
const UTF8_WORDS: { text: string; meaning: string; gate?: boolean; bytes: Buffer }[] = ([
  { text: '充值', meaning: 'recharge (zh)' },
  { text: '首充', meaning: 'first recharge (zh)' },
  { text: '支付', meaning: 'pay (zh)' },
  { text: '钻石', meaning: 'diamonds (zh)' },
  { text: '金币', meaning: 'gold coins (zh)' },
  { text: '审核', meaning: 'App Review / audit (zh)', gate: true },
  { text: 'रिचार्ज', meaning: 'recharge (hi)' },
  { text: 'भुगतान', meaning: 'payment (hi)' },
  { text: 'सिक्के', meaning: 'coins (hi)' },
  { text: 'टॉकटाइम', meaning: 'talktime (hi)' },
] as { text: string; meaning: string; gate?: boolean }[]).map((w) => ({ ...w, bytes: Buffer.from(w.text, 'utf8') }));

/** Things that look like matches but are SDK / system plumbing. */
const NOISE = /^(\/System\/|\/usr\/|\/Library\/|\/private\/|\/var\/|\/Users\/|\/opt\/|\/Applications\/|\/dev\/)|\.(swift|m|mm|h|hpp|cpp|c|kt|java|dart)$|StoreKit|SKPayment|SKProduct|paymentQueue|ApplePay|PKPayment|in_app_purchase|InAppPurchase|^Payment(Authorization|Summary|Network|Token|Method|Pass|Request)/;

// ——— URL classification (shared with full-URL extraction in parse-ipa) ———

export function classifyUrl(url: string): { why: string; strength: Strength } | null {
  const lower = url.toLowerCase();
  if (lower.startsWith('upi://')) return { why: 'UPI payment link', strength: 'strong' };
  const host = (lower.match(/^[a-z]+:\/\/([^/?#:]+)/)?.[1] ?? '').toLowerCase();
  const gateway = PAYMENT_GATEWAY_HOSTS.find((g) => lower.includes(g));
  if (gateway) return { why: `payment gateway (${gateway})`, strength: 'strong' };
  if (BENIGN_URL_HOSTS.test(host)) return null;
  // static assets (coin.png, diamond.webp, wallet.svg …) are artwork, not checkout pages
  if (/\.(png|jpe?g|gif|webp|svg|ico|mp3|mp4|m4a|wav|webm|woff2?|ttf|otf|css|js|map|zip|pdf)(?:$|[?#])/i.test(lower)) return null;
  const rest = url.slice(url.toLowerCase().indexOf(host) + host.length);
  const hostWord = host.match(/^(pay|payment|recharge|topup|wallet|cashier|checkout|billing|store|shop)\./)?.[1];
  const topup = rest.match(RE_TOPUP_SEG)?.[1];
  if (topup) return { why: `path "${topup}"`, strength: 'strong' };
  if (hostWord) return { why: `host "${hostWord}."`, strength: 'strong' };
  if (QUERY_MONEY.test(rest)) return { why: `money query (${rest.match(QUERY_MONEY)![1]}=)`, strength: 'strong' };
  const commerce = rest.match(RE_COMMERCE_SEG)?.[1];
  if (commerce) return { why: `path "${commerce}"`, strength: 'medium' };
  return null;
}

// ——— Detector ———

export class PaymentDetector {
  signals = new Map<string, PaymentSignal>();
  firstPartyHosts = new Map<string, number>();

  add(kind: SignalKind, value: string, why: string, strength: Strength, where: string) {
    const v = value.length > 160 ? `${value.slice(0, 157)}…` : value;
    const key = `${kind}|${v.toLowerCase()}`;
    let s = this.signals.get(key);
    if (!s) {
      if (this.signals.size >= 400) return;
      this.signals.set(key, (s = { kind, value: v, why, strength, files: [] }));
    }
    if (s.files.length < 4 && !s.files.includes(where)) s.files.push(where);
  }

  noteHost(host: string) {
    if (!host || BENIGN_URL_HOSTS.test(host) || CERT_HOST.test(host) || !/^[a-z0-9.-]+\.[a-z]{2,}$/.test(host) || !KNOWN_TLD.test(host)) return;
    this.firstPartyHosts.set(host, (this.firstPartyHosts.get(host) ?? 0) + 1);
  }

  /** Byte-level checks that are safe on any size. */
  scanBytes(buf: Buffer, where: string) {
    for (const s of SCHEMES) if (buf.indexOf(s, 0, 'latin1') !== -1) this.add('scheme', s, 'UPI / wallet app link', 'strong', where);
    for (const [needle, name] of SDK_NEEDLES) if (buf.indexOf(needle, 0, 'latin1') !== -1) this.add('sdk', name, `payment SDK (${needle})`, 'strong', where);
    for (const w of UTF8_WORDS) {
      if (buf.indexOf(w.bytes) === -1) continue;
      if (w.gate) this.add('gate', w.text, w.meaning, 'medium', where);
      else this.add('word', w.text, w.meaning, 'medium', where);
    }
    this.scanEncoded(buf, where);
  }

  /** Regex checks on a latin1 view of the file (call only for files ≤ ~150 MB). */
  scanText(text: string, where: string) {
    const run = (re: RegExp, fn: (m: string) => void, cap = 200) => {
      re.lastIndex = 0;
      let m: RegExpExecArray | null;
      let n = 0;
      while ((m = re.exec(text)) && n++ < cap) {
        const v = m[1] ?? m[0];
        if (!NOISE.test(v)) fn(v);
      }
    };
    run(RE_PATH, (v) => {
      if (PATH_NOISE.test(v) || (v.match(/\//g)?.length ?? 0) > 8) return;
      const w = v.split('?')[0]!.match(RE_TOPUP_SEG)?.[1];
      if (w) this.add('path', v, `relative path "${w}" (URL built at runtime)`, 'strong', where);
    });
    // A bare provider name ("PhonePe", "Paytm") — or any name inside a nib / storyboard / .strings — is on-screen
    // text such as a payment-method option, not an embedded SDK. Only code-style names (RazorpayCheckout, PhonePeSDK)
    // outside UI files count as an SDK.
    const uiFile = /\.(nib|storyboardc|storyboard|strings|stringsdict|xib)(\/|$)/i.test(where);
    run(RE_SDK_WORD, (v) => {
      const suffixed = /(Checkout|SDK|Kit|PG|Core|Payment|Manager|Delegate)$/.test(v);
      if (suffixed && !uiFile) this.add('sdk', v, 'payment SDK class / module name', /Checkout|SDK|Kit|PG|Core|Payment/.test(v) ? 'strong' : 'medium', where);
      // Bare names in code ("PhonePe", "Paytm") are handled with the other app ids below, as one "pay with" list
      else if (uiFile) this.add('word', v, 'payment app offered as an option in the UI', 'medium', where);
    });
    // UPI / wallet app ids used by a "pay with" picker ("gpay", "tez", "paytm", "phonepe", "amazonpay").
    // Short ids are common words, so they count only when two or more different ones sit in the app's own file.
    if (!/\.(framework|appex|bundle)\//i.test(where)) {
      const ids = new Map<string, string>();
      run(RE_PAY_APP_ID, (v) => {
        const k = v.toLowerCase().replace(/[^a-z]/g, '').replace(/^googlepay$/, 'gpay').replace(/^tez$/, 'gpay');
        if (!ids.has(k)) ids.set(k, v);
      });
      if (ids.size >= 2)
        for (const v of ids.values()) this.add('word', v, uiFile ? 'payment app offered as an option in the UI' : 'payment app id in the code (UPI / wallet app list)', 'medium', where);
    }
    run(RE_CONFIG_KEY, (v) =>
      this.add('config-key', v, 'config key for a payment page', new RegExp(`(${TOPUP})`, 'i').test(v) ? 'strong' : 'medium', where),
    );
    run(RE_SCREEN, (v) => this.add('screen', v, /Web|H5/.test(v) ? 'web top-up screen' : 'top-up screen', /Web|H5|Recharge|TopUp|Topup|Talktime|TalkTime|Cashier/.test(v) ? 'strong' : 'medium', where));
    run(RE_BRIDGE, (v) => this.add('bridge', v, 'web ↔ app payment callback', /recharge|topup|messageHandlers/i.test(v) ? 'strong' : 'medium', where));
    run(RE_GATE, (v) => this.add('gate', v, 'switch that can hide / swap payment during review', /audit|review|hide|web_?pay|third|other|alt/i.test(v) ? 'strong' : 'medium', where));
    // standalone top-up words (talktime / recharge / topup) even without a slash
    run(/(?<![A-Za-z])(talk-?time|re-?charge|top-?up|first-?recharge|chongzhi)(?![a-z])/gi, (v) => this.add('word', v.toLowerCase(), 'top-up word', 'medium', where), 50);
  }

  /** base64 ("aHR0cHM6Ly" = "https://"), percent-encoded and reversed URLs. */
  private scanEncoded(buf: Buffer, where: string) {
    const decodeAndClassify = (decoded: string, how: string) => {
      const m = decoded.match(/(?:https?:\/\/|www\.)[^\s"'<>\x00]{3,200}/i);
      if (!m) return;
      const url = m[0].startsWith('www.') ? `https://${m[0]}` : m[0];
      const host = (url.match(/^[a-z]+:\/\/([^/?#:]+)/i)?.[1] ?? '').toLowerCase();
      if (!/^[a-z0-9.-]+\.[a-z]{2,}$/.test(host) || !KNOWN_TLD.test(host) || BENIGN_URL_HOSTS.test(host) || CERT_HOST.test(host)) return;
      const c = classifyUrl(url);
      if (!c && /\.(framework|bundle)\//.test(where)) return; // SDK config URLs are not the app hiding anything
      this.noteHost(host);
      this.add('encoded-url', url, c ? `${how} → ${c.why}` : `${how} URL (hidden from plain-text scans)`, c ? 'strong' : 'medium', where);
    };
    for (const prefix of ['aHR0cHM6Ly', 'aHR0cDovL', 'd3d3L']) {
      let pos = 0;
      for (let n = 0; n < 50; n++) {
        const i = buf.indexOf(prefix, pos, 'latin1');
        if (i === -1) break;
        let j = i;
        while (j < buf.length && j - i < 400 && /[A-Za-z0-9+/=_-]/.test(String.fromCharCode(buf[j]!))) j++;
        pos = j;
        try {
          decodeAndClassify(Buffer.from(buf.toString('latin1', i, j).replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8'), 'base64');
        } catch {
          /* not base64 */
        }
      }
    }
    for (const prefix of ['https%3A%2F%2F', 'http%3A%2F%2F', 'https%3a%2f%2f']) {
      const i = buf.indexOf(prefix, 0, 'latin1');
      if (i === -1) continue;
      let j = i;
      while (j < buf.length && j - i < 400 && /[A-Za-z0-9%._~\-+]/.test(String.fromCharCode(buf[j]!))) j++;
      try {
        decodeAndClassify(decodeURIComponent(buf.toString('latin1', i, j)), 'percent-encoded');
      } catch {
        /* bad escape */
      }
    }
    for (const prefix of ['//:sptth', '//:ptth']) {
      const i = buf.indexOf(prefix, 0, 'latin1');
      if (i === -1) continue;
      let k = i;
      while (k > 0 && i - k < 200 && /[A-Za-z0-9._~\-/?=&%]/.test(String.fromCharCode(buf[k - 1]!))) k--;
      decodeAndClassify(buf.toString('latin1', k, i + prefix.length).split('').reverse().join(''), 'reversed');
    }
  }

  /** Info.plist LSApplicationQueriesSchemes → UPI / wallet apps the app can launch. */
  noteQueriedSchemes(schemes: string[], where: string) {
    for (const s of schemes) if (SCHEME_NAMES.test(s)) this.add('scheme', `${s}://`, 'declared in LSApplicationQueriesSchemes', 'strong', where);
  }

  result(): PaymentSignal[] {
    const rank = { strong: 0, medium: 1, weak: 2 } as const;
    return [...this.signals.values()].sort((a, b) => rank[a.strength] - rank[b.strength] || a.kind.localeCompare(b.kind));
  }

  hosts(): string[] {
    return [...this.firstPartyHosts.entries()].sort((a, b) => b[1] - a[1]).slice(0, 30).map(([h]) => h);
  }
}
