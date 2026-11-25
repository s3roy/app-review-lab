/**
 * Text / symbol rules that map to App Review guidelines. Each rule:
 *  - `needles`: cheap lowercase substrings — the regex only runs on chunks containing one
 *  - `scope`:   'ui'  = user-facing resources (.strings, JS bundles, HTML, JSON) outside SDK frameworks
 *               'app' = main executable + app resources (not embedded SDK frameworks)
 *               'all' = everything scanned, including frameworks
 *  - `mode`:    'flag' fires when found; 'presence' records that something required exists
 */
import type { GuidelineSection } from './types';

export type RuleScope = 'ui' | 'app' | 'all';
export type ContentRule = {
  id: string;
  section: GuidelineSection;
  guideline: string;
  title: string;
  scope: RuleScope;
  mode: 'flag' | 'presence';
  severity: 'fail' | 'warn' | 'info';
  needles: string[];
  re: RegExp;
  advice: string;
  /** Extra filter on the matched text. */
  accept?: (match: string) => boolean;
};

/** Wrap every rule in letter boundaries so "satta" never matches inside "assastat…". */
const r = (x: ContentRule): ContentRule => ({
  ...x,
  re: new RegExp(`(?<![A-Za-z])(?:${x.re.source})(?![a-z])`, x.re.flags),
});

export const CONTENT_RULES: ContentRule[] = [
  // ——— Review evasion ———
  r({
    id: 'geo-gate', section: 'performance', guideline: '2.3.1 Hidden features · region / reviewer detection', title: 'No reviewer / region detection',
    scope: 'app', mode: 'flag', severity: 'warn',
    needles: ['ip-api', 'ipinfo.io', 'ipapi.co', 'ipgeolocation', 'ipwho.is', 'freegeoip', 'geoplugin', 'extreme-ip', 'api.country.is', 'ifconfig.co', 'america/los_angeles', '17.0.0.0', 'mobilecountrycode', 'isocountrycode', 'is_china', 'ischina', 'is_india', 'isindia', 'country_switch', 'region_switch'],
    re: /(ip-api\.com|ipinfo\.io|ipapi\.co|ipgeolocation\.io|ipwho\.is|freegeoip\.\w+|geoplugin\.net|extreme-ip-lookup\.com|api\.country\.is|ifconfig\.co|America\/Los_Angeles|17\.0\.0\.0(\/8)?|mobileCountryCode|isoCountryCode|is_?china|is_?india|country_?switch|region_?switch)/gi,
    advice: 'IP-geolocation, Cupertino timezone, Apple IP range (17.0.0.0/8) or carrier-country checks are how apps show a "clean" build to reviewers in the US. Fine for legit localisation — but if they decide whether payment / content appears, Apple treats it as hidden functionality (2.3.1) and can terminate the account (5.6).',
  }),
  r({
    id: 'hotpatch', section: 'performance', guideline: '2.5.2 Downloaded code', title: 'No hot-patching frameworks',
    scope: 'all', mode: 'flag', severity: 'fail',
    needles: ['jpengine', 'jspatch', 'mangofix', 'ocrunner', 'rollout.io', 'wax_start', 'xlua', 'tolua', 'slua', 'dynamiccocoa', 'hotfix'],
    re: /(JPEngine|JSPatch|MangoFix|OCRunner|rollout\.io|wax_start|xlua|tolua|slua|DynamicCocoa|hotfix_?(url|patch|enable))/g,
    advice: 'Native code-push / method-swizzling engines change behaviour after review — explicit 2.5.2 rejection. (Expo Updates / CodePush JS updates are allowed if they do not change the app\'s primary purpose.)',
  }),
  r({
    id: 'ota-js', section: 'performance', guideline: '2.5.2 / 3.3.1(b) JS updates', title: 'Over-the-air JS updates',
    scope: 'all', mode: 'flag', severity: 'info',
    needles: ['codepush', 'exupdates', 'expo-updates', 'u.expo.dev', 'shorebird'],
    re: /(CodePush|codepush\.appcenter\.ms|EXUpdates|expo-updates|u\.expo\.dev|shorebird)/g,
    advice: 'OTA JS updates are allowed, but using them to switch on payment, features or content after approval is a 2.3.1 / 2.5.2 violation.',
  }),
  r({
    id: 'sideload', section: 'performance', guideline: '2.5.2 / 3.2.2 Other app stores', title: 'No sideload / other-store installs',
    scope: 'app', mode: 'flag', severity: 'fail',
    needles: ['itms-services', 'testflight.apple.com/join', '.apk', 'apkpure', 'altstore', 'appvalley', 'tutuapp', 'download our android', 'download android app'],
    re: /(itms-services:\/\/[^\s"'\x00]{0,80}|testflight\.apple\.com\/join\/\w+|https?:\/\/[^\s"'\x00]{1,120}\.apk\b|apkpure|altstore|appvalley|tutuapp|download (our )?android app)/gi,
    advice: 'Enterprise installs (itms-services), .apk links or third-party app stores are rejected; a TestFlight invite link left in a production build is a warning sign.',
  }),

  // ——— Business ———
  r({
    id: 'anti-steering', section: 'business', guideline: '3.1.1(a) / 3.1.3 Steering to web purchase', title: 'No "buy on our website" steering',
    scope: 'ui', mode: 'flag', severity: 'warn',
    needles: ['website', 'web site', 'our site', 'on web', 'browser'],
    re: /((cheaper|lower price|discount|save \d+ ?%?|best price)[^.\x00]{0,30}(on|at|via) (our )?(web ?site|site|web|browser)|(buy|purchase|recharge|subscribe|pay|top ?up)[^.\x00]{0,20}(on|at|via|from) (our )?(web ?site|site|web|browser)|visit (our )?(web ?site|site) to (buy|purchase|recharge|subscribe|pay|top ?up))/gi,
    advice: 'Outside the US storefront, telling users to buy digital goods on the web is a 3.1.1 rejection. In the US, links/buttons to web purchase are allowed since 2025.',
  }),
  r({
    id: 'loot-box', section: 'business', guideline: '3.1.1 Loot boxes · disclose odds', title: 'Randomised paid items disclose odds',
    scope: 'app', mode: 'flag', severity: 'warn',
    needles: ['lucky', 'gacha', 'loot', 'treasure', 'blind box', 'blindbox', 'spin', 'scratch', 'jackpot', 'mystery box'],
    re: /(lucky ?(draw|wheel|box|gift|spin|bag|chest)|gacha|loot ?box(es)?|treasure ?(box|chest)|blind ?box|spin (the )?wheel|scratch ?card|jackpot|mystery ?box)/gi,
    advice: 'Lucky gifts / wheels / boxes bought with coins must show odds before purchase (3.1.1), and must not be real-money gambling (5.3).',
  }),
  r({
    id: 'cash-out', section: 'business', guideline: '3.2.2 / 5.3 Real-money rewards', title: 'No cash-out of earned rewards',
    scope: 'app', mode: 'flag', severity: 'warn',
    needles: ['withdraw', 'cash out', 'cashout', 'redeem', 'earn money', 'earn real', 'payout'],
    re: /(withdraw(al)? (to|money|cash|balance|earnings)|cash ?out|redeem (to|for|into) (cash|paytm|upi|bank|wallet)|earn (real )?(money|cash)|payout to (bank|upi|paytm))/gi,
    advice: 'Paying users real money for activity / coins is restricted (3.2.2, 5.3). Host/creator payouts are fine if handled outside the app\'s IAP economy and disclosed.',
  }),
  r({
    id: 'incentivized-review', section: 'business', guideline: '5.6.1 / 3.2.2 Incentivised ratings', title: 'No rewards for ratings',
    scope: 'app', mode: 'flag', severity: 'warn',
    needles: ['5 star', '5-star', 'five star', 'rate us', 'rate 5'],
    re: /((rate|give)( us)? (5|five)[- ]stars?[^.\x00]{0,40}(coins?|reward|free|bonus|diamonds?)|(coins?|reward|free|bonus|diamonds?)[^.\x00]{0,30}(for|if you|when you) (rate|review)|rate us[^.\x00]{0,20}(get|earn|win))/gi,
    advice: 'Rewarding users for ratings or reviews is forbidden and can get the developer account removed.',
  }),
  r({
    id: 'loan', section: 'business', guideline: '3.2.2(x) Personal loans', title: 'Loan app requirements',
    scope: 'app', mode: 'flag', severity: 'warn',
    needles: ['loan', 'cibil', 'credit score'],
    re: /(instant loan|personal loan|loan app|get (a )?loan|loan amount|cibil|credit score)/gi,
    advice: 'Personal-loan apps must show full costs, keep APR ≤ 36 %, not require repayment within 60 days, and be published by the lender (organisation account).',
  }),
  r({
    id: 'mining', section: 'business', guideline: '3.1.5(ii) On-device mining', title: 'No crypto mining',
    scope: 'all', mode: 'flag', severity: 'fail',
    needles: ['stratum+tcp', 'xmrig', 'coinhive', 'cryptonight', 'minerd'],
    re: /(stratum\+tcp|xmrig|coinhive|cryptonight|minerd)/gi,
    advice: 'On-device cryptocurrency mining is banned.',
  }),

  // ——— Safety / content ———
  r({
    id: 'stranger-chat', section: 'safety', guideline: '1.2 UGC · random / stranger chat', title: 'Random video / stranger chat',
    scope: 'app', mode: 'flag', severity: 'warn',
    needles: ['random', 'stranger', '1v1', '1 v 1', '1-on-1', '1on1', 'omegle', 'video match'],
    re: /(random (video )?(chat|call|match|calling)|(chat|talk|video call) with strangers|strangers? (chat|video)|1 ?v ?1 (video )?(call|chat)|1-on-1 (video )?(call|chat)|1on1|omegle|video match(ing)?)/gi,
    advice: 'Apple calls out "Chatroulette-style experiences" under 1.2 — they can be removed without notice. Needs report + block + content filtering + published contact, and usually 17+.',
  }),
  r({
    id: 'adult', section: 'safety', guideline: '1.1.4 Sexual content', title: 'No sexual / adult content',
    scope: 'app', mode: 'flag', severity: 'warn',
    needles: ['sexy', 'hot girl', 'nude', 'naked', 'adult', '18+', 'private show', 'strip', 'bhabhi', 'desi girl', 'aunty', 'hookup', 'erotic', 'lonely girl', 'girlfriend'],
    re: /(sexy|hot (girls?|bhabhi|aunty|chat|video)|nude|naked|adult (chat|video|content|call)|18\+ ?(only|chat|video|call|live)|private show|strip ?(chat|show|tease)|bhabhi|desi (girls?|bhabhi)|aunty|hookup|erotic|lonely girls?|virtual girlfriend)/gi,
    advice: '"Overtly sexual" content and paid video calls marketed around sexuality are rejected under 1.1.4; companion/talktime apps get extra scrutiny.',
  }),
  r({
    id: 'gambling', section: 'legal', guideline: '5.3.3 / 5.3.4 Real-money gaming', title: 'Real-money gaming',
    scope: 'app', mode: 'flag', severity: 'warn',
    needles: ['teen patti', 'teenpatti', 'rummy', 'andar bahar', 'poker', 'casino', 'betting', 'satta', 'matka', 'lottery', 'real money', 'fantasy cricket', 'dream11'],
    re: /(teen ?patti|rummy|andar ?bahar|poker|casino|betting|bet now|satta|matka|lottery|real ?money (game|gaming|cash)|fantasy (cricket|league|sports)|dream11)/gi,
    advice: 'Real-money gaming needs licences per region, geo-restriction, a free app, an organisation account, and cannot use IAP for credits.',
  }),
  r({
    id: 'kyc', section: 'legal', guideline: '5.1.1 Sensitive identity data', title: 'Government ID / KYC collection',
    scope: 'app', mode: 'flag', severity: 'info',
    needles: ['aadhaar', 'aadhar', 'pan card', 'kyc', 'voter id', 'passport number'],
    re: /(aadhaa?r|pan card|kyc|voter id|passport number)/gi,
    advice: 'Collecting ID documents must be essential to the feature, explained in the privacy policy, and declared in the App Privacy label.',
  }),

  // ——— Completeness / metadata ———
  r({
    id: 'android-mention', section: 'performance', guideline: '2.3.10 Other platforms', title: 'No Android / Google Play mentions',
    scope: 'ui', mode: 'flag', severity: 'warn',
    needles: ['google play', 'play store', 'android'],
    re: /(google play|play store|on android|android (app|users|version|phone|device)|download (on|for) android)/gi,
    advice: 'Mentioning Android or Google Play in the app or metadata is a frequent 2.3.10 rejection.',
  }),
  r({
    id: 'beta-mention', section: 'performance', guideline: '2.2 Beta / demo', title: 'No beta / demo / coming-soon wording',
    scope: 'ui', mode: 'flag', severity: 'warn',
    needles: ['beta', 'test build', 'demo version', 'trial version', 'coming soon'],
    re: /(beta (version|build|release|app)|test build|demo version|trial version|coming soon)/gi,
    advice: 'Beta/demo language and "coming soon" placeholders read as an incomplete app (2.1 / 2.2). Use TestFlight for betas.',
  }),
  r({
    id: 'placeholder', section: 'performance', guideline: '2.1 / 2.3.3 Placeholder content', title: 'No placeholder text',
    scope: 'ui', mode: 'flag', severity: 'warn',
    needles: ['lorem ipsum', 'todo', 'fixme', 'placeholder', 'test test', 'asdfgh', 'sample text'],
    re: /(lorem ipsum|\bTODO\b|\bFIXME\b|placeholder text|test test|asdfgh|sample text)/g,
    advice: 'Placeholder or test text visible to reviewers triggers 2.1 (incomplete).',
  }),
  r({
    id: 'dev-endpoints', section: 'performance', guideline: '2.1 Backend reachable', title: 'No dev / staging servers',
    scope: 'app', mode: 'flag', severity: 'warn',
    needles: ['localhost', '127.0.0.1', '10.0.2.2', '192.168.', 'ngrok', 'trycloudflare', 'loca.lt', 'staging', '-dev.', 'dev.', 'uat.', 'qa.'],
    re: /https?:\/\/(localhost|127\.0\.0\.1|10\.0\.2\.2|192\.168\.\d+\.\d+|[\w.-]*(ngrok(-free)?\.(io|app|dev)|trycloudflare\.com|loca\.lt)|[\w-]*(staging|stage|dev|test|qa|uat)[\w-]*\.[\w.-]+\.[a-z]{2,})[^\s"'\x00]{0,60}/gi,
    advice: 'A release build pointing at localhost / staging / tunnels fails for App Review (2.1). Make sure production uses the live API.',
    accept: (m) => {
      const host = (m.match(/^https?:\/\/([^/?#:]+)/i)?.[1] ?? '').toLowerCase();
      if (/^(localhost|127\.0\.0\.1|10\.0\.2\.2|192\.168\.)/.test(host) || /ngrok|trycloudflare|loca\.lt/.test(host)) return true;
      if (/(googleapis|google|firebase|facebook|apple|adjust|livekit|tencent|qcloud|whyrtc|zego|amazonaws|cloudfront)\./.test(host)) return false;
      return host.split('.').slice(0, -2).some((l) => /^(dev|staging|stage|test|qa|uat|sandbox)(\d*|-.+)$|-(dev|staging|stage|test|qa|uat)$/.test(l));
    },
  }),

  // ——— Required things (presence) ———
  r({
    id: 'has-account-deletion', section: 'legal', guideline: '5.1.1(v) Account deletion', title: 'In-app account deletion',
    scope: 'all', mode: 'presence', severity: 'warn',
    needles: ['delete', 'deactivate', 'close my account', 'remove account', 'deletion'],
    re: /(delete ?(my |your )?account|deleteAccount|delete_account|account ?deletion|deactivate ?(my |your )?account|close (my |your )?account|remove ?(my |your )?account|deleteUser|delete_user)/gi,
    advice: 'Apps that let users create an account must let them start account deletion inside the app.',
  }),
  r({
    id: 'has-restore', section: 'business', guideline: '3.1.1 Restore purchases', title: 'Restore Purchases',
    scope: 'all', mode: 'presence', severity: 'warn',
    needles: ['restore'],
    re: /(restoreCompletedTransactions|restorePurchases|restore purchases?|restore_purchases|AppStore\.sync|restoreTransactions)/gi,
    advice: 'Non-consumables and subscriptions need a visible Restore Purchases control.',
  }),
  r({
    id: 'has-privacy-link', section: 'legal', guideline: '5.1.1(i) Privacy policy in app', title: 'Privacy policy link in app',
    scope: 'app', mode: 'presence', severity: 'warn',
    needles: ['privacy'],
    re: /(https?:\/\/[^\s"'\x00]{1,80}privacy[^\s"'\x00]{0,40}|privacy policy|privacy_policy|privacyPolicy)/gi,
    advice: 'A privacy policy must be reachable inside the app, not only on the store page.',
  }),
  r({
    id: 'has-terms-link', section: 'business', guideline: '3.1.2 Subscriptions · terms', title: 'Terms of use / EULA link',
    scope: 'app', mode: 'presence', severity: 'warn',
    needles: ['terms', 'eula'],
    re: /(https?:\/\/[^\s"'\x00]{1,80}(terms|tos|eula)[^\s"'\x00]{0,40}|terms of (use|service)|terms_of_use|termsOfUse|\bEULA\b)/gi,
    advice: 'Auto-renewing subscriptions must show Terms of Use (EULA) and privacy links in the purchase flow.',
  }),
  r({
    id: 'has-subscription', section: 'business', guideline: '3.1.2 Subscriptions', title: 'Subscription code',
    scope: 'all', mode: 'presence', severity: 'info',
    needles: ['subscription', 'autorenew', 'auto-renew'],
    re: /(subscriptionPeriod|SubscriptionInfo|subscriptionGroup|autoRenew|auto-renew(able|ing)?|isAutoRenewable)/gi,
    advice: '',
  }),

  // ——— Frameworks that change requirements ———
  r({
    id: 'idfa', section: 'legal', guideline: '5.1.2 Tracking · IDFA', title: 'IDFA access',
    scope: 'all', mode: 'presence', severity: 'info',
    needles: ['advertisingidentifier', 'asidentifiermanager'],
    re: /(advertisingIdentifier|ASIdentifierManager)/g,
    advice: '',
  }),
  r({
    id: 'ad-sdk', section: 'legal', guideline: '5.1.2 / 1.3 Ad & attribution SDKs', title: 'Ad / attribution SDKs',
    scope: 'all', mode: 'presence', severity: 'info',
    needles: ['googlemobileads', 'gadmobileads', 'applovin', 'unityads', 'ironsource', 'fbaudiencenetwork', 'mtgsdk', 'mintegral', 'pagadsdk', 'buadsdk', 'vungle', 'inmobi', 'chartboost', 'adcolony', 'appsflyer', 'adjustsdk', 'adjust.com', 'branch.io', 'kochava', 'singular'],
    re: /(GoogleMobileAds|GADMobileAds|AppLovinSDK|ALSdk|UnityAds|IronSource|FBAudienceNetwork|MTGSDK|Mintegral|PAGAdSDK|BUAdSDK|VungleSDK|InMobiSDK|Chartboost|AdColony|AppsFlyerLib|AdjustSdk|adjust\.com|branch\.io|Kochava|SingularSDK)/g,
    advice: '',
  }),
  r({
    id: 'vpn', section: 'legal', guideline: '5.4 VPN apps', title: 'VPN / packet tunnel',
    scope: 'all', mode: 'flag', severity: 'info',
    needles: ['nevpnmanager', 'nepackettunnelprovider', 'netunnelprovidermanager'],
    re: /(NEVPNManager|NEPacketTunnelProvider|NETunnelProviderManager)/g,
    advice: 'VPN apps must use NEVPNManager, be published by an organisation account, and disclose data use clearly.',
  }),
  r({
    id: 'callkit', section: 'legal', guideline: '5.0 Legal · China storefront', title: 'CallKit',
    scope: 'all', mode: 'flag', severity: 'info',
    needles: ['cxprovider'],
    re: /(CXProvider)/g,
    advice: 'CallKit must be disabled for users on the China storefront (MIIT rule) or the app is rejected there.',
  }),
];

export type RuleHit = { id: string; samples: string[]; files: string[] };

export type FileClass = { framework: boolean; ui: boolean };

export function classifyFile(where: string): FileClass {
  const framework = /\.(framework|appex|bundle)\//i.test(where);
  const ui = !framework && /\.(strings|stringsdict|js|jsbundle|hbc|html?|json|txt|xml|nib)$/i.test(where);
  return { framework, ui };
}

export class RuleScanner {
  hits = new Map<string, RuleHit>();

  scan(text: string, lower: string, where: string) {
    const fc = classifyFile(where);
    for (const rule of CONTENT_RULES) {
      if (rule.scope === 'ui' && !fc.ui) continue;
      if (rule.scope === 'app' && fc.framework) continue;
      if (!rule.needles.some((n) => lower.includes(n))) continue;
      const hit = this.hits.get(rule.id);
      if (hit && hit.samples.length >= 6 && hit.files.length >= 4) continue;
      rule.re.lastIndex = 0;
      let m: RegExpExecArray | null;
      let n = 0;
      while ((m = rule.re.exec(text)) && n++ < 40) {
        if (rule.accept && !rule.accept(m[0])) continue;
        const h = this.hits.get(rule.id) ?? { id: rule.id, samples: [], files: [] };
        this.hits.set(rule.id, h);
        const sample = context(text, m.index, m[0].length);
        if (h.samples.length < 6 && !h.samples.some((s) => s.toLowerCase().includes(m![0].toLowerCase()))) h.samples.push(sample);
        if (h.files.length < 4 && !h.files.includes(where)) h.files.push(where);
        if (h.samples.length >= 6) break;
      }
    }
  }

  result(): RuleHit[] {
    return [...this.hits.values()];
  }
}

/** The match with a little surrounding printable text, so a human can judge it. */
function context(text: string, i: number, len: number): string {
  const clean = (s: string) => s.replace(/[^\x20-\x7e]+/g, ' ').replace(/\s+/g, ' ');
  const before = clean(text.slice(Math.max(0, i - 40), i)).split(' ').slice(-5).join(' ');
  const after = clean(text.slice(i + len, i + len + 40)).split(' ').slice(0, 5).join(' ');
  return `${before} «${clean(text.slice(i, i + len))}» ${after}`.trim().slice(0, 160);
}
