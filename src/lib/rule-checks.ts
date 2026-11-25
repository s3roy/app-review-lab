import { CONTENT_RULES } from './content-rules';
import { sameApp } from './config-schema';
import type { BinaryFindings, CheckResult, SubmissionMeta } from './types';

const where = (files: string[]) => (files.length ? ` Found in ${files.slice(0, 3).join(', ')}${files.length > 3 ? ' …' : ''}.` : '');
const quote = (samples: string[], n = 4) => samples.slice(0, n).map((s) => `"${s}"`).join(' · ');

/** Checks derived from content rules + combinations of findings. */
export function ruleChecks(b: BinaryFindings, meta?: SubmissionMeta): CheckResult[] {
  const out: CheckResult[] = [];
  const hits = new Map((b.ruleHits ?? []).map((h) => [h.id, h]));
  // Linked system frameworks are exact evidence for these rules (import tables beat string matches)
  for (const [fw, rule] of [['AdSupport', 'idfa'], ['CallKit', 'callkit'], ['NetworkExtension', 'vpn']] as const) {
    const l = (b.linkedApis ?? []).find((x) => x.framework === fw);
    if (!l) continue;
    const h = hits.get(rule) ?? { id: rule, samples: [], files: [] };
    h.samples = [`links ${fw}.framework (${l.by.slice(0, 3).join(', ')})`, ...h.samples];
    for (const w of l.by) if (!h.files.includes(w)) h.files.push(w);
    hits.set(rule, h);
  }
  // "isoCountryCode" / "mobileCountryCode" only read the SIM country through CoreTelephony (CTCarrier).
  // Without it they are just a model property (phone-number country pickers) — not region detection.
  const geo = hits.get('geo-gate');
  if (geo) {
    const tele = (b.linkedApis ?? []).some((x) => x.framework === 'CoreTelephony' && x.by.some((w) => !/\.framework/i.test(w)));
    // The CTCarrier selectors are spelled exactly isoCountryCode / mobileCountryCode; "ISOcountryCode" etc. are app properties
    const carrier = (s: string) => /«\s*(iso|mobile)country_?code\s*»/i.test(s);
    const realSelector = (s: string) => /«\s*(isoCountryCode|mobileCountryCode)\s*»/.test(s);
    geo.samples = geo.samples.filter((s) => !carrier(s) || (tele && realSelector(s)));
    if (!geo.samples.length) hits.delete('geo-gate');
  }
  const has = (id: string) => hits.has(id);
  const strongPay = (b.paymentSignals ?? []).some((s) => s.kind !== 'gate' && s.strength === 'strong');
  const attString = b.usageDescriptionKeys.includes('NSUserTrackingUsageDescription');
  const appManifest = b.privacyManifests.find((p) => !/\.framework$/i.test(p.bundle));

  // 0) Server-config flags: decoy app, virtual currency, and evidence for cash-out / betting / random chat
  const flags = b.configFlags ?? [];
  const byCat = (c: string) => flags.filter((f) => f.category === c);
  const names = (xs: { name: string }[], n = 10) => xs.slice(0, n).map((x) => x.name).join(', ') + (xs.length > n ? ` +${xs.length - n}` : '');
  const mergeInto = (ruleId: string, cats: string[]) => {
    const extra = flags.filter((f) => cats.includes(f.category));
    if (!extra.length) return;
    const h = hits.get(ruleId) ?? { id: ruleId, samples: [], files: [] };
    h.samples = [...h.samples, `server config: ${names(extra, 8)}`];
    for (const f of extra) for (const w of f.files) if (!h.files.includes(w)) h.files.push(w);
    hits.set(ruleId, h);
  };
  mergeInto('cash-out', ['cash-out']);
  mergeInto('gambling', ['betting']);
  mergeInto('stranger-chat', ['random-chat']);

  const decoy = byCat('decoy');
  const mainName = meta?.appName || b.info?.displayName || '';
  const otherNames = (b.identityNames ?? []).filter((n) => mainName && !sameApp(n.name, mainName) && !(b.info?.displayName && sameApp(n.name, b.info.displayName)));
  const legalOther = otherNames.filter((n) => /title|file name/.test(n.source));
  if (decoy.length) {
    const strong = decoy.filter((d) => d.strength === 'strong');
    out.push({
      id: '2.3.1-decoy',
      section: 'performance',
      guideline: '2.3.1 Hidden features · decoy app',
      title: 'No server switch between a decoy and the real app',
      status: strong.length || otherNames.length ? 'fail' : 'warn',
      detail: `Server-config switches: ${names(decoy)} (in ${decoy[0]!.files[0]}).${
        otherNames.length ? ` The build also names other apps: ${[...new Set(otherNames.map((n) => n.name))].join(', ')} (see identity check).` : ''
      }${
        (b.screens ?? []).length
          ? ` Native screens compiled into the app (what a reviewer sees when the switch is off): ${(b.screens ?? []).slice(0, 14).map((sc) => sc.name).join(', ')}${(b.screens ?? []).length > 14 ? ' …' : ''}.`
          : ''
      } Showing App Review one app and users another is the most serious violation — Apple removes the app and usually terminates the developer account (2.3.1, 5.6). Ship one experience; if a flag is for something innocent (maintenance mode, A/B test), explain it in review notes.`,
      automatable: 'partial',
    });
  }
  const grouped = [...new Set(otherNames.map((n) => n.name))].map((nm) => {
    const src = otherNames.filter((n) => n.name === nm).map((n) => n.source);
    return `"${nm}" (${src.length > 2 ? `${src.slice(0, 2).join(', ')} +${src.length - 2} more` : src.join(', ')})`;
  });
  if (otherNames.length) {
    out.push({
      id: '2.3.7-identity',
      section: legalOther.length ? 'legal' : 'performance',
      guideline: legalOther.length ? '5.1.1(i) Privacy policy names another app' : '2.3.7 / 2.3.1 Consistent app identity',
      title: 'Build only refers to this app',
      status: legalOther.length || decoy.length ? 'fail' : 'warn',
      detail: `App is "${mainName}", but the build also calls itself: ${grouped.join(' · ')}. ${
        legalOther.length ? 'The bundled privacy policy / terms are for a different app — the policy must describe this app. ' : ''
      }Purpose strings naming another app are rejected under 5.1.1, and reused-template builds are rejected as spam / copycats (4.3).`,
      automatable: 'partial',
    });
  }

  const currency = [...byCat('currency'), ...byCat('unlock')];
  if (currency.length) {
    const payChannel = byCat('pay-channel');
    const storeKitPay = b.stringsHits.paymentHints.some((h) => /StoreKit|SKPayment|RevenueCat/i.test(h));
    out.push({
      id: '3.1.1-currency',
      section: 'business',
      guideline: '3.1.1 Virtual currency',
      title: 'Coins / talktime / unlocks sold only via IAP',
      status: payChannel.length || strongPay ? 'fail' : storeKitPay ? 'info' : 'warn',
      detail: `Virtual-currency economy in server config: ${names(currency, 12)}.${
        payChannel.length ? ` Payment route is switchable: ${names(payChannel)} — coins, talktime, unlocks and VIP must be bought with IAP, not Razorpay / UPI / web checkout.` : ''
      }${storeKitPay ? ' StoreKit is present.' : ' No StoreKit purchase code found.'} Digital currency and pay-to-unlock features must use In-App Purchase (3.1.1).`,
      automatable: 'partial',
    });
  }

  // 1) Every "flag" rule that matched becomes a check with samples + files
  for (const rule of CONTENT_RULES.filter((r) => r.mode === 'flag')) {
    const h = hits.get(rule.id);
    if (!h) continue;
    let status = rule.severity;
    let extra = '';
    if (rule.id === 'geo-gate' && strongPay) {
      status = 'fail';
      extra = ' Combined with the payment signals in this build, this looks like reviewer-aware payment switching.';
    }
    if (rule.id === 'stranger-chat' && !meta?.hasUgc) extra = ' Not declared as user-generated content on the form.';
    out.push({
      id: rule.id,
      section: rule.section,
      guideline: rule.guideline,
      title: rule.title,
      status,
      detail: `${quote(h.samples)}.${where(h.files)} ${rule.advice}${extra}`,
      automatable: 'partial',
    });
  }

  // 2) Required things that are missing
  const loginLikely =
    Boolean(meta?.hasLogin) ||
    b.stringsHits.loginSdkHints.length > 0 ||
    (b.loginProviders?.length ?? 0) > 0 ||
    Boolean(b.provisioning?.entitlements.includes('com.apple.developer.applesignin'));
  if (loginLikely) {
    const h = hits.get('has-account-deletion');
    out.push({
      id: '5.1.1-delete',
      section: 'legal',
      guideline: '5.1.1(v) Account deletion',
      title: 'In-app account deletion',
      status: h ? 'pass' : 'warn',
      detail: h
        ? `Deletion flow found: ${quote(h.samples, 2)}.${where(h.files)}`
        : 'App has sign-in but no "delete account" text or API was found. Apple rejects apps that only offer deactivation or email requests — deletion must start in the app.',
      automatable: 'partial',
    });
  }

  const storeKit = b.stringsHits.paymentHints.some((h) => /StoreKit|SKPayment|RevenueCat/i.test(h));
  if (meta?.hasIap || (storeKit && has('has-subscription'))) {
    const h = hits.get('has-restore');
    out.push({
      id: '3.1.1-restore',
      section: 'business',
      guideline: '3.1.1 Restore purchases',
      title: 'Restore Purchases available',
      status: h ? 'pass' : 'warn',
      detail: h
        ? `Restore found: ${quote(h.samples, 2)}.${where(h.files)}`
        : 'IAP is used but no restore call (restoreCompletedTransactions / AppStore.sync / restorePurchases) was found. Non-consumables and subscriptions need a Restore button.',
      automatable: 'partial',
    });
  }

  if (has('has-subscription')) {
    const t = hits.get('has-terms-link');
    out.push({
      id: '3.1.2-terms',
      section: 'business',
      guideline: '3.1.2 Subscriptions · terms',
      title: 'Terms of Use / EULA link',
      status: t ? 'pass' : 'warn',
      detail: t
        ? `Terms found: ${quote(t.samples, 2)}.${where(t.files)}`
        : 'Auto-renewing subscription code found but no Terms of Use / EULA link. The paywall must show price, period, terms and privacy links.',
      automatable: 'partial',
    });
  }

  {
    const p = hits.get('has-privacy-link');
    out.push({
      id: '5.1.1-privacy-link',
      section: 'legal',
      guideline: '5.1.1(i) Privacy policy in app',
      title: 'Privacy policy reachable in app',
      status: p ? 'pass' : 'warn',
      detail: p ? `Privacy link found: ${quote(p.samples, 2)}.${where(p.files)}` : 'No privacy-policy URL or text found in the app. It must be accessible inside the app.',
      automatable: 'partial',
    });
  }

  // 3) Tracking: IDFA / ad SDKs vs ATT + manifest
  const idfa = hits.get('idfa');
  if (idfa) {
    out.push({
      id: '5.1.2-idfa',
      section: 'legal',
      guideline: '5.1.2 Tracking · IDFA',
      title: 'IDFA only after ATT prompt',
      status: attString ? 'pass' : 'fail',
      detail: attString
        ? `IDFA APIs present and NSUserTrackingUsageDescription is set.${where(idfa.files)} Make sure ATTrackingManager.requestTrackingAuthorization runs before any SDK reads it.`
        : `Code reads the advertising identifier but there is no NSUserTrackingUsageDescription — Apple rejects apps that can access IDFA without the ATT prompt. Evidence: ${quote(idfa.samples, 2)}.${where(idfa.files)}`,
      automatable: 'full',
    });
  }
  const ads = hits.get('ad-sdk');
  if (ads) {
    const sdks = [...new Set(ads.samples.map((s) => s.match(/«(.+?)»/)?.[1] ?? s))];
    const problems: string[] = [];
    if (meta?.kidsCategory) problems.push('Kids Category apps may not include third-party ad or analytics SDKs (1.3)');
    if (appManifest && appManifest.tracking === false) problems.push('manifest says NSPrivacyTracking = false while ad/attribution SDKs are embedded — check each SDK\'s own manifest and your App Privacy answers');
    if (!attString) problems.push('no ATT prompt string — SDKs must run in non-tracking mode');
    out.push({
      id: '5.1.2-ad-sdk',
      section: 'legal',
      guideline: '5.1.2 / 1.3 Ad & attribution SDKs',
      title: 'Ad SDKs match privacy declarations',
      status: meta?.kidsCategory ? 'fail' : problems.length ? 'warn' : 'pass',
      detail: `Ad / attribution SDKs: ${sdks.join(', ')}.${where(ads.files)} ${problems.length ? `${problems.join('; ')}.` : 'ATT string present.'}`,
      automatable: 'partial',
    });
  }

  // 3b) Placeholder Associated Domains
  const placeholder = (b.associatedDomains ?? []).filter((d) => /:(\*\.)?(example\.(com|org|net)|yourdomain\.com|domain\.com)$/i.test(d));
  if (placeholder.length) {
    out.push({
      id: 'associated-domains',
      section: 'performance',
      guideline: '2.1 Associated Domains',
      title: 'Associated Domains are real',
      status: 'warn',
      detail: `Entitlements still use a placeholder: ${placeholder.join(', ')}. Universal Links / password autofill will not work — set your real domain or remove the capability.`,
      automatable: 'full',
    });
  }

  // 4) Cleartext first-party endpoints
  const http = (b.webUrls ?? []).filter((u) => u.url.startsWith('http://') && u.files.some((f) => !/\.(framework|bundle)\//.test(f)) && !/^http:\/\/(crl|ocsp|pki|certs?)\d*\./i.test(u.url));
  if (http.length) {
    out.push({
      id: 'cleartext-http',
      section: 'legal',
      guideline: '5.1 / ATS Cleartext endpoints',
      title: 'First-party URLs use HTTPS',
      status: b.info?.atsArbitraryLoads || (b.info?.atsExceptionDomains?.length ?? 0) > 0 ? 'warn' : 'info',
      detail: `${http.length} http:// URL(s): ${http.slice(0, 5).map((u) => `${u.url} (in ${u.files[0]})`).join(' · ')}. Login, payment and personal data must go over HTTPS.`,
      automatable: 'full',
    });
  }

  // 5) Thin web wrapper (4.2)
  const webview = (b.webViewHints ?? []).length > 0;
  const exeMB = (b.executableBytes ?? 0) / 1024 ** 2;
  const domains = b.webDomains?.length ?? 0;
  if (webview && exeMB > 0 && exeMB < 6 && b.sdks.length <= 3 && domains <= 3) {
    out.push({
      id: '4.2-wrapper',
      section: 'design',
      guideline: '4.2 Minimum functionality',
      title: 'Not a thin web wrapper',
      status: 'warn',
      detail: `Small executable (${exeMB.toFixed(1)} MB), ${b.sdks.length} framework(s), WebView present and ${domains} first-party domain(s) — looks like a packaged website. Apple rejects apps that are mainly a web view without native features (4.2 / 4.2.2).`,
      automatable: 'partial',
    });
  }

  return out;
}
