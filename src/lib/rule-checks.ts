import { CONTENT_RULES } from './content-rules';
import type { BinaryFindings, CheckResult, SubmissionMeta } from './types';

const where = (files: string[]) => (files.length ? ` Found in ${files.slice(0, 3).join(', ')}${files.length > 3 ? ' …' : ''}.` : '');
const quote = (samples: string[], n = 4) => samples.slice(0, n).map((s) => `"${s}"`).join(' · ');

/** Checks derived from content rules + combinations of findings. */
export function ruleChecks(b: BinaryFindings, meta?: SubmissionMeta): CheckResult[] {
  const out: CheckResult[] = [];
  const hits = new Map((b.ruleHits ?? []).map((h) => [h.id, h]));
  const has = (id: string) => hits.has(id);
  const strongPay = (b.paymentSignals ?? []).some((s) => s.kind !== 'gate' && s.strength === 'strong');
  const attString = b.usageDescriptionKeys.includes('NSUserTrackingUsageDescription');
  const appManifest = b.privacyManifests.find((p) => !/\.framework$/i.test(p.bundle));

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

  // 4) Cleartext first-party endpoints
  const http = (b.webUrls ?? []).filter((u) => u.url.startsWith('http://'));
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
