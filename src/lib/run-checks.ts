import { THIRD_PARTY_LOGINS } from './apple-rules';
import type {
  AnalyzeResponse,
  BinaryFindings,
  CheckResult,
  SubmissionMeta,
} from './types';
import { binaryChecks } from './binary-checks';

function add(
  checks: CheckResult[],
  partial: Omit<CheckResult, 'status'> & { status: CheckResult['status'] },
) {
  checks.push(partial);
}

/**
 * Score = 100 minus points per issue, floored at 0.
 *  fail: 20 for App Store Connect upload blockers (build is rejected before review), 12 for review-guideline fails
 *  warn: 3 when fully automatable, 1 when partial, 0 for checks that always need a human (they warn on every app)
 */
const UPLOAD_BLOCKERS = /^(ITMS-|sdk$|signing$|launch$|size$)/;
const OBFUSCATION_POINTS: Record<string, number> = { 'obfuscation-encrypted': 20, 'obfuscation-likely': 15, 'obfuscation-possible': 5 };
/** Checks whose "pass" only means "nothing readable was found" — unknown when the binary is obfuscated / encrypted. */
const STRING_BASED = new Set([
  '1.1', '2.5.1', '3.1.1', '4.8', '5.1-secrets', 'ITMS-90683', 'ITMS-90809', '3.1.1-web', '2.3.1-gate', 'ITMS-91053',
  '2.3.1-reviewer', '3.1.1-payment-apps', '2.5.2-remote-code', '2.3.1-hidden-screens', '5.1.1-delete', '3.1.1-restore', '3.1.2-terms', '5.1.1-privacy-link', '5.1.2-idfa', '5.1.2-ad-sdk',
]);
function penalty(c: CheckResult): number {
  if (c.id in OBFUSCATION_POINTS) return OBFUSCATION_POINTS[c.id]!;
  if (c.status === 'fail') return UPLOAD_BLOCKERS.test(c.id) ? 20 : 12;
  if (c.status === 'warn') return c.automatable === 'full' ? 3 : c.automatable === 'partial' ? 1 : 0;
  return 0;
}

export function runChecks(
  meta: SubmissionMeta,
  binary: BinaryFindings | null,
): AnalyzeResponse {
  const checks: CheckResult[] = [];

  // —— Safety ——
  add(checks, {
    id: '1.5',
    section: 'safety',
    guideline: '1.5 Developer Information',
    title: 'Support / contact URL',
    status: meta.supportUrl?.startsWith('http') ? 'pass' : 'fail',
    detail: meta.supportUrl?.startsWith('http')
      ? `Support URL provided: ${meta.supportUrl}`
      : 'Add a working Support URL with contact info before submission.',
    automatable: 'full',
  });

  add(checks, {
    id: '1.1',
    section: 'safety',
    guideline: '1.1 Objectionable Content',
    title: 'Static content scan',
    status: binary?.stringsHits.objectionableHints.length
      ? 'warn'
      : binary
        ? 'pass'
        : 'info',
    detail: binary?.stringsHits.objectionableHints.length
      ? `Flagged strings: ${binary.stringsHits.objectionableHints.join(', ')}. Human review required.`
      : binary
        ? 'No crude keyword hits in sampled binary strings.'
        : 'Upload an IPA for string heuristics.',
    automatable: 'partial',
  });

  add(checks, {
    id: '1.2',
    section: 'safety',
    guideline: '1.2 User-Generated Content',
    title: 'UGC safeguards declared',
    status: !meta.hasUgc
      ? 'pass'
      : 'warn',
    detail: meta.hasUgc
      ? 'UGC app: confirm filter, report, block, and published contact are implemented (device/human check).'
      : 'Not marked as UGC.',
    automatable: 'partial',
  });

  add(checks, {
    id: '1.3',
    section: 'safety',
    guideline: '1.3 Kids Category',
    title: 'Kids Category restrictions',
    status: !meta.kidsCategory
      ? 'pass'
      : binary?.stringsHits.paymentHints.some((h) =>
            /stripe|paypal|braintree|revenuecat/i.test(h),
          )
        ? 'fail'
        : 'warn',
    detail: meta.kidsCategory
      ? 'Kids Category: no third-party ads/analytics / no outbound links without parental gate. Verify on device.'
      : 'Not in Kids Category.',
    automatable: 'partial',
  });

  add(checks, {
    id: '1.4.1',
    section: 'safety',
    guideline: '1.4.1 Physical Harm / Medical',
    title: 'Medical claims',
    status: meta.medicalClaims ? 'warn' : 'pass',
    detail: meta.medicalClaims
      ? 'Medical apps need accuracy disclosures and may need regulatory docs linked in review notes.'
      : 'No medical claims declared.',
    automatable: 'partial',
  });

  // —— Performance ——
  add(checks, {
    id: '2.1a',
    section: 'performance',
    guideline: '2.1 App Completeness',
    title: 'Demo access for login apps',
    status: !meta.hasLogin
      ? 'pass'
      : meta.demoAccount && meta.demoPassword
        ? 'pass'
        : 'fail',
    detail: !meta.hasLogin
      ? 'No login required.'
      : meta.demoAccount && meta.demoPassword
        ? 'Demo account provided for App Review.'
        : 'Login apps must provide demo credentials or a full demo mode.',
    automatable: 'full',
  });

  add(checks, {
    id: '2.1-binary',
    section: 'performance',
    guideline: '2.1 App Completeness',
    title: 'IPA / app bundle present',
    status: !binary
      ? 'info'
      : binary.isZip && (binary.appBundles.length > 0 || binary.hasInfoPlist)
        ? 'pass'
        : binary.isZip
          ? 'warn'
          : 'fail',
    detail: !binary
      ? 'No binary uploaded — metadata-only review.'
      : binary.appBundles.length
        ? `Found app bundle(s): ${binary.appBundles.slice(0, 3).join(', ')}`
        : binary.parseNotes.join(' ') || 'Archive structure looks incomplete.',
    automatable: 'full',
  });

  add(checks, {
    id: '2.3.7',
    section: 'performance',
    guideline: '2.3.7 Accurate Metadata',
    title: 'App name length ≤ 30',
    status: meta.appName.trim().length === 0
      ? 'fail'
      : meta.appName.trim().length <= 30
        ? 'pass'
        : 'fail',
    detail: `Name is ${meta.appName.trim().length} characters.`,
    automatable: 'full',
  });

  add(checks, {
    id: '2.5.1',
    section: 'performance',
    guideline: '2.5.1 Public APIs',
    title: 'Private API heuristics',
    status: binary?.stringsHits.privateApiHints.length ? 'warn' : binary ? 'pass' : 'info',
    detail: binary?.stringsHits.privateApiHints.length
      ? `Possible private API strings: ${binary.stringsHits.privateApiHints.join(', ')}`
      : binary
        ? 'No common private-API string hits in sample.'
        : 'Upload IPA to scan.',
    automatable: 'full',
  });

  add(checks, {
    id: '2.5.4',
    section: 'performance',
    guideline: '2.5.4 Background Modes',
    title: 'Background modes declared',
    status: binary
      ? binary.backgroundModes.length
        ? 'info'
        : 'pass'
      : 'info',
    detail: binary?.backgroundModes.length
      ? `UIBackgroundModes: ${binary.backgroundModes.join(', ')} — must match real use (VoIP, audio, location, etc.).`
      : binary
        ? 'No background modes found in Info.plist sample.'
        : 'Upload IPA to inspect background modes.',
    automatable: 'partial',
  });

  add(checks, {
    id: '2.5.19',
    section: 'performance',
    guideline: '2.5.19 Hidden Features',
    title: 'Undocumented / dormant features',
    status: 'warn',
    detail: 'Cannot fully prove absence of hidden features statically — needs live review notes + device walkthrough.',
    automatable: 'human',
  });

  // —— Business ——
  const pay = binary?.stringsHits.paymentHints ?? [];
  const at = (h: string) => {
    const locs = binary?.hitLocations?.[h];
    return locs?.length ? `${h} (in ${locs.slice(0, 3).join(', ')}${locs.length > 3 ? ', …' : ''})` : h;
  };
  const externalSdk = pay.filter((h) => /stripe|paypal|braintree|razorpay/i.test(h));
  const appleIap = pay.filter((h) => /StoreKit|SKPayment|RevenueCat/i.test(h));
  const hasExternalPay = meta.hasExternalPayments || externalSdk.length > 0;
  const why: string[] = [];
  if (meta.hasExternalPayments) why.push('you ticked "External payments" in the form');
  if (externalSdk.length) why.push(`external payment provider names in the binary (SDK code or a switch such as useRazorpay): ${externalSdk.map(at).join('; ')}`);
  const iapNote = appleIap.length
    ? ` Apple IAP code found (StoreKit — this is Apple's own in-app purchase, not an external payment): ${appleIap.map(at).join('; ')}.`
    : ' No Apple StoreKit code found.';

  add(checks, {
    id: '3.1.1',
    section: 'business',
    guideline: '3.1.1 In-App Purchase',
    title: 'Digital unlocks use IAP',
    status: hasExternalPay ? (meta.hasIap ? 'warn' : 'fail') : 'pass',
    detail: hasExternalPay
      ? `Flagged because ${why.join(' and ')}.${meta.hasIap ? ' IAP is also ticked' : ' IAP is not ticked'}.${iapNote} ${
          meta.hasIap
            ? 'Selling digital goods outside IAP still needs a 3.1.1(a) / 3.1.3 exception.'
            : 'Digital goods/subscriptions must use IAP — rejected unless reader app, physical goods/services, or another 3.1.3 exception. If you only sell via IAP, untick "External payments" and tick "In-App Purchase".'
        }`
      : `No external payments declared or detected.${iapNote}`,
    automatable: 'partial',
  });

  add(checks, {
    id: '3.1.5',
    section: 'business',
    guideline: '3.1.5 Cryptocurrencies',
    title: 'Crypto features',
    status: meta.cryptoFeatures ? 'warn' : 'pass',
    detail: meta.cryptoFeatures
      ? 'Crypto apps need org enrollment, licensing for exchanges, no on-device mining.'
      : 'No crypto features declared.',
    automatable: 'partial',
  });

  // —— Design ——
  add(checks, {
    id: '4.2',
    section: 'design',
    guideline: '4.2 Minimum Functionality',
    title: 'App-like utility',
    status: 'warn',
    detail: 'Needs human/device judgment: not a thin website wrapper, has lasting utility.',
    automatable: 'human',
  });

  const loginSdks = binary?.stringsHits.loginSdkHints ?? [];
  const providers = binary?.loginProviders;
  const thirdParty = providers ? providers.filter((p) => THIRD_PARTY_LOGINS.test(p.name)) : [];
  const apple = providers?.find((p) => p.name === 'Sign in with Apple');
  const hasThirdPartyLogin = meta.hasThirdPartyLogin || (providers ? thirdParty.length > 0 : loginSdks.some((h) => /FBSDK|GoogleSignIn|GIDSignIn/i.test(h)));
  // The provisioning profile may ALLOW Sign in with Apple without the app using it — only the signed entitlement / code counts
  const hasSiwa =
    meta.hasSignInWithApple ||
    Boolean(apple) ||
    (!providers && (!!binary?.provisioning?.entitlements.includes('com.apple.developer.applesignin') || loginSdks.some((h) => /ASAuthorizationAppleID|SignInWithApple/i.test(h))));
  const ev = (p?: { name: string; evidence: string[] }) => (p ? `${p.name} (${p.evidence.slice(0, 2).join('; ')})` : '');

  add(checks, {
    id: '4.8',
    section: 'design',
    guideline: '4.8 Login Services',
    title: 'Sign in with Apple',
    status: !hasThirdPartyLogin || hasSiwa ? 'pass' : 'fail',
    detail: !hasThirdPartyLogin
      ? `No third-party social login in the code${providers?.length ? ` (only ${providers.map((p) => p.name).join(', ')})` : ''}${meta.hasThirdPartyLogin === false ? ' or declared' : ''}.`
      : hasSiwa
        ? `Third-party login ${thirdParty.map(ev).join(', ') || '(declared)'} plus ${apple ? ev(apple) : 'Sign in with Apple (declared)'}. Show the Apple button with equal prominence on the same screen.`
        : `Third-party login ${thirdParty.map(ev).join(', ') || '(declared)'} without Sign in with Apple or an equivalent privacy-focused login — common rejection. Add ASAuthorizationAppleIDProvider + the com.apple.developer.applesignin entitlement.`,
    automatable: 'full',
  });

  add(checks, {
    id: '4.1',
    section: 'design',
    guideline: '4.1 Copycats',
    title: 'Impersonation / copycat',
    status: 'info',
    detail: 'Compare icon/name to existing apps manually or with similarity search (not run in this MVP).',
    automatable: 'partial',
  });

  // —— Legal / Privacy ——
  add(checks, {
    id: '5.1-manifest',
    section: 'legal',
    guideline: '5.1 Privacy Manifest',
    title: 'PrivacyInfo.xcprivacy',
    status: !binary
      ? 'info'
      : binary.hasPrivacyManifest
        ? 'pass'
        : 'fail',
    detail: !binary
      ? 'Upload IPA to check for PrivacyInfo.xcprivacy.'
      : binary.hasPrivacyManifest
        ? 'Privacy manifest found in bundle.'
        : 'Missing PrivacyInfo.xcprivacy — likely ITMS-91053 / related rejections.',
    automatable: 'full',
  });

  add(checks, {
    id: '5.1.1',
    section: 'legal',
    guideline: '5.1.1 Data Collection & Storage',
    title: 'Permission usage strings',
    status: !binary
      ? 'info'
      : binary.usageDescriptionKeys.length
        ? 'pass'
        : binary.hasInfoPlist
          ? 'info'
          : 'warn',
    detail: !binary
      ? 'Upload IPA to inspect usage description keys.'
      : binary.usageDescriptionKeys.length
        ? `Found: ${binary.usageDescriptionKeys.join(', ')}`
        : 'No usage description keys found — OK if app uses no protected APIs; fail if camera/mic/etc. used without strings.',
    automatable: 'full',
  });

  add(checks, {
    id: '5.1-secrets',
    section: 'legal',
    guideline: '5.1 / Security',
    title: 'Hardcoded secret heuristics',
    status: !binary
      ? 'info'
      : binary.stringsHits.secretHints.length || (binary.secrets ?? []).some((x) => x.severity === 'strong')
        ? 'fail'
        : (binary.secrets ?? []).length
          ? 'warn'
          : 'pass',
    detail: !binary
      ? 'Upload IPA to scan.'
      : (binary.secrets ?? []).length || binary.stringsHits.secretHints.length
        ? [
            ...(binary.secrets ?? []).slice(0, 8).map((x) => `${x.kind}: ${x.sample} — ${x.why} (in ${x.files.slice(0, 2).join(', ')})`),
            ...binary.stringsHits.secretHints.filter((h) => !(binary.secrets ?? []).length).map((h) => `prefix "${h}"`),
          ].join(' · ') + '. Anything shipped in an app can be extracted — keep secrets on your server and issue short-lived tokens (RTC tokens / UserSig must be signed server-side).'
        : 'No hard-coded credentials found (AWS, Stripe, Razorpay, FCM, Zego / TRTC / Agora / LiveKit secrets, private keys, tokens).',
    automatable: 'full',
  });

  add(checks, {
    id: '5.1.2',
    section: 'legal',
    guideline: '5.1.2 Tracking',
    title: 'App Tracking Transparency',
    status: binary?.usageDescriptionKeys.includes('NSUserTrackingUsageDescription')
      ? 'info'
      : 'pass',
    detail: binary?.usageDescriptionKeys.includes('NSUserTrackingUsageDescription')
      ? 'Tracking usage string present — must show ATT prompt before tracking.'
      : 'No ATT usage string found (OK if not tracking).',
    automatable: 'partial',
  });

  checks.push(...binaryChecks(binary, meta));

  // An obfuscated / encrypted build must not look clean just because nothing was readable.
  const blind = binary?.obfuscation?.verdict === 'likely' || binary?.obfuscation?.verdict === 'encrypted';
  if (blind) {
    for (const c of checks) {
      if (c.status === 'pass' && STRING_BASED.has(c.id)) {
        c.status = 'info';
        c.detail = `Unknown — ${binary!.obfuscation!.verdict === 'encrypted' ? 'binary is encrypted' : 'binary looks obfuscated'}, so "nothing found" proves nothing. (${c.detail})`;
      }
    }
  }

  const pass = checks.filter((c) => c.status === 'pass').length;
  const warn = checks.filter((c) => c.status === 'warn').length;
  const fail = checks.filter((c) => c.status === 'fail').length;
  const info = checks.filter((c) => c.status === 'info').length;
  const deductions = checks
    .map((c) => ({ id: c.id, title: c.title, points: penalty(c) }))
    .filter((d) => d.points > 0)
    .sort((a, b) => b.points - a.points);
  const score = Math.max(0, 100 - deductions.reduce((n, d) => n + d.points, 0));
  const verdict: AnalyzeResponse['summary']['verdict'] = fail ? 'likely-reject' : deductions.length ? 'needs-attention' : 'ready';

  return {
    ok: true,
    meta,
    binary,
    checks,
    summary: { pass, warn, fail, info, score, verdict, deductions },
  };
}
