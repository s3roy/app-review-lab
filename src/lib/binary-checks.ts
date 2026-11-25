import type { BinaryFindings, CheckResult, SubmissionMeta } from './types';
import { MIN_IOS_SDK_MAJOR, SDK_MANIFEST_SINCE, purposeStringProblem } from './apple-rules';
import { ruleChecks } from './rule-checks';
import { extraChecks } from './extra-checks';
import { intelChecks } from './intel-checks';

const short = (cat: string) => cat.replace('NSPrivacyAccessedAPICategory', '');
const list = (xs: string[], n = 6) => xs.slice(0, n).join(', ') + (xs.length > n ? ` +${xs.length - n} more` : '');

/** Checks that need a parsed binary. Returns [] when no binary was uploaded. */
export function binaryChecks(b: BinaryFindings | null, meta?: SubmissionMeta): CheckResult[] {
  if (!b || !b.appBundles.length) return [];
  const out: CheckResult[] = [];
  const info = b.info;
  const isIpa = b.archiveKind === 'ipa';

  // —— Upload validation (App Store Connect rejects before review) ——
  if (info) {
    const sdkMajor = Number(info.sdkVersion?.split('.')[0]);
    out.push({
      id: 'sdk',
      section: 'performance',
      guideline: '2.5 / Upload requirement',
      title: `Built with iOS ${MIN_IOS_SDK_MAJOR}+ SDK`,
      status: !info.sdkVersion ? 'info' : sdkMajor >= MIN_IOS_SDK_MAJOR ? 'pass' : 'fail',
      detail: !info.sdkVersion
        ? 'DTPlatformVersion missing — cannot tell which SDK built this.'
        : `Built with iOS ${info.sdkVersion} SDK${info.xcodeVersion ? ` (Xcode ${fmtXcode(info.xcodeVersion)})` : ''}. ${
            sdkMajor >= MIN_IOS_SDK_MAJOR ? '' : `App Store Connect requires iOS ${MIN_IOS_SDK_MAJOR} SDK or later — rebuild with current Xcode.`
          }`,
      automatable: 'full',
    });

    const verOk = !info.version || /^\d+(\.\d+){0,2}$/.test(info.version);
    const buildOk = !info.build || /^\d+(\.\d+){0,2}$/.test(info.build);
    out.push({
      id: 'ITMS-90060',
      section: 'performance',
      guideline: 'ITMS-90060 / 90061',
      title: 'Version & build number format',
      status: verOk && buildOk ? 'pass' : 'fail',
      detail: `Version ${info.version ?? '—'} (build ${info.build ?? '—'}). ${
        verOk && buildOk ? 'Valid.' : 'Must be up to three period-separated integers, e.g. 1.4.2 / 37.'
      }`,
      automatable: 'full',
    });

    out.push({
      id: 'ITMS-90713',
      section: 'design',
      guideline: 'ITMS-90022 / 90713',
      title: 'App icon declared',
      status: info.iconName || info.hasPrimaryIcon ? 'pass' : 'fail',
      detail: info.iconName
        ? `CFBundleIconName = ${info.iconName}`
        : info.hasPrimaryIcon
          ? 'Icon files declared (legacy). Prefer an AppIcon asset catalog with CFBundleIconName.'
          : 'No CFBundleIconName / CFBundleIcons — upload will be rejected for missing icon.',
      automatable: 'full',
    });

    out.push({
      id: 'launch',
      section: 'design',
      guideline: '4.0 Design / ITMS-90475',
      title: 'Launch screen',
      status: info.hasLaunchScreen ? 'pass' : 'fail',
      detail: info.hasLaunchScreen
        ? 'Launch storyboard / UILaunchScreen present.'
        : 'Apps must provide a launch storyboard (UILaunchStoryboardName) or UILaunchScreen dictionary.',
      automatable: 'full',
    });

    const supportsIpad = info.deviceFamily.includes(2);
    if (supportsIpad) {
      const need = ['UIInterfaceOrientationPortrait', 'UIInterfaceOrientationPortraitUpsideDown', 'UIInterfaceOrientationLandscapeLeft', 'UIInterfaceOrientationLandscapeRight'];
      const missing = need.filter((o) => !info.orientationsIpad.includes(o));
      out.push({
        id: 'ITMS-90474',
        section: 'design',
        guideline: 'ITMS-90474 iPad Multitasking',
        title: 'iPad orientations',
        status: info.requiresFullScreen || !missing.length ? 'pass' : 'fail',
        detail: info.requiresFullScreen
          ? 'UIRequiresFullScreen = true — multitasking opt-out.'
          : missing.length
            ? `iPad build supports multitasking but is missing: ${missing.map((m) => m.replace('UIInterfaceOrientation', '')).join(', ')}. Add all four or set UIRequiresFullScreen.`
            : 'All four iPad orientations declared.',
        automatable: 'full',
      });
    }

    out.push({
      id: 'export-compliance',
      section: 'legal',
      guideline: 'Export Compliance',
      title: 'ITSAppUsesNonExemptEncryption',
      status: info.encryptionExempt === undefined ? 'warn' : 'pass',
      detail:
        info.encryptionExempt === undefined
          ? 'Not set — every build will stall in "Missing Compliance". Add ITSAppUsesNonExemptEncryption = NO if you only use HTTPS/standard crypto.'
          : info.encryptionExempt
            ? 'Declared exempt (NO non-exempt encryption).'
            : 'Declares non-exempt encryption — export documentation needed in App Store Connect.',
      automatable: 'full',
    });

    out.push({
      id: 'ats',
      section: 'legal',
      guideline: '5.1 / App Transport Security',
      title: 'ATS arbitrary loads',
      status: info.atsArbitraryLoads ? 'warn' : 'pass',
      detail: info.atsArbitraryLoads
        ? 'NSAllowsArbitraryLoads = true disables HTTPS enforcement. Scope exceptions to specific domains or justify in review notes.'
        : 'ATS enforced.',
      automatable: 'full',
    });

    if (info.queriesSchemesCount > 50) {
      out.push({
        id: 'queries-schemes',
        section: 'performance',
        guideline: '2.5 Software Requirements',
        title: 'LSApplicationQueriesSchemes',
        status: 'warn',
        detail: `${info.queriesSchemesCount} URL schemes queried — iOS only honours the first 50, and large lists look like app sniffing.`,
        automatable: 'full',
      });
    }

    // Purpose-string quality (5.1.1(ii))
    const bad = Object.entries(info.usageStrings)
      .map(([k, v]) => ({ k, problem: purposeStringProblem(v), v }))
      .filter((x) => x.problem);
    out.push({
      id: '5.1.1-quality',
      section: 'legal',
      guideline: '5.1.1(ii) Purpose strings',
      title: 'Purpose strings explain why',
      status: !Object.keys(info.usageStrings).length ? 'info' : bad.some((x) => /empty|placeholder|unresolved/.test(x.problem!)) ? 'fail' : bad.length ? 'warn' : 'pass',
      detail: !Object.keys(info.usageStrings).length
        ? 'No purpose strings in Info.plist.'
        : bad.length
          ? bad.map((x) => `${x.k.replace(/UsageDescription$/, '')}: ${x.problem} ("${x.v.slice(0, 60)}")`).join(' · ')
          : `${Object.keys(info.usageStrings).length} purpose string(s) read as specific. Apple wants the concrete reason + an example.`,
      automatable: 'partial',
    });
  }

  // —— Missing purpose strings for APIs actually linked (ITMS-90683) ——
  if (b.apiUsage.length) {
    const missing = b.apiUsage.filter((u) => !u.present);
    out.push({
      id: 'ITMS-90683',
      section: 'legal',
      guideline: 'ITMS-90683 Missing purpose string',
      title: 'Linked protected APIs have purpose strings',
      status: missing.some((m) => m.severity === 'fail') ? 'fail' : missing.length ? 'warn' : 'pass',
      detail: missing.length
        ? `Binary references ${missing.map((m) => `${m.label} (${m.symbol}${m.by?.length ? `, used by ${m.by.slice(0, 3).join(', ')}` : ''}) → needs ${m.key}`).join('; ')}. Apple flags this even if an SDK links the API — add a real string.`
        : `Purpose strings present for every linked protected API: ${b.apiUsage.map((u) => `${u.label}${u.by?.length ? ` (${u.by.slice(0, 2).join(', ')})` : ''}`).join(', ')}.`,
      automatable: 'full',
    });
  }

  // —— Required-reason APIs (ITMS-91053) ——
  if (b.requiredReasonApis.length) {
    const undeclared = b.requiredReasonApis.filter((r) => !r.declared);
    const appOnly = undeclared.filter((r) => !/\.framework$/i.test(r.bundle));
    out.push({
      id: 'ITMS-91053',
      section: 'legal',
      guideline: 'ITMS-91053 Missing API declaration',
      title: 'Required-reason APIs declared',
      status: appOnly.length ? 'fail' : undeclared.length ? 'warn' : 'pass',
      detail: undeclared.length
        ? undeclared
            .slice(0, 8)
            .map((r) => `${bundleLabel(r.bundle)} uses ${r.label} (${r.symbol}) without ${short(r.category)} in its PrivacyInfo.xcprivacy`)
            .join(' · ')
        : `All ${b.requiredReasonApis.length} required-reason API uses are declared: ${[...new Set(b.requiredReasonApis.map((r) => r.label))].join(', ')}.`,
      automatable: 'full',
    });
  }

  // —— Third-party SDK manifests (ITMS-91061 / 91065) ——
  const listed = b.sdks.filter((s) => s.listed);
  if (b.sdks.length) {
    const noManifest = listed.filter((s) => !s.hasManifest);
    const unsigned = listed.filter((s) => !s.signed);
    out.push({
      id: 'ITMS-91061',
      section: 'legal',
      guideline: 'ITMS-91061 / 91065 Third-party SDKs',
      title: 'Listed SDKs ship manifest + signature',
      status: noManifest.length ? 'fail' : unsigned.length ? 'warn' : 'pass',
      detail: noManifest.length
        ? `Missing privacy manifest: ${list(noManifest.map((s) => {
            const since = SDK_MANIFEST_SINCE.find((x) => s.name.startsWith(x.prefix));
            const outdated = since && s.version && versionLess(s.version, since.version);
            return `${s.name}${s.version ? ` ${s.version}` : ''}${outdated ? ` (manifest added in ${since!.version})` : ''}`;
          }))} — update these SDKs to a version that bundles PrivacyInfo.xcprivacy.`
        : unsigned.length
          ? `Unsigned listed SDKs: ${list(unsigned.map((s) => s.name))} (signature required for binary SDKs).`
          : listed.length
            ? `${listed.length} Apple-listed SDK(s) OK: ${list(listed.map((s) => s.name))}. ${b.sdks.length} frameworks total.`
            : `${b.sdks.length} embedded framework(s), none on Apple's listed-SDK list.`,
      automatable: 'full',
    });
  }

  // —— Tracking consistency ——
  const appManifest = b.privacyManifests.find((p) => !/\.framework$/i.test(p.bundle));
  const attString = b.usageDescriptionKeys.includes('NSUserTrackingUsageDescription');
  if (appManifest) {
    const problems: string[] = [];
    if (appManifest.tracking && !appManifest.trackingDomains.length) problems.push('NSPrivacyTracking = true but no NSPrivacyTrackingDomains');
    if (attString && appManifest.tracking === false) problems.push('ATT purpose string present but manifest says NSPrivacyTracking = false');
    if (appManifest.tracking && !attString) problems.push('Manifest declares tracking but no NSUserTrackingUsageDescription / ATT prompt');
    out.push({
      id: 'tracking-consistency',
      section: 'legal',
      guideline: '5.1.2 Tracking / Privacy manifest',
      title: 'Tracking declarations consistent',
      status: problems.length ? 'warn' : 'pass',
      detail: problems.length
        ? problems.join(' · ')
        : `Tracking ${appManifest.tracking ? 'declared with domains' : 'not declared'}; ${appManifest.collectedDataTypes.length} collected data type(s) — must match your App Privacy "nutrition label".`,
      automatable: 'partial',
    });
  }

  // —— Web / alternative payment flows (3.1.1) and review gating (2.3.1) ——
  {
    const sig = b.paymentSignals ?? [];
    const pay = sig.filter((x) => x.kind !== 'gate');
    const gates = sig.filter((x) => x.kind === 'gate');
    const strong = pay.filter((x) => x.strength === 'strong');
    const webview = b.webViewHints ?? [];
    const declared = Boolean(meta?.hasExternalPayments);
    const LABEL: Record<string, string> = {
      url: 'URL', path: 'path', 'encoded-url': 'hidden URL', 'config-key': 'config key', screen: 'screen',
      bridge: 'JS bridge', scheme: 'UPI/wallet link', sdk: 'payment SDK', word: 'word', gate: 'switch',
    };
    const fmt = (x: { kind: string; value: string; why: string; files: string[] }) =>
      `[${LABEL[x.kind] ?? x.kind}] ${x.value} — ${x.why} (in ${x.files[0]}${x.files.length > 1 ? ` +${x.files.length - 1}` : ''})`;
    const kinds = [...new Set(strong.map((x) => LABEL[x.kind]))];
    out.push({
      id: '3.1.1-web',
      section: 'business',
      guideline: '3.1.1 In-App Purchase · web / alt payments',
      title: 'No WebView or third-party checkout for digital goods',
      status: !pay.length ? 'pass' : strong.length ? (declared ? 'warn' : 'fail') : 'warn',
      detail: !pay.length
        ? `No payment URLs, paths, keys, screens, bridges, UPI links or gateway SDKs found${webview.length ? ` (app embeds ${webview.join(', ')})` : ''}. URLs your server sends at runtime cannot be seen here.`
        : [
            strong.length ? `${strong.length} strong signal(s) across ${kinds.join(', ')}.` : `${pay.length} weak/medium signal(s).`,
            pay.slice(0, 8).map(fmt).join(' · ') + (pay.length > 8 ? ` · +${pay.length - 8} more (see list below)` : ''),
            b.webDomains?.length
              ? `First-party domains: ${b.webDomains.slice(0, 8).join(', ')}.`
              : pay.some((x) => x.kind === 'config-key' && /url|base|link/i.test(x.value))
                ? 'No first-party domain is in the build — the WebView / checkout base URL comes from server config at runtime, so the reviewer only sees it if the server sends it.'
                : '',
            webview.length ? `App embeds ${webview.join(', ')}.` : '',
            'Selling coins / talktime / gifts / VIP / subscriptions through a web page, UPI intent or gateway SDK inside the app is a 3.1.1 rejection (outside the US link-out exception); physical goods and real-world services are fine.',
            declared ? '' : 'Not declared under "External payments".',
          ]
            .filter(Boolean)
            .join(' '),
      automatable: 'partial',
    });

    out.push({
      id: '2.3.1-gate',
      section: 'performance',
      guideline: '2.3.1 Hidden features · review switches',
      title: 'No switches that hide payment during review',
      status: !gates.length ? 'pass' : gates.some((g) => g.strength === 'strong') && pay.length ? 'fail' : 'warn',
      detail: !gates.length
        ? 'No audit / review-mode / pay-channel switches found.'
        : `${gates.slice(0, 10).map(fmt).join(' · ')}. Flags like these are used to show IAP to App Review and a web/UPI checkout to everyone else — Apple treats that as hidden functionality (2.3.1, 5.6) and can terminate the developer account. If a flag is innocent, explain it in review notes.`,
      automatable: 'partial',
    });
  }

  // —— Private frameworks linked (ITMS-90338) ——
  const privateLinked = (b.binaries ?? []).filter((x) => x.privateFrameworks.length);
  if (privateLinked.length) {
    out.push({
      id: 'ITMS-90338',
      section: 'performance',
      guideline: 'ITMS-90338 Non-public API usage',
      title: 'No private frameworks linked',
      status: 'fail',
      detail: `${privateLinked.map((x) => `${binaryName(x.path)} links ${x.privateFrameworks.join(', ')}`).join(' · ')} (from /System/Library/PrivateFrameworks). Apps linking private frameworks are rejected at upload.`,
      automatable: 'full',
    });
  }

  // —— Deprecated API (ITMS-90809) ——
  out.push({
    id: 'ITMS-90809',
    section: 'performance',
    guideline: 'ITMS-90809 Deprecated API',
    title: 'No UIWebView',
    // With import tables, only a real link counts; a mention in text (docs, error strings) is not UIWebView usage.
    status: b.preciseImports
      ? b.uiWebViewLinkedBy?.length ? 'fail' : 'pass'
      : b.stringsHits.deprecatedApiHints.length ? 'fail' : 'pass',
    detail: b.preciseImports
      ? b.uiWebViewLinkedBy?.length
        ? `UIWebView is imported by ${b.uiWebViewLinkedBy.join(', ')} — App Store no longer accepts it. Update that SDK or migrate to WKWebView.`
        : b.stringsHits.deprecatedApiHints.length
          ? 'The text "UIWebView" appears in the build, but no binary imports the UIWebView class — not flagged by Apple.'
          : 'No binary imports UIWebView.'
      : b.stringsHits.deprecatedApiHints.length
        ? 'UIWebView references found — App Store no longer accepts apps using UIWebView. Migrate to WKWebView (often an outdated SDK).'
        : 'No UIWebView references.',
    automatable: 'full',
  });

  // —— Signing / provisioning ——
  const p = b.provisioning;
  if (p) {
    const expired = p.expiration ? new Date(p.expiration).getTime() < Date.now() : false;
    const notStore = p.kind !== 'app-store';
    out.push({
      id: 'signing',
      section: 'performance',
      guideline: '2.1 / Distribution signing',
      title: 'Signed for App Store distribution',
      status: expired ? 'fail' : isIpa && notStore ? 'fail' : notStore ? 'info' : 'pass',
      detail: `Profile "${p.name ?? '?'}" · ${p.kind}${p.teamName ? ` · ${p.teamName}` : ''}${p.expiration ? ` · expires ${p.expiration.slice(0, 10)}` : ''}. ${
        expired
          ? 'Profile has expired.'
          : notStore
            ? isIpa
              ? `This .ipa is a ${p.kind} build${p.getTaskAllow ? ' (get-task-allow = true)' : ''} — export with "App Store Connect" distribution.`
              : 'Archive is development-signed (normal) — Xcode re-signs on App Store Connect export.'
            : 'App Store distribution profile.'
      }`,
      automatable: 'full',
    });
    if (p.apsEnvironment === 'development' && isIpa) {
      out.push({
        id: 'aps',
        section: 'performance',
        guideline: '2.1 Push notifications',
        title: 'Push environment',
        status: 'warn',
        detail: 'aps-environment = development — push will not work for App Review / production users.',
        automatable: 'full',
      });
    }
  }

  // —— Size ——
  const gb = b.uncompressedBytes / 1024 ** 3;
  out.push({
    id: 'size',
    section: 'performance',
    guideline: '2.3 / App size limits',
    title: 'Uncompressed size',
    status: gb > 4 ? 'fail' : 'pass',
    detail: `${(b.uncompressedBytes / 1024 ** 2).toFixed(1)} MB uncompressed${
      b.executableBytes ? `, main executable ${(b.executableBytes / 1024 ** 2).toFixed(1)} MB` : ''
    }. Limit is 4 GB; over ~200 MB download prompts on cellular.`,
    automatable: 'full',
  });

  // —— Obfuscation / encryption: can the string checks be trusted at all? ——
  const ob = b.obfuscation;
  if (ob) {
    const metrics = `${(ob.stringDensity * 100).toFixed(1)} % readable bytes, ${Math.round(ob.randomIdentifierRatio * 100)} % random-looking names (${ob.identifiersSampled} sampled). Normal apps: 9–16 % and 1–6 %.`;
    out.push(
      ob.verdict === 'encrypted'
        ? {
            id: 'obfuscation-encrypted', section: 'performance', guideline: 'Build can be analysed', title: 'Not a FairPlay-encrypted App Store download', status: 'fail',
            detail: `${ob.reasons.join(' ')} Strings, symbols and SDK code are unreadable, so most checks here are unknown, and an App Store download cannot be re-submitted. Upload the .ipa exported from Xcode (Distribute App → App Store Connect) or the .xcarchive.`,
            automatable: 'full',
          }
        : ob.verdict === 'likely'
          ? {
              id: 'obfuscation-likely', section: 'performance', guideline: 'Build can be analysed · obfuscation', title: 'Not obfuscated (static checks reliable)', status: 'warn',
              detail: `${ob.reasons.join(' ')} ${metrics} Checks that look for strings and names cannot see through this, so their passes are marked unknown. App Review runs the app, and hidden payment or decoy logic found behind obfuscation is treated as deliberate (2.3.1, 5.6). Obfuscation itself is allowed — consider uploading an un-obfuscated archive here for a reliable pre-flight.`,
              automatable: 'partial',
            }
          : ob.verdict === 'possible'
            ? {
                id: 'obfuscation-possible', section: 'performance', guideline: 'Build can be analysed · obfuscation', title: 'Not obfuscated (static checks reliable)', status: 'warn',
                detail: `${ob.reasons.join(' ')} ${metrics} Some string-based checks may be missing things — treat passes with caution.`,
                automatable: 'partial',
              }
            : {
                id: 'obfuscation', section: 'performance', guideline: 'Build can be analysed', title: 'Not obfuscated (static checks reliable)', status: 'pass',
                detail: `No obfuscation or encryption detected: ${metrics}`,
                automatable: 'full',
              },
    );
  }

  out.push(...ruleChecks(b, meta));
  out.push(...extraChecks(b, meta));
  out.push(...intelChecks(b, meta));
  return out;
}

/** "5.8.1" < "5.9.0" */
function versionLess(a: string, b: string): boolean {
  const x = a.split(/[.\-]/).map((n) => parseInt(n, 10) || 0);
  const y = b.split(/[.\-]/).map((n) => parseInt(n, 10) || 0);
  for (let i = 0; i < Math.max(x.length, y.length); i++) {
    if ((x[i] ?? 0) !== (y[i] ?? 0)) return (x[i] ?? 0) < (y[i] ?? 0);
  }
  return false;
}

function binaryName(path: string): string {
  return path.match(/([^/]+\.(?:framework|dylib|appex))(?:\/|$)/)?.[1] ?? path.split('/').pop()!;
}

function bundleLabel(root: string): string {
  return root.split('/').pop() ?? root;
}

function fmtXcode(dt: string): string {
  // DTXcode "1610" → 16.1, "2600" → 26.0
  const n = dt.padStart(4, '0');
  return `${Number(n.slice(0, 2))}.${Number(n[2])}${n[3] !== '0' ? `.${n[3]}` : ''}`;
}
