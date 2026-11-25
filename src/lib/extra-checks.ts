import { BACKGROUND_EVIDENCE, SDK_COLLECTS, dataTypeLabel } from './apple-rules';
import { classifyConfigName } from './config-schema';
import { AGE_RANK } from './guidelines';
import { classifyUrl } from './payment-detect';
import type { BinaryFindings, CheckResult, SubmissionMeta } from './types';

const list = (xs: string[], n = 6) => xs.slice(0, n).join(', ') + (xs.length > n ? ` +${xs.length - n} more` : '');

export function extraChecks(b: BinaryFindings, meta?: SubmissionMeta): CheckResult[] {
  const out: CheckResult[] = [];
  const isIpa = b.archiveKind === 'ipa';

  // —— Signed entitlements vs provisioning profile ——
  const se = b.signedEntitlements;
  if (se) {
    const problems: string[] = [];
    let status: CheckResult['status'] = 'pass';
    if (se.notInProfile.length) {
      problems.push(`signed but not allowed by the provisioning profile: ${se.notInProfile.join(', ')}`);
      status = 'fail';
    }
    const profAps = b.provisioning?.apsEnvironment;
    if (se.apsEnvironment && profAps && se.apsEnvironment !== profAps) {
      problems.push(`aps-environment is "${se.apsEnvironment}" in the signature but "${profAps}" in the profile`);
      status = 'fail';
    }
    if (isIpa && se.getTaskAllow) {
      problems.push('get-task-allow = true is signed in (debuggable development build)');
      status = 'fail';
    }
    if (isIpa && se.apsEnvironment === 'development') {
      problems.push('aps-environment = development — production push will not reach users');
      if (status === 'pass') status = 'warn';
    }
    out.push({
      id: 'entitlements',
      section: 'performance',
      guideline: 'ITMS-90164 / 90165 Code signing entitlements',
      title: 'Signed entitlements match the profile',
      status,
      detail: `${se.keys.length} entitlement(s) signed into the binary: ${list(se.keys, 10)}.${problems.length ? ` Problems: ${problems.join('; ')}.` : ' All are allowed by the profile.'}`,
      automatable: 'full',
    });
  }

  // —— Background modes must be backed by real code (2.5.4) ——
  if (b.preciseImports && b.backgroundModes.length) {
    const ev = new Set(b.codeEvidence ?? []);
    const rows = b.backgroundModes.map((mode) => {
      const rule = BACKGROUND_EVIDENCE[mode];
      if (!rule) return { mode, ok: true, hard: false, note: 'not verified' };
      const hit = [...rule.imports, ...rule.selectors].find((x) => ev.has(x));
      return { mode, ok: Boolean(hit), hard: Boolean(rule.hard), note: hit ? `uses ${hit}` : `no ${rule.label} code found` };
    });
    const bad = rows.filter((r) => !r.ok);
    out.push({
      id: '2.5.4-modes',
      section: 'performance',
      guideline: '2.5.4 Background modes',
      title: 'Declared background modes are used',
      status: bad.some((r) => r.hard) ? 'fail' : bad.length ? 'warn' : 'pass',
      detail: `${rows.map((r) => `${r.mode}: ${r.note}`).join(' · ')}.${
        bad.length ? ' Apple rejects background modes the app does not use — remove them or ship the feature (voip needs PushKit + CallKit).' : ''
      }`,
      automatable: 'partial',
    });
  }

  // —— Debug / inspection tools ——
  // Only the app's own config (Swift types / JS / plist) — statically linked SDKs carry their own debug flags
  const debugFlags = (b.configFlags ?? []).filter((x) => x.category === 'debug' && (x.owner || x.files.some((f) => /\.(jsbundle|js|json|plist|hbc)$/i.test(f))));
  if ((b.debugTools ?? []).length || debugFlags.length) {
    const tools = b.debugTools ?? [];
    out.push({
      id: 'debug-tools',
      section: 'performance',
      guideline: '2.2 / 2.1 Debug tools in release',
      title: 'No debug tools or debug switches shipped',
      status: tools.length ? 'fail' : 'warn',
      detail: [
        tools.length ? `Embedded: ${tools.map((t) => `${t.name} (${t.evidence}; ${t.files.join(', ')})`).join(' · ')}. These expose the view hierarchy, network traffic and app internals to anyone and read as a test build.` : '',
        debugFlags.length ? `Debug switches in config: ${list(debugFlags.map((x) => x.name), 8)} — make sure they are off and unreachable in the App Store build.` : '',
      ]
        .filter(Boolean)
        .join(' '),
      automatable: 'partial',
    });
  }

  // —— App Store privacy label must cover what the manifests / SDKs collect ——
  {
    const fromManifests = new Map<string, Set<string>>();
    for (const pm of b.privacyManifests) {
      for (const t of pm.collectedDataTypes) {
        const label = dataTypeLabel(t);
        (fromManifests.get(label) ?? fromManifests.set(label, new Set()).get(label)!).add(pm.bundle.split('/').pop()!);
      }
    }
    const fromSdks = new Map<string, Set<string>>();
    for (const s of b.sdks) {
      const known = SDK_COLLECTS.find((k) => k.match.test(s.name));
      if (!known) continue;
      for (const t of known.types) (fromSdks.get(t) ?? fromSdks.set(t, new Set()).get(t)!).add(known.sdk);
    }
    const all = new Map<string, Set<string>>(fromManifests);
    for (const [t, by] of fromSdks) for (const x of by) (all.get(t) ?? all.set(t, new Set()).get(t)!).add(x);
    const appManifest = b.privacyManifests.find((p) => !/\.(framework|bundle)$/i.test(p.bundle));
    if (all.size) {
      const appDeclaresNothing = !appManifest || appManifest.collectedDataTypes.length === 0;
      out.push({
        id: '5.1.2-privacy-label',
        section: 'legal',
        guideline: '5.1.1 / 5.1.2 App Privacy label',
        title: 'Privacy label covers collected data',
        status: appDeclaresNothing && fromSdks.size ? 'warn' : 'info',
        detail: `Your App Store privacy label (App Store Connect → App Privacy) must include at least: ${[...all]
          .map(([t, by]) => `${t} (${[...by].slice(0, 3).join(', ')})`)
          .join(' · ')}.${appDeclaresNothing && fromSdks.size ? ' The app\'s own PrivacyInfo.xcprivacy declares no collected data although analytics / attribution SDKs ship — a mismatch App Review and Apple\'s privacy report will show.' : ''}`,
        automatable: 'partial',
      });
    }
  }

  // —— Age rating vs content (2.3.6, 2025 rating tiers) ——
  {
    const hit = new Set((b.ruleHits ?? []).map((h) => h.id));
    const cats = new Set((b.configFlags ?? []).map((x) => x.category));
    const reasons: { rank: number; why: string }[] = [];
    if (hit.has('adult')) reasons.push({ rank: 4, why: 'sexual / adult wording' });
    if (hit.has('gambling') || cats.has('betting')) reasons.push({ rank: 4, why: 'real-money gaming / betting' });
    if (hit.has('stranger-chat') || cats.has('random-chat')) reasons.push({ rank: 4, why: 'random video chat with strangers' });
    if (hit.has('loot-box')) reasons.push({ rank: 2, why: 'paid random items (loot boxes)' });
    if (meta?.hasUgc) reasons.push({ rank: 2, why: 'user-generated content / chat' });
    if (reasons.length) {
      const need = Math.max(...reasons.map((r) => r.rank));
      const declared = AGE_RANK[meta?.ageRating ?? ''] ?? 0;
      const label = ['4+', '9+', '13+', '16+', '18+'][need];
      out.push({
        id: '2.3.6-age',
        section: 'performance',
        guideline: '2.3.6 Age rating',
        title: 'Age rating matches content',
        status: meta?.kidsCategory || declared < need ? 'fail' : 'pass',
        detail: `Content suggests at least ${label}: ${reasons.map((r) => r.why).join(', ')}. Declared: ${meta?.ageRating ?? '—'}.${
          meta?.kidsCategory ? ' None of this is allowed in the Kids Category.' : declared < need ? ' Answer the age-rating questionnaire to match what the app really shows — an understated rating is a rejection and can get the app removed.' : ''
        }`,
        automatable: 'partial',
      });
    }
  }

  // —— Look-alike apps across uploads (4.3 spam) ——
  const sim = b.similarApps ?? [];
  if (sim.length) {
    const top = sim[0]!;
    const strong = sim.filter((x) => x.score >= 0.7);
    out.push({
      id: '4.3-spam',
      section: 'design',
      guideline: '4.3(a) Spam · duplicate apps',
      title: 'Not a copy of another app you uploaded',
      status: top.score >= 0.85 || strong.length >= 2 ? 'fail' : top.score >= 0.5 ? 'warn' : 'pass',
      detail: `Shares its code with ${sim.length} other uploaded app(s): ${sim
        .slice(0, 6)
        .map((x) => `${x.appName}${x.bundleId ? ` (${x.bundleId})` : ''} ${Math.round(x.score * 100)} % — ${x.reasons.join(', ')}`)
        .join(' · ')}. Apple rejects "many similar apps" from one developer and may terminate the account (4.3(a), 5.6). Ship one app with the variations as in-app options.`,
      automatable: 'partial',
    });
  }

  // —— Live Remote Config (opt-in) ——
  const rc = b.remoteConfig;
  if (rc) {
    if (rc.error) {
      out.push({ id: 'remote-config-live', section: 'performance', guideline: '2.3.1 Live server config', title: 'Live Remote Config', status: 'info', detail: `Could not fetch Firebase Remote Config for ${rc.project}: ${rc.error}`, automatable: 'partial' });
    } else {
      const user = rc.in ?? {};
      const reviewer = rc.us ?? {};
      const keys = [...new Set([...Object.keys(user), ...Object.keys(reviewer)])];
      const flagged = keys
        .map((k) => ({ k, c: classifyConfigName(k), v: user[k] ?? reviewer[k] ?? '' }))
        .filter((x) => x.c && ['decoy', 'pay-channel', 'web-content', 'currency', 'cash-out', 'betting', 'random-chat'].includes(x.c.category));
      const urls = keys.flatMap((k) => [user[k], reviewer[k]].filter(Boolean).flatMap((v) => (v!.match(/https?:\/\/[^\s"'<>]+/g) ?? []).map((u) => ({ k, u, c: classifyUrl(u) })))).filter((x) => x.c);
      const on = (v: string) => /^(true|1|yes|on|enabled?)$/i.test(v.trim());
      const decoyOn = flagged.filter((x) => x.c!.category === 'decoy' && (on(user[x.k] ?? '') || on(reviewer[x.k] ?? '')));
      const problems: string[] = [];
      if (rc.differs.length) problems.push(`returns different values to a US reviewer than to users in India for: ${list(rc.differs, 8)}`);
      if (decoyOn.length) problems.push(`decoy / real-app switch is ON: ${decoyOn.map((x) => `${x.k} = ${user[x.k] ?? reviewer[x.k]}`).join(', ')}`);
      if (urls.length) problems.push(`payment / top-up URLs served: ${[...new Set(urls.map((x) => `${x.k} → ${x.u}`))].slice(0, 5).join(' · ')}`);
      out.push({
        id: 'remote-config-live',
        section: 'performance',
        guideline: '2.3.1 Live server config',
        title: 'Live Remote Config does not hide features',
        status: rc.differs.length || decoyOn.length ? 'fail' : urls.length || flagged.length ? 'warn' : keys.length ? 'pass' : 'info',
        detail: !keys.length
          ? `Firebase project ${rc.project} has no Remote Config template (state ${rc.state ?? '?'}) — this app's switches are served by its own backend (Firestore / its API), which cannot be read from the build. The compiled switch names are listed under "Server-controlled switches".`
          : `Fetched ${keys.length} live value(s) from Firebase project ${rc.project} (state ${rc.state ?? '?'}).${
          flagged.length ? ` Relevant: ${flagged.slice(0, 10).map((x) => `${x.k} = ${JSON.stringify((user[x.k] ?? reviewer[x.k] ?? '').slice(0, 60))}`).join(', ')}.` : ''
        }${problems.length ? ` ${problems.join('; ')}.` : ''}`,
        automatable: 'partial',
      });
    }
  }

  return out;
}
