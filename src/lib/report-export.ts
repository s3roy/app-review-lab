import { SECTION_META } from './guidelines';
import type { AnalyzeResponse, GuidelineSection } from './types';

const ORDER: GuidelineSection[] = ['safety', 'performance', 'business', 'design', 'legal'];
const ICON = { pass: '✅', warn: '⚠️', fail: '❌', info: 'ℹ️' } as const;
const VERDICT = { ready: 'Ready to submit', 'needs-attention': 'Needs attention', 'likely-reject': 'Likely rejection' } as const;

export function verdictLabel(v: AnalyzeResponse['summary']['verdict'] | undefined): string {
  return v ? VERDICT[v] : '—';
}

/** Full report as Markdown — paste into a PR, Notion, or a ticket. */
export function toMarkdown(r: AnalyzeResponse, link?: string): string {
  const b = r.binary;
  const i = b?.info;
  const lines = [
    `# App Review Lab — ${r.meta.appName}`,
    '',
    `**${verdictLabel(r.summary.verdict)}** · score ${r.summary.score} · ${r.summary.fail} fail · ${r.summary.warn} warn · ${r.summary.pass} pass`,
    link ? `\nReport: ${link}` : '',
    r.summary.deductions?.length
      ? `\nScore = 100 ${r.summary.deductions.map((d) => `− ${d.points} (${d.title})`).join(' ')} = ${r.summary.score}`
      : '',
    '',
  ];
  if (b) {
    lines.push('## Build', '');
    lines.push(`- File: ${b.fileName} (${(b.fileSizeBytes / 1024 ** 2).toFixed(1)} MB, ${b.archiveKind})`);
    if (i) {
      lines.push(`- Bundle: ${i.bundleId ?? '—'} · v${i.version ?? '?'} (${i.build ?? '?'}) · min iOS ${i.minOS ?? '?'} · SDK ${i.sdkVersion ?? '?'}`);
    }
    if (b.provisioning) lines.push(`- Signing: ${b.provisioning.kind} · ${b.provisioning.name ?? ''}`);
    if (b.sdks.length) lines.push(`- Frameworks: ${b.sdks.map((s) => s.name).join(', ')}`);
    if (b.obfuscation && b.obfuscation.verdict !== 'none') lines.push(`- **Obfuscation: ${b.obfuscation.verdict}** — ${b.obfuscation.reasons.join(' ')}`);
    if (b.webDomains?.length) lines.push(`- Web domains: ${b.webDomains.join(', ')}`);
    if (b.linkedApis?.length) lines.push(`- System capabilities: ${b.linkedApis.map((l) => `${l.framework} (${l.by.join(', ')})`).join('; ')}`);
    if (b.screens?.length) lines.push(`- Screens: ${b.screens.map((sc) => sc.name).join(', ')}`);
    if (b.similarApps?.length) lines.push(`- Look-alike uploads: ${b.similarApps.map((x) => `${x.appName} ${Math.round(x.score * 100)} %`).join(', ')}`);
    if (b.secrets?.length) lines.push(`- Credentials (masked): ${b.secrets.map((x) => `${x.kind} ${x.sample}`).join('; ')}`);
    if (b.signedEntitlements) lines.push(`- Signed entitlements: ${b.signedEntitlements.keys.join(', ')}`);
    if (b.remoteConfig && !b.remoteConfig.error) lines.push(`- Live Remote Config (${b.remoteConfig.project}): ${Object.keys(b.remoteConfig.in ?? {}).length} keys, differs US vs IN: ${b.remoteConfig.differs.join(', ') || 'none'}`);
    if (b.hermes?.length) lines.push(`- Hermes bundles: ${b.hermes.map((h) => `${h.file} v${h.version}`).join(', ')}`);
    if (b.configFlags?.length) {
      lines.push('', '### Server-controlled switches', '');
      for (const cat of [...new Set(b.configFlags.map((f) => f.category))]) {
        lines.push(`- **${cat}**: ${b.configFlags.filter((f) => f.category === cat).map((f) => `\`${f.name}\``).join(', ')}`);
      }
    }
    if (b.identityNames && b.identityNames.length > 1) {
      lines.push('', `- App names in build: ${[...new Set(b.identityNames.map((n) => n.name))].join(', ')}`);
    }
    if (b.paymentSignals?.length) {
      lines.push('', '### Payment & review-switch signals', '');
      for (const x of b.paymentSignals) lines.push(`- **${x.strength}** \`${x.kind}\` \`${x.value}\` — ${x.why} (${x.files.join(', ')})`);
    }
    lines.push('');
  }
  for (const sec of ORDER) {
    const cs = r.checks.filter((c) => c.section === sec);
    if (!cs.length) continue;
    lines.push(`## ${SECTION_META[sec].label}`, '');
    for (const c of cs) lines.push(`- ${ICON[c.status]} **${c.guideline} — ${c.title}**: ${c.detail}`);
    lines.push('');
  }
  return lines.join('\n');
}

/** Draft for App Store Connect → "Notes for Review". Edit before pasting. */
export function reviewNotes(r: AnalyzeResponse): string {
  const m = r.meta;
  const b = r.binary;
  const out: string[] = [];
  out.push(`${m.appName}${b?.info?.version ? ` ${b.info.version}` : ''} — notes for App Review`);
  out.push('');
  if (m.hasLogin) {
    out.push('Sign-in is required. Demo account:');
    out.push(`  Username: ${m.demoAccount || '<demo account>'}`);
    out.push(`  Password: ${m.demoPassword || '<demo password>'}`);
    out.push('');
  } else {
    out.push('No account is required — all features are available without signing in.');
    out.push('');
  }
  const perms = b?.info ? Object.entries(b.info.usageStrings) : [];
  if (perms.length) {
    out.push('Permissions and where they are used:');
    for (const [k, v] of perms) out.push(`  • ${k.replace(/^NS|UsageDescription$/g, '')}: ${v || '<explain the screen/feature that asks>'}`);
    out.push('');
  }
  if (m.hasIap) out.push('In-app purchases are made with StoreKit. To test: <steps to reach the paywall>. Restore Purchases is in <location>.');
  if (m.hasUgc) out.push('User-generated content: users can report content and block users from <location>; reports are reviewed within 24 hours; contact <email>.');
  if (m.hasThirdPartyLogin || m.hasSignInWithApple) out.push('Sign in with Apple is offered alongside other sign-in options on the login screen.');
  if (b?.backgroundModes.length) out.push(`Background modes (${b.backgroundModes.join(', ')}) are used for: <explain>.`);
  if (m.medicalClaims) out.push('Medical/health information is sourced from <source>; the app does not diagnose. Regulatory docs: <link>.');
  if (m.cryptoFeatures) out.push('Crypto features: <licensing / jurisdiction details>. No on-device mining.');
  if (b?.info?.atsArbitraryLoads) out.push('ATS exception (NSAllowsArbitraryLoads) is needed because: <reason>.');
  out.push('');
  out.push(`Support: ${m.supportUrl || '<support URL>'}`);
  return out.join('\n');
}

export function download(name: string, text: string, type = 'text/markdown') {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

// —— Per-browser history (only ids + summary; the report lives in Blob) ——
export type RecentReview = { id: string; appName: string; score: number; verdict?: string; at: string };
const KEY = 'app-review-recent';

export function loadRecent(): RecentReview[] {
  try {
    return JSON.parse(localStorage.getItem(KEY) || '[]') as RecentReview[];
  } catch {
    return [];
  }
}

/** Keep only ids that still exist on the server; returns the pruned list. */
export function pruneRecent(existing: Set<string>): RecentReview[] {
  const kept = loadRecent().filter((x) => existing.has(x.id));
  try {
    localStorage.setItem(KEY, JSON.stringify(kept));
  } catch {
    /* storage blocked */
  }
  return kept;
}

export function pushRecent(r: AnalyzeResponse) {
  if (!r.reviewId) return;
  try {
    const next = [
      { id: r.reviewId, appName: r.meta.appName, score: r.summary.score, verdict: r.summary.verdict, at: new Date().toISOString() },
      ...loadRecent().filter((x) => x.id !== r.reviewId),
    ].slice(0, 20);
    localStorage.setItem(KEY, JSON.stringify(next));
  } catch {
    /* storage blocked — history is a convenience only */
  }
}
