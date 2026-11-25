import { get, list, put } from '@vercel/blob';
import type { AnalyzeResponse, BinaryFindings, SubmissionMeta } from './types';

/** Small per-upload fingerprint stored at fingerprints/<report id>.json for cross-upload comparison. */
export type Fingerprint = {
  id: string;
  createdAt: string;
  appName: string;
  bundleId?: string;
  teamId?: string;
  teamName?: string;
  iconHash?: string;
  types: string[];
  config: string[];
  screens: string[];
  sdks: string[];
  prefixes: string[];
  /** Class names were renamed to dictionary words — type / screen names say nothing. */
  renamed?: boolean;
  /** First-party web domains (survive class renaming). */
  domains?: string[];
  firebaseProject?: string;
  version?: string;
  build?: string;
  endpoints?: string[];
  assets?: string[];
  gates?: string[];
  scripts?: string[];
  extensions?: string[];
  payKeys?: string[];
};

const PREFIX = 'fingerprints/';

export function fingerprintOf(meta: SubmissionMeta, b: BinaryFindings, id: string, createdAt: string): Fingerprint {
  return {
    id,
    createdAt,
    appName: meta.appName || b.info?.displayName || '?',
    bundleId: b.info?.bundleId ?? b.archiveInfo?.bundleId ?? meta.bundleId,
    teamId: b.provisioning?.teamId,
    teamName: b.provisioning?.teamName,
    iconHash: b.iconHash,
    types: b.appTypeNames ?? [],
    config: [...new Set((b.configFlags ?? []).map((x) => x.name.toLowerCase()))],
    screens: [...new Set((b.screens ?? []).map((x) => x.name))],
    sdks: [...new Set(b.sdks.map((x) => x.name))],
    prefixes: b.renamedClasses ? [] : [...new Set((b.identityNames ?? []).filter((n) => /app classes named/.test(n.source)).map((n) => n.name))],
    renamed: Boolean(b.renamedClasses) || undefined,
    domains: [...new Set((b.webDomains ?? []).map((d) => d.toLowerCase().replace(/^www\./, '')))].slice(0, 100),
    firebaseProject: b.firebase?.projectId,
    version: b.info?.version,
    build: b.info?.build,
    endpoints: (b.endpoints ?? []).map((e) => e.path).slice(0, 250),
    assets: (b.assetNames?.sample ?? []).slice(0, 60),
    gates: (b.reviewGates ?? []).map((g) => g.value).slice(0, 40),
    scripts: (b.uiScripts ?? []).map((x) => x.script),
    extensions: (b.extensions ?? []).map((x) => x.label),
    payKeys: (b.configFlags ?? []).filter((x) => ['decoy', 'pay-channel', 'web-content', 'currency', 'cash-out', 'betting', 'random-chat'].includes(x.category)).map((x) => x.name),
  };
}

export function fingerprintFromReport(r: AnalyzeResponse & { reviewId?: string; createdAt?: string }): Fingerprint | null {
  if (!r.binary || !r.reviewId) return null;
  return fingerprintOf(r.meta, r.binary, r.reviewId, r.createdAt ?? new Date().toISOString());
}

/** Names every app has — sharing them says nothing. */
const GENERIC = /^(AppDelegate|SceneDelegate|ContentView|RootView|MainView|HomeView|LoginView|SignUpView|SignupView|ProfileView|SettingsView|SearchView|MainTabView|TabBarView|TabView|SplashView|OnboardingView|EmptyStateView|LoadingView|ErrorView|WebView|ImagePicker|CameraView|MapView|Constants|Utils|Utilities|Helpers?|Extensions?|NetworkManager|APIManager|APIClient|ApiClient|User|UserModel|Theme|Colors|Fonts|Strings|Keys|Config|AppConfig|Router|Coordinator|ViewModel|BaseViewController|BaseView)$/;

function distinctiveTypes(xs: string[]): string[] {
  return [...new Set(xs.filter((x) => !x.endsWith('.CodingKeys') && !GENERIC.test(x.split('.').pop()!)))];
}
/** Config keys of one or two short words ("appurl", "banned") are common; longer ones identify a codebase. */
/** Debug / sandbox toggles ship inside SDKs (Adjust, Facebook, Firebase) — every app has them. */
const SDK_DEBUG_KEY = /debug|sandbox|staging|logging|logger|verbose|testmode|devmode|isdev/;
function distinctiveKeys(xs: string[]): string[] {
  return [...new Set(xs.filter((x) => x.length >= 9 && !SDK_DEBUG_KEY.test(x)))];
}

/** Shared names needed for full similarity: `cap` for big apps, ~half the smaller app for small ones (at least `floor`). */
function saturation(a: string[], b: string[], cap: number, floor = 5): number {
  return Math.min(cap, Math.max(floor, Math.ceil(Math.min(a.length, b.length) * 0.5)));
}

function shared(a: string[], b: string[]): number {
  const B = new Set(b);
  return a.filter((x) => B.has(x)).length;
}

/** |A ∩ B| / min(|A|, |B|) — "one is built from the other" even when sizes differ. */
function overlap(a: string[], b: string[]): number {
  if (!a.length || !b.length) return -1;
  return shared([...new Set(a)], [...new Set(b)]) / Math.min(new Set(a).size, new Set(b).size);
}

/**
 * Independent apps almost never share a dozen distinctive type names or config keys, so those dimensions
 * are scored by the COUNT of shared distinctive names (saturating), not by set ratios — a reskin that adds
 * a decoy UI keeps the shared core while doubling its size.
 */
export function compare(a: Fingerprint, b: Fingerprint): { score: number; reasons: string[] } {
  const reasons: string[] = [];
  const dims: { weight: number; value: number }[] = [];

  // Renamed builds: compare what renaming cannot change (server keys, domains, SDKs, icon, Firebase project)
  const renamed = a.renamed || b.renamed;
  const ta = renamed ? [] : distinctiveTypes(a.types);
  const tb = renamed ? [] : distinctiveTypes(b.types);
  if (ta.length && tb.length) {
    const n = shared(ta, tb);
    dims.push({ weight: 0.35, value: Math.min(1, n / saturation(ta, tb, 15)) });
    if (n >= 5) reasons.push(`${n} app types in common (${ta.filter((x) => tb.includes(x)).slice(0, 4).join(', ')}…)`);
  }
  const ca = distinctiveKeys(a.config);
  const cb = distinctiveKeys(b.config);
  if (ca.length && cb.length) {
    const n = shared(ca, cb);
    dims.push({ weight: 0.3, value: Math.min(1, n / saturation(ca, cb, 12)) });
    if (n >= 2) reasons.push(`${n} config keys in common (${ca.filter((x) => cb.includes(x)).slice(0, 4).join(', ')}…)`);
  }
  const sa = renamed ? [] : distinctiveTypes(a.screens);
  const sb = renamed ? [] : distinctiveTypes(b.screens);
  if (sa.length && sb.length) {
    const n = shared(sa, sb);
    dims.push({ weight: 0.1, value: Math.min(1, n / saturation(sa, sb, 8, 3)) });
    if (n >= 3) reasons.push(`${n} screens in common`);
  }
  const k = overlap(a.sdks, b.sdks);
  if (k >= 0) {
    dims.push({ weight: 0.1, value: k });
    if (k >= 0.8 && Math.min(a.sdks.length, b.sdks.length) >= 5) reasons.push(`SDK set ${Math.round(k * 100)} % the same`);
  }
  if (a.prefixes.length && b.prefixes.length) {
    const n = shared(a.prefixes, b.prefixes);
    dims.push({ weight: 0.15, value: n ? 1 : 0 });
    if (n) reasons.push(`same class prefix (${a.prefixes.filter((x) => b.prefixes.includes(x)).join(', ')})`);
  }

  const da = a.domains ?? [];
  const db = b.domains ?? [];
  if (da.length && db.length) {
    const n = shared(da, db);
    dims.push({ weight: 0.2, value: Math.min(1, n / saturation(da, db, 4, 2)) });
    if (n >= 2) reasons.push(`${n} own domains in common (${da.filter((x) => db.includes(x)).slice(0, 3).join(', ')})`);
  }

  const weight = dims.reduce((x, d) => x + d.weight, 0);
  let score = weight ? dims.reduce((x, d) => x + d.weight * d.value, 0) / weight : 0;
  // A shared SDK stack alone is common between unrelated apps — below the 0.5 reporting line on its own.
  if (dims.length === 1 && k >= 0) score *= 0.4;
  // Without type / screen names (renamed or missing), a handful of shared keys is a warning, not proof
  const sharedKeys = ca.length && cb.length ? shared(ca, cb) : 0;
  if (!(ta.length && tb.length) && !(sa.length && sb.length) && sharedKeys < 10) score = Math.min(score, 0.75);
  if (a.iconHash && a.iconHash === b.iconHash) {
    score += 0.2;
    reasons.push('identical app icon');
  }
  if (a.firebaseProject && a.firebaseProject === b.firebaseProject) {
    score += 0.15;
    reasons.push(`same Firebase project (${a.firebaseProject})`);
  }
  if (renamed && score >= 0.5) reasons.push('class names renamed — compared by server keys, domains, SDKs and assets');
  if (a.teamId && a.teamId === b.teamId) {
    score += 0.05;
    reasons.push(`same signing team${a.teamName ? ` (${a.teamName})` : ''}`);
  }
  return { score: Math.min(1, score), reasons };
}

export async function saveFingerprint(fp: Fingerprint): Promise<void> {
  await put(`${PREFIX}${fp.id}.json`, JSON.stringify(fp), { access: 'private', contentType: 'application/json', addRandomSuffix: false, allowOverwrite: true });
}

export async function loadFingerprints(limit = 300): Promise<Fingerprint[]> {
  const { blobs } = await list({ prefix: PREFIX, limit: 1000 });
  const recent = blobs.sort((x, y) => +new Date(y.uploadedAt) - +new Date(x.uploadedAt)).slice(0, limit);
  const out = await Promise.all(
    recent.map(async (bl) => {
      try {
        const r = await get(bl.pathname, { access: 'private', useCache: false });
        return r && r.statusCode === 200 ? ((await new Response(r.stream).json()) as Fingerprint) : null;
      } catch {
        return null;
      }
    }),
  );
  return out.filter((x): x is Fingerprint => x !== null);
}

/** Other apps (different bundle id) whose code overlaps with `fp`, best first. */
export async function findSimilar(fp: Fingerprint, excludeId?: string, preloaded?: Fingerprint[]): Promise<NonNullable<BinaryFindings['similarApps']>> {
  const all = preloaded ?? (await loadFingerprints());
  const best = new Map<string, { id: string; appName: string; bundleId?: string; createdAt: string; score: number; reasons: string[] }>();
  for (const other of all) {
    if (other.id === excludeId || other.id === fp.id) continue;
    // Same bundle id under another name is a reskin and is compared.
    // Same name under another bundle id = a dev / prod variant of the same app (reskins change the name).
    if (other.appName.trim().toLowerCase() === fp.appName.trim().toLowerCase()) continue;
    const { score, reasons } = compare(fp, other);
    if (score < 0.5) continue;
    const key = other.bundleId ?? other.appName;
    const prev = best.get(key);
    if (!prev || prev.score < score) best.set(key, { id: other.id, appName: other.appName, bundleId: other.bundleId, createdAt: other.createdAt, score, reasons });
  }
  return [...best.values()].sort((x, y) => y.score - x.score).slice(0, 10);
}

/** The latest earlier upload of the same app (same name). */
export function findPrevious(fp: Fingerprint, all: Fingerprint[]): Fingerprint | null {
  const name = fp.appName.trim().toLowerCase();
  const t = +new Date(fp.createdAt);
  const prev = all
    // Name only: dev builds of different apps share bundle ids like "app.ios.dev"
    .filter((o) => o.id !== fp.id && +new Date(o.createdAt) < t && o.appName.trim().toLowerCase() === name)
    .sort((a, b) => +new Date(b.createdAt) - +new Date(a.createdAt));
  return prev[0] ?? null;
}

/** What changed between two uploads of one app. Only lists dimensions both fingerprints recorded. */
export function diffFingerprints(prev: Fingerprint, cur: Fingerprint): NonNullable<BinaryFindings['sinceLast']> {
  const added: Record<string, string[]> = {};
  const removed: Record<string, string[]> = {};
  const notes: string[] = [];
  const dim = (label: string, a?: string[], b?: string[]) => {
    if (!a || !b) return;
    const A = new Set(a);
    const B = new Set(b);
    const plus = [...B].filter((x) => !A.has(x));
    const minus = [...A].filter((x) => !B.has(x));
    if (plus.length) added[label] = plus.slice(0, 40);
    if (minus.length) removed[label] = minus.slice(0, 40);
  };
  dim('server switches (payment / decoy / currency…)', prev.payKeys, cur.payKeys);
  dim('config keys', prev.config, cur.config);
  dim('SDKs', prev.sdks, cur.sdks);
  dim('own domains', prev.domains, cur.domains);
  dim('API endpoints', prev.endpoints, cur.endpoints);
  dim('reviewer / region gates', prev.gates, cur.gates);
  dim('UI text scripts', prev.scripts, cur.scripts);
  dim('extensions', prev.extensions, cur.extensions);
  if (!prev.renamed && !cur.renamed) {
    dim('screens', prev.screens, cur.screens);
    dim('app types', prev.types, cur.types);
  }
  dim('assets', prev.assets, cur.assets);
  if (!prev.renamed && cur.renamed) notes.push('class names are now renamed to random words (were readable in the previous upload)');
  if (prev.renamed && !cur.renamed) notes.push('class names are readable again (were renamed in the previous upload)');
  if (prev.bundleId && cur.bundleId && prev.bundleId !== cur.bundleId) notes.push(`bundle id changed ${prev.bundleId} → ${cur.bundleId}`);
  if (prev.teamId && cur.teamId && prev.teamId !== cur.teamId) notes.push(`signing team changed ${prev.teamName ?? prev.teamId} → ${cur.teamName ?? cur.teamId}`);
  if (prev.iconHash && cur.iconHash && prev.iconHash !== cur.iconHash) notes.push('app icon changed');
  if (prev.firebaseProject && cur.firebaseProject && prev.firebaseProject !== cur.firebaseProject) notes.push(`Firebase project changed ${prev.firebaseProject} → ${cur.firebaseProject}`);
  if (prev.version || cur.version) notes.unshift(`version ${prev.version ?? '?'} (${prev.build ?? '?'}) → ${cur.version ?? '?'} (${cur.build ?? '?'})`);
  return { id: prev.id, createdAt: prev.createdAt, version: prev.version, added, removed, notes };
}
