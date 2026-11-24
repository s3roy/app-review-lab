import AdmZip, { type IZipEntry } from 'adm-zip';
import type { BinaryFindings, BundleInfo, PrivacyManifest, Provisioning, SdkFinding } from './types';
import {
  DEPRECATED_API_HINTS,
  LISTED_SDKS,
  LOGIN_HINTS,
  OBJECTIONABLE_HINTS,
  PAYMENT_HINTS,
  PRIVATE_API_HINTS,
  PROTECTED_API_USAGE,
  REQUIRED_REASON_APIS,
  SECRET_HINTS,
  PAYMENT_GATEWAY_HOSTS,
  PAYMENT_PATH_WORDS,
  BENIGN_URL_HOSTS,
  PAYMENT_FLOW_WORDS,
  WEBVIEW_HINTS,
} from './apple-rules';
import { isDict, parseMobileProvision, parsePlist, str, strArr, type PlistDict } from './plist';

const USAGE_KEYS = [
  'NSCameraUsageDescription',
  'NSMicrophoneUsageDescription',
  'NSPhotoLibraryUsageDescription',
  'NSPhotoLibraryAddUsageDescription',
  'NSLocationWhenInUseUsageDescription',
  'NSLocationAlwaysAndWhenInUseUsageDescription',
  'NSContactsUsageDescription',
  'NSCalendarsUsageDescription',
  'NSCalendarsFullAccessUsageDescription',
  'NSRemindersUsageDescription',
  'NSMotionUsageDescription',
  'NSHealthShareUsageDescription',
  'NSHealthUpdateUsageDescription',
  'NSBluetoothAlwaysUsageDescription',
  'NSFaceIDUsageDescription',
  'NSUserTrackingUsageDescription',
  'NSSpeechRecognitionUsageDescription',
  'NSAppleMusicUsageDescription',
  'NSLocalNetworkUsageDescription',
];

/** Per-file scan cap (uncompressed) and total budget — keeps a 60 s function inside its limits. */
const MAX_FILE_SCAN = 300 * 1024 * 1024;
const MAX_TOTAL_SCAN = 1200 * 1024 * 1024;
const TEXT_EXT = /\.(js|jsbundle|hbc|json|plist|strings|html|txt|xml|cfg|config)$/i;
const SKIP_EXT = /\.(png|jpe?g|gif|webp|heic|car|ttf|otf|woff2?|mp3|mp4|mov|m4a|wav|caf|nib|storyboardc|mlmodelc|bin)$/i;

function isMachO(buf: Buffer): boolean {
  if (buf.length < 4) return false;
  const m = buf.readUInt32BE(0);
  return m === 0xcffaedfe || m === 0xcefaedfe || m === 0xcafebabe || m === 0xfeedfacf || m === 0xfeedface;
}

/** Buffer.indexOf is memchr-fast and avoids converting 100 MB binaries to strings. */
function findAll(buf: Buffer, needles: string[]): string[] {
  return needles.filter((n) => buf.indexOf(n, 0, 'latin1') !== -1).map((n) => n.trim());
}

/** Innermost .app / .framework / .appex directory containing a path. */
function bundleRootOf(path: string): string | null {
  const m = path.match(/^(.*\.(?:app|framework|appex))\//i);
  return m?.[1] ?? null;
}

function readBundleInfo(d: PlistDict): BundleInfo {
  const icons = isDict(d.CFBundleIcons) ? d.CFBundleIcons : null;
  const primary = icons && isDict(icons.CFBundlePrimaryIcon) ? icons.CFBundlePrimaryIcon : null;
  const ats = isDict(d.NSAppTransportSecurity) ? d.NSAppTransportSecurity : null;
  const usageStrings: Record<string, string> = {};
  for (const k of USAGE_KEYS) if (k in d) usageStrings[k] = str(d[k]) ?? '';
  return {
    bundleId: str(d.CFBundleIdentifier),
    displayName: str(d.CFBundleDisplayName) ?? str(d.CFBundleName),
    version: str(d.CFBundleShortVersionString),
    build: str(d.CFBundleVersion),
    minOS: str(d.MinimumOSVersion),
    executable: str(d.CFBundleExecutable),
    sdkVersion: str(d.DTPlatformVersion) ?? str(d.DTSDKName)?.replace(/^\D+/, ''),
    xcodeVersion: str(d.DTXcode),
    deviceFamily: Array.isArray(d.UIDeviceFamily) ? d.UIDeviceFamily.map(Number) : [1],
    requiresFullScreen: d.UIRequiresFullScreen === true,
    orientationsIpad: strArr(d['UISupportedInterfaceOrientations~ipad'] ?? d.UISupportedInterfaceOrientations),
    iconName: str(d.CFBundleIconName) ?? (primary ? str(primary.CFBundleIconName) : undefined),
    hasPrimaryIcon: Boolean(primary) || 'CFBundleIconFiles' in d || 'CFBundleIconName' in d,
    hasLaunchScreen: 'UILaunchStoryboardName' in d || 'UILaunchScreen' in d,
    encryptionExempt: typeof d.ITSAppUsesNonExemptEncryption === 'boolean' ? !d.ITSAppUsesNonExemptEncryption : undefined,
    atsArbitraryLoads: ats?.NSAllowsArbitraryLoads === true,
    queriesSchemesCount: strArr(d.LSApplicationQueriesSchemes).length,
    usageStrings,
  };
}

function readPrivacyManifest(bundle: string, d: PlistDict): PrivacyManifest {
  const apis = Array.isArray(d.NSPrivacyAccessedAPITypes) ? d.NSPrivacyAccessedAPITypes : [];
  const collected = Array.isArray(d.NSPrivacyCollectedDataTypes) ? d.NSPrivacyCollectedDataTypes : [];
  return {
    bundle,
    tracking: typeof d.NSPrivacyTracking === 'boolean' ? d.NSPrivacyTracking : undefined,
    trackingDomains: strArr(d.NSPrivacyTrackingDomains),
    apiCategories: apis.filter(isDict).map((a) => str(a.NSPrivacyAccessedAPIType) ?? '').filter(Boolean),
    collectedDataTypes: collected.filter(isDict).map((c) => str(c.NSPrivacyCollectedDataType) ?? '').filter(Boolean),
  };
}

function readProvisioning(d: PlistDict): Provisioning {
  const ent = isDict(d.Entitlements) ? d.Entitlements : {};
  const devices = Array.isArray(d.ProvisionedDevices) && d.ProvisionedDevices.length > 0;
  const getTaskAllow = ent['get-task-allow'] === true;
  const kind: Provisioning['kind'] =
    d.ProvisionsAllDevices === true ? 'enterprise' : devices ? (getTaskAllow ? 'development' : 'ad-hoc') : getTaskAllow ? 'development' : 'app-store';
  const exp = d.ExpirationDate instanceof Date ? d.ExpirationDate.toISOString() : str(d.ExpirationDate);
  return {
    name: str(d.Name),
    teamName: str(d.TeamName),
    teamId: strArr(d.TeamIdentifier)[0],
    expiration: exp,
    kind,
    getTaskAllow,
    apsEnvironment: str(ent['aps-environment']),
    entitlements: Object.keys(ent),
  };
}

function emptyFindings(fileName: string, size: number): BinaryFindings {
  return {
    fileName,
    fileSizeBytes: size,
    uncompressedBytes: 0,
    isZip: false,
    archiveKind: 'unknown',
    appBundles: [],
    hasInfoPlist: false,
    hasPrivacyManifest: false,
    privacyManifests: [],
    sdks: [],
    apiUsage: [],
    requiredReasonApis: [],
    usageDescriptionKeys: [],
    missingUsageHints: [],
    backgroundModes: [],
    entitlementsHints: [],
    stringsHits: {
      privateApiHints: [],
      deprecatedApiHints: [],
      paymentHints: [],
      loginSdkHints: [],
      secretHints: [],
      objectionableHints: [],
    },
    hitLocations: {},
    webUrls: [],
    paymentUrls: [],
    paymentFlowWords: [],
    webViewHints: [],
    scannedFiles: 0,
    parseNotes: [],
  };
}

export function parseIpaBuffer(fileName: string, data: Buffer): BinaryFindings {
  const f = emptyFindings(fileName, data.length);

  let zip: AdmZip;
  try {
    zip = new AdmZip(data);
    f.isZip = true;
  } catch {
    f.parseNotes.push('Could not open as zip — ran string heuristics on raw bytes only.');
    scanInto(f, data, true, true, fileName);
    return f;
  }

  const entries = zip
    .getEntries()
    .filter((e) => !e.isDirectory)
    .map((e) => ({ e, name: e.entryName.replace(/\\/g, '/') }))
    .filter(({ name }) => !name.split('/').includes('__MACOSX') && !/(^|\/)(dSYMs|BCSymbolMaps)\//i.test(name));

  const isXcarchive = entries.some(({ name }) => /(^|\/)Products\/Applications\/[^/]+\.app\//i.test(name));
  const isIpa = entries.some(({ name }) => /(^|\/)Payload\/[^/]+\.app\//i.test(name));
  f.archiveKind = isXcarchive ? 'xcarchive' : isIpa ? 'ipa' : 'zip';
  f.uncompressedBytes = entries.reduce((n, { e }) => n + e.header.size, 0);

  // Top-level app bundle = shortest prefix ending in ".app/"
  for (const { name } of entries) {
    const m = name.match(/^(.*?[^/]+\.app)\//i);
    if (m?.[1] && !f.appBundles.includes(`${m[1]}/`)) f.appBundles.push(`${m[1]}/`);
  }
  const app = f.appBundles[0]?.slice(0, -1);
  const byName = new Map(entries.map((x) => [x.name, x.e]));
  const read = (path: string): Buffer | null => {
    const e = byName.get(path);
    try {
      return e ? e.getData() : null;
    } catch {
      return null;
    }
  };

  // xcarchive root Info.plist
  if (isXcarchive) {
    const rootPlist = entries.find(({ name }) => /^(?:[^/]+\.xcarchive\/)?Info\.plist$/i.test(name));
    const d = rootPlist ? parsePlist(read(rootPlist.name) ?? Buffer.alloc(0)) : null;
    if (d) {
      const props = isDict(d.ApplicationProperties) ? d.ApplicationProperties : {};
      f.archiveInfo = {
        bundleId: str(props.CFBundleIdentifier),
        version: str(props.CFBundleShortVersionString),
        build: str(props.CFBundleVersion),
        signingIdentity: str(props.SigningIdentity),
        teamId: str(props.Team),
        name: str(d.Name),
      };
    }
  }

  if (!app) {
    f.parseNotes.push('No .app bundle found inside archive — upload a full .ipa or .xcarchive (zipped or as a folder).');
    for (const { e, name } of entries.slice(0, 200)) {
      const b = safeData(e);
      if (b) scanInto(f, b, true, true, name);
    }
    return f;
  }

  // Main Info.plist
  const infoBuf = read(`${app}/Info.plist`);
  if (infoBuf) {
    f.hasInfoPlist = true;
    const d = parsePlist(infoBuf);
    if (d) {
      f.info = readBundleInfo(d);
      f.usageDescriptionKeys = Object.keys(f.info.usageStrings);
      f.backgroundModes = strArr(d.UIBackgroundModes);
    } else {
      f.parseNotes.push('Info.plist could not be parsed.');
    }
  }

  // Privacy manifests for every bundle (app, frameworks, extensions)
  for (const { name } of entries) {
    if (!name.endsWith('/PrivacyInfo.xcprivacy') && !name.endsWith('.bundle/PrivacyInfo.xcprivacy')) continue;
    const owner = bundleRootOf(name) ?? app;
    const d = parsePlist(read(name) ?? Buffer.alloc(0));
    const pm = d ? readPrivacyManifest(owner, d) : { bundle: owner, trackingDomains: [], apiCategories: [], collectedDataTypes: [] };
    // Resource bundles (X.bundle/PrivacyInfo.xcprivacy) roll up into their framework/app
    const existing = f.privacyManifests.find((p) => p.bundle === owner);
    if (existing) {
      existing.apiCategories = [...new Set([...existing.apiCategories, ...pm.apiCategories])];
      existing.collectedDataTypes = [...new Set([...existing.collectedDataTypes, ...pm.collectedDataTypes])];
      existing.trackingDomains = [...new Set([...existing.trackingDomains, ...pm.trackingDomains])];
      existing.tracking ||= pm.tracking;
    } else f.privacyManifests.push(pm);
  }
  f.hasPrivacyManifest = f.privacyManifests.some((p) => p.bundle === app);

  // Provisioning profile
  const prov = read(`${app}/embedded.mobileprovision`);
  if (prov) {
    const d = parseMobileProvision(prov);
    if (d) f.provisioning = readProvisioning(d);
    f.entitlementsHints.push('embedded.mobileprovision');
  }

  // Embedded frameworks / SDKs
  const fwRoots = new Set<string>();
  for (const { name } of entries) {
    const m = name.match(new RegExp(`^${escapeRe(app)}/Frameworks/([^/]+)\\.(framework|dylib)`, 'i'));
    if (m) fwRoots.add(`${m[1]}|${m[2]}`);
  }
  const sdks: SdkFinding[] = [];
  for (const key of fwRoots) {
    const [sdk, kind] = key.split('|') as [string, string];
    const root = `${app}/Frameworks/${sdk}.${kind}`;
    sdks.push({
      name: sdk,
      listed: LISTED_SDKS.some((l) => l.toLowerCase() === sdk.toLowerCase()),
      hasManifest: f.privacyManifests.some((p) => p.bundle === root),
      signed: kind === 'dylib' || entries.some(({ name }) => name.startsWith(`${root}/_CodeSignature/`)),
    });
  }
  f.sdks = sdks.sort((a, b) => Number(b.listed) - Number(a.listed) || a.name.localeCompare(b.name));

  // String / symbol scan across Mach-O binaries and text resources
  const mainExe = `${app}/${f.info?.executable ?? app.split('/').pop()!.replace(/\.app$/i, '')}`;
  const rrHits = new Map<string, { bundle: string; category: string; label: string; symbol: string }>();
  const usageSymbolHits = new Map<string, string>();
  let budget = MAX_TOTAL_SCAN;
  // Main executable first so it is never skipped by the budget
  const ordered = [...entries].sort((a, b) => Number(b.name === mainExe) - Number(a.name === mainExe));
  for (const { e, name } of ordered) {
    const size = e.header.size;
    if (size <= 0 || size > MAX_FILE_SCAN || SKIP_EXT.test(name) || size > budget) continue;
    if (name.includes('.appex/')) continue; // extensions have their own Info.plist
    const buf = safeData(e);
    if (!buf) continue;
    const macho = isMachO(buf);
    const isMain = name === mainExe;
    if (!macho && !isMain && !TEXT_EXT.test(name)) continue;
    budget -= size;
    f.scannedFiles++;
    if (isMain) f.executableBytes = size;
    scanInto(f, buf, macho || isMain, !macho, name.slice(name.lastIndexOf('/', app.length - 1) + 1));
    if (!macho && !isMain) continue;
    const owner = bundleRootOf(name) ?? app;
    for (const rr of REQUIRED_REASON_APIS) {
      const sym = rr.symbols.find((s) => buf.indexOf(s, 0, 'latin1') !== -1);
      if (sym && !rrHits.has(`${owner}|${rr.category}`)) rrHits.set(`${owner}|${rr.category}`, { bundle: owner, ...rr, symbol: sym });
    }
    for (const pu of PROTECTED_API_USAGE) {
      if (usageSymbolHits.has(pu.key)) continue;
      const sym = pu.symbols.find((s) => buf.indexOf(s, 0, 'latin1') !== -1);
      if (sym) usageSymbolHits.set(pu.key, sym);
    }
  }
  if (budget <= 0) f.parseNotes.push('Scan budget reached — some large files were skipped.');

  f.requiredReasonApis = [...rrHits.values()].map((h) => ({
    ...h,
    declared: Boolean(f.privacyManifests.find((p) => p.bundle === h.bundle)?.apiCategories.includes(h.category)),
  }));

  const keys = new Set(f.usageDescriptionKeys);
  f.apiUsage = PROTECTED_API_USAGE.filter((pu) => usageSymbolHits.has(pu.key)).map((pu) => ({
    key: pu.key,
    label: pu.label,
    symbol: usageSymbolHits.get(pu.key)!,
    present: keys.has(pu.key) || (pu.alt ?? []).some((k) => keys.has(k)),
    severity: pu.severity,
  }));
  f.missingUsageHints = f.apiUsage.filter((u) => !u.present).map((u) => u.key);

  return f;
}

function safeData(e: IZipEntry): Buffer | null {
  try {
    return e.getData();
  } catch {
    return null;
  }
}

function escapeRe(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function scanInto(f: BinaryFindings, buf: Buffer, code: boolean, text = !code, where = '?') {
  const add = (bucket: keyof BinaryFindings['stringsHits'], hits: string[]) => {
    for (const h of hits) {
      if (!f.stringsHits[bucket].includes(h)) f.stringsHits[bucket].push(h);
      const locs = (f.hitLocations![h] ??= []);
      if (locs.length < 5 && !locs.includes(where)) locs.push(where);
    }
  };
  add('secretHints', findAll(buf, SECRET_HINTS));
  add('paymentHints', findAll(buf, PAYMENT_HINTS));
  add('loginSdkHints', findAll(buf, LOGIN_HINTS));
  if (text) add('objectionableHints', findAll(buf, OBJECTIONABLE_HINTS));
  if (code) {
    add('privateApiHints', findAll(buf, PRIVATE_API_HINTS));
    add('deprecatedApiHints', findAll(buf, DEPRECATED_API_HINTS));
    for (const h of findAll(buf, WEBVIEW_HINTS)) if (!f.webViewHints!.includes(h)) f.webViewHints!.push(h);
  }
  for (const w of PAYMENT_FLOW_WORDS) {
    if (buf.indexOf(w, 0, 'latin1') === -1 && buf.indexOf(w.toUpperCase(), 0, 'latin1') === -1 && buf.indexOf(cap(w), 0, 'latin1') === -1) continue;
    let row = f.paymentFlowWords!.find((x) => x.word === w);
    if (!row) f.paymentFlowWords!.push((row = { word: w, files: [] }));
    if (row.files.length < 5 && !row.files.includes(where)) row.files.push(where);
  }
  for (const url of extractUrls(buf)) noteUrl(f, url, where);
}

const cap = (w: string) => w[0]!.toUpperCase() + w.slice(1);

// —— URL extraction (byte-level; no 100 MB string conversions) ——
const URL_STARTS = ['https://', 'http://', 'www.', 'upi://'];
const URL_CHAR = new Uint8Array(256);
for (const c of "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~:/?#[]@!$&*+,;=%") URL_CHAR[c.charCodeAt(0)] = 1;
const MAX_URLS_PER_FILE = 3000;

function extractUrls(buf: Buffer): string[] {
  const out = new Set<string>();
  for (const start of URL_STARTS) {
    let pos = 0;
    while (out.size < MAX_URLS_PER_FILE) {
      const i = buf.indexOf(start, pos, 'latin1');
      if (i === -1) break;
      pos = i + start.length;
      if (start === 'www.' && i >= 2 && buf[i - 1] === 0x2f && buf[i - 2] === 0x2f) continue; // already caught as http(s)://www.
      let j = pos;
      while (j < buf.length && j - i < 300 && URL_CHAR[buf[j]!]) j++;
      let url = buf.toString('latin1', i, j).replace(/[.,;:!?*]+$/, '');
      if (start === 'www.') url = `https://${url}`;
      const host = hostOf(url);
      if (start !== 'upi://' && (!host || !/\.[a-z]{2,}$/i.test(host))) continue;
      out.add(url);
      pos = j;
    }
  }
  return [...out];
}

function hostOf(url: string): string {
  const m = url.match(/^[a-z]+:\/\/([^/?#:]+)/i);
  return (m?.[1] ?? '').toLowerCase();
}

function noteUrl(f: BinaryFindings, url: string, where: string) {
  const host = hostOf(url);
  const lower = url.toLowerCase();
  const gateway = PAYMENT_GATEWAY_HOSTS.find((g) => lower.includes(g));
  const benign = !gateway && BENIGN_URL_HOSTS.test(host);
  if (benign) return;
  const push = (list: { url: string; files: string[] }[], max: number) => {
    let row = list.find((x) => x.url === url);
    if (!row) {
      if (list.length >= max) return;
      list.push((row = { url, files: [] }));
    }
    if (row.files.length < 3 && !row.files.includes(where)) row.files.push(where);
  };
  push(f.webUrls!, 400);
  const path = url.slice(url.indexOf(host) + host.length);
  const word = path.match(PAYMENT_PATH_WORDS)?.[1];
  if (gateway || word) {
    const reason = gateway ? `payment gateway (${gateway})` : `path contains "${word}"`;
    let row = f.paymentUrls!.find((x) => x.url === url);
    if (!row && f.paymentUrls!.length < 100) f.paymentUrls!.push((row = { url, reason, files: [] }));
    if (row && row.files.length < 3 && !row.files.includes(where)) row.files.push(where);
  }
}
