import { createHash } from 'node:crypto';
import AdmZip, { type IZipEntry } from 'adm-zip';
import type { BinaryFindings, BundleInfo, PrivacyManifest, Provisioning, SdkFinding } from './types';
import {
  DEPRECATED_API_HINTS,
  LISTED_SDKS,
  LOGIN_HINTS,
  AUTH_SERVICES_USE,
  LOGIN_PROVIDER_CLASSES,
  LOGIN_PROVIDER_SDKS,
  OBJECTIONABLE_HINTS,
  PAYMENT_HINTS,
  PRIVATE_API_HINTS,
  PROTECTED_API_USAGE,
  REQUIRED_REASON_APIS,
  SECRET_HINTS,
  BENIGN_URL_HOSTS,
  CERT_HOST,
  PAYMENT_FLOW_WORDS,
  WEBVIEW_HINTS,
  REQUIRED_REASON_PRECISE,
  NOTABLE_FRAMEWORKS,
  BACKGROUND_EVIDENCE,
  DEBUG_TOOLS,
} from './apple-rules';
import { PaymentDetector, classifyUrl } from './payment-detect';
import { RuleScanner } from './content-rules';
import { analyzeObfuscation } from './obfuscation';
import { demangleObjCSwiftName, importBaseName, libShortName, parseMachO, viewControllers, type MachOInfo } from './macho';
import { analyzeReachability } from './reachability';
import { IntelScanner, classifyAssets, extensionLabel, readCarNames } from './build-intel';
import { parseNib } from './nib';
import { isHermes, parseHermes } from './hermes';
import { SecretScanner, mask } from './secrets';
import { ConfigScanner, namesFromLegalPage, namesFromPurposeStrings, type IdentityName } from './config-schema';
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
const MAX_MAIN_SCAN = 1536 * 1024 * 1024;
const TEXT_EXT = /\.(js|jsbundle|hbc|json|plist|strings|stringsdict|html?|txt|xml|cfg|config|lua|dart)$/i;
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
    queriesSchemes: strArr(d.LSApplicationQueriesSchemes).slice(0, 200),
    urlSchemes: [...new Set((Array.isArray(d.CFBundleURLTypes) ? d.CFBundleURLTypes : []).filter(isDict).flatMap((t) => strArr(t.CFBundleURLSchemes)))].slice(0, 50),
    atsExceptionDomains: ats && isDict(ats.NSExceptionDomains) ? Object.keys(ats.NSExceptionDomains).slice(0, 50) : [],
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

const DETECTORS = new WeakMap<BinaryFindings, PaymentDetector>();
const RULES = new WeakMap<BinaryFindings, RuleScanner>();
const rules = (f: BinaryFindings) => {
  let r = RULES.get(f);
  if (!r) RULES.set(f, (r = new RuleScanner()));
  return r;
};
const SECRETS = new WeakMap<BinaryFindings, SecretScanner>();
const sec = (f: BinaryFindings) => {
  let x = SECRETS.get(f);
  if (!x) SECRETS.set(f, (x = new SecretScanner()));
  return x;
};
/** Full Firebase client config (API key unmasked) — kept off the report, used only for the opt-in live fetch. */
const FIREBASE = new WeakMap<BinaryFindings, { apiKey: string; appId: string; projectId: string; senderId: string; bundleId: string }>();
export function firebaseConfigOf(f: BinaryFindings) {
  return FIREBASE.get(f) ?? null;
}
const rtcPresent = (f: BinaryFindings) => f.sdks.some((x) => /Zego|TXLiteAV|TRTC|Agora|LiveKit/i.test(x.name));

const INTEL = new WeakMap<BinaryFindings, IntelScanner>();
const intel = (f: BinaryFindings) => {
  let x = INTEL.get(f);
  if (!x) INTEL.set(f, (x = new IntelScanner()));
  return x;
};
const CONFIGS = new WeakMap<BinaryFindings, ConfigScanner>();
const cfg = (f: BinaryFindings) => {
  let c = CONFIGS.get(f);
  if (!c) CONFIGS.set(f, (c = new ConfigScanner()));
  return c;
};
const det = (f: BinaryFindings) => {
  let d = DETECTORS.get(f);
  if (!d) DETECTORS.set(f, (d = new PaymentDetector()));
  return d;
};

export function parseIpaBuffer(fileName: string, data: Buffer): BinaryFindings {
  const f = emptyFindings(fileName, data.length);
  try {
    return parseInner(f, data);
  } finally {
    finishPayment(f);
  }
}

/** Collect payment signals + first-party web domains into the findings. */
function finishPayment(f: BinaryFindings) {
  const d = det(f);
  if (f.info?.queriesSchemes?.length) d.noteQueriedSchemes(f.info.queriesSchemes, 'Info.plist');
  for (const host of f.info?.atsExceptionDomains ?? []) d.noteHost(host.replace(/^\./, ''));
  // Server-config flags: payment channel / web content feed 3.1.1, decoy / region feed the review-gate check
  const flags = cfg(f).result().slice(0, 150);
  f.configFlags = flags;
  for (const fl of flags) {
    if (fl.category === 'pay-channel') d.add('config-key', fl.name, 'server switch for payment provider / route', fl.strength, fl.files[0]!);
    else if (fl.category === 'web-content') d.add('config-key', fl.name, 'server switch / URL for WebView content', fl.strength, fl.files[0]!);
    else if (fl.category === 'decoy') d.add('gate', fl.name, 'server switch between decoy and real app', 'strong', fl.files[0]!);
    else if (fl.category === 'region') d.add('gate', fl.name, 'region switch', 'medium', fl.files[0]!);
  }
  f.paymentSignals = capPerKind(d.result(), 30);
  f.ruleHits = rules(f).result();
  f.secrets = sec(f).result();
  const fromEntitlements = (f.associatedDomains ?? []).map((x) => x.replace(/^(applinks|webcredentials|activitycontinuation|appclips):/, '').replace(/^\*\./, '').split('?')[0]!);
  f.webDomains = [...new Set([...fromEntitlements, ...(f.info?.atsExceptionDomains ?? []).map((h) => h.replace(/^\./, '')), ...d.hosts()])]
    .filter((h) => !BENIGN_URL_HOSTS.test(h) && !CERT_HOST.test(h) && !/^example\.|\.example$/.test(h))
    .slice(0, 40);
  const ix = intel(f);
  for (const u of f.webUrls ?? []) {
    const h = hostOf(u.url).replace(/^www\./, '');
    if (f.webDomains.some((x) => h === x || h.endsWith(`.${x}`))) ix.addUrl(u.url, u.files[0] ?? '?');
  }
  Object.assign(f, ix.result());
}

/** Keep reports readable on huge apps: at most `n` signals of each kind (strongest first). */
function capPerKind<T extends { kind: string }>(xs: T[], n: number): T[] {
  const seen = new Map<string, number>();
  return xs.filter((x) => {
    const c = (seen.get(x.kind) ?? 0) + 1;
    seen.set(x.kind, c);
    return c <= n;
  });
}

const COMMON_SCREEN_WORDS = /^(User|Users|Login|Main|Home|Profile|Custom|Base|Chat|Chats|Video|Call|Calls|Log|Logs|Setting|Settings|Search|List|Detail|Details|Table|Collection|Image|Photo|Live|Stream|Gift|Gifts|Wallet|Payment|Message|Messages|Notification|Splash|Launch|Onboarding|Tab|Root|Common|Empty|Loading|Alert|Popup|Menu|Side|Top|Bottom|Header|Footer|Cell|Item|Card|Story|Feed|Post|Comment|Friend|Friends|Follow|Account|Edit|Create|New|Add|Select|Filter|Language|Country|Phone|Otp|Verify|Help|Support|About|Web|Game|Games|Rank|Level|Vip|Recharge|Coin|Coins)$/;

function parseInner(f: BinaryFindings, data: Buffer): BinaryFindings {

  let zip: AdmZip;
  try {
    zip = new AdmZip(data);
    f.isZip = true;
  } catch {
    f.parseNotes.push('Could not open as zip — ran string heuristics on raw bytes only.');
    scanInto(f, data, true, true, f.fileName);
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

  // Every name the build uses for itself — mismatches mean reused / decoy code
  {
    const names: IdentityName[] = [];
    if (f.info?.displayName) names.push({ name: f.info.displayName, source: 'CFBundleDisplayName / CFBundleName' });
    if (f.info) names.push(...namesFromPurposeStrings(f.info.usageStrings));
    for (const { name } of entries) {
      if (!name.startsWith(`${app}/`) || name.slice(app.length + 1).includes('.framework/')) continue;
      if (!/\.(html?|txt|md)$/i.test(name) || !/(privacy|terms|eula|policy|tos|legal)/i.test(name)) continue;
      const html = read(name)?.toString('utf8') ?? '';
      names.push(...namesFromLegalPage(name, html));
    }
    for (const { name } of entries) {
      const m = name.match(new RegExp(`^${escapeRe(app)}/(?:Base\\.lproj/)?([A-Z][a-z0-9]{2,20})[A-Z][A-Za-z0-9]*(?:ViewController|Controller|Cell|View)\\.nib$`));
      if (m?.[1] && !COMMON_SCREEN_WORDS.test(m[1])) names.push({ name: m[1], source: `screen ${name.split('/').pop()}` });
    }
    f.identityNames = names.filter((n, i) => names.findIndex((x) => x.name.toLowerCase() === n.name.toLowerCase() && x.source === n.source) === i).slice(0, 30);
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
      version: (() => {
        const d = parsePlist(read(`${root}/Info.plist`) ?? Buffer.alloc(0));
        return d ? str(d.CFBundleShortVersionString) : undefined;
      })(),
    });
  }
  f.sdks = sdks.sort((a, b) => Number(b.listed) - Number(a.listed) || a.name.localeCompare(b.name));

  // App icon fingerprint (largest AppIcon*.png in the bundle root)
  {
    const icons = entries.filter(({ name }) => name.startsWith(`${app}/`) && /^AppIcon[^/]*\.png$/i.test(name.slice(app.length + 1)));
    const big = icons.sort((a, b) => b.e.header.size - a.e.header.size)[0];
    const bytes = big ? read(big.name) : null;
    if (bytes) f.iconHash = createHash('sha1').update(bytes).digest('hex');
  }

  // Asset catalogue + bundled resources (Lottie / images / video at the app root, not SDK bundles)
  {
    const names: string[] = [];
    const car = read(`${app}/Assets.car`);
    if (car) names.push(...readCarNames(car));
    for (const { name } of entries) {
      if (!name.startsWith(`${app}/`)) continue;
      const rel = name.slice(app.length + 1);
      if (/\.(framework|bundle|appex)\//.test(rel) || rel.includes('/_CodeSignature/')) continue;
      const m = rel.match(/(?:^|\/)([^/]+)\.(json|png|jpe?g|gif|webp|mp4|mov|svga|lottie|mp3|wav|caf)$/i);
      if (m && !/^(AppIcon|LaunchImage|GoogleService-Info|Info)/i.test(m[1]!)) names.push(m[1]!.replace(/@\dx$/, ''));
    }
    if (names.length) f.assetNames = classifyAssets([...new Set(names)], f.info?.displayName);
  }

  // Localizations shipped by the app itself
  f.localizations = [
    ...new Set(
      entries
        .filter(({ name }) => name.startsWith(`${app}/`) && !/\.(framework|bundle|appex)\//.test(name.slice(app.length + 1)))
        .map(({ name }) => name.slice(app.length + 1).match(/^([^/]+)\.lproj\//)?.[1])
        .filter((x): x is string => Boolean(x) && x !== 'Base'),
    ),
  ];

  // App extensions (PlugIns/*.appex)
  {
    const roots = new Set<string>();
    for (const { name } of entries) {
      const m = name.match(new RegExp(`^${escapeRe(app)}/(?:PlugIns|Extensions)/[^/]+\\.appex`));
      if (m) roots.add(m[0]);
    }
    const exts: NonNullable<BinaryFindings['extensions']> = [];
    for (const root of roots) {
      const d = parsePlist(read(`${root}/Info.plist`) ?? Buffer.alloc(0));
      const ns = d && isDict(d.NSExtension) ? d.NSExtension : {};
      const point = str(ns.NSExtensionPointIdentifier) ?? (d && 'EXAppExtensionAttributes' in d && isDict(d.EXAppExtensionAttributes) ? str(d.EXAppExtensionAttributes.EXExtensionPointIdentifier) : undefined);
      const bundleId = d ? str(d.CFBundleIdentifier) : undefined;
      const version = d ? str(d.CFBundleShortVersionString) : undefined;
      const build = d ? str(d.CFBundleVersion) : undefined;
      const exe = d ? str(d.CFBundleExecutable) : undefined;
      const mo = exe ? (() => {
        const b = read(`${root}/${exe}`);
        return b && isMachO(b) ? parseMachO(b) : null;
      })() : null;
      const entKeys = (() => {
        const x = mo?.entitlementsXml ? parsePlist(Buffer.from(mo.entitlementsXml, 'utf8')) : null;
        return x ? Object.keys(x) : [];
      })();
      const problems: string[] = [];
      const mainId = f.info?.bundleId;
      if (mainId && bundleId && !bundleId.startsWith(`${mainId}.`)) problems.push(`bundle id ${bundleId} is not prefixed with the app's ${mainId}. (ITMS-90355)`);
      if (f.info?.version && version && version !== f.info.version) problems.push(`version ${version} differs from the app's ${f.info.version} (ITMS-90473)`);
      if (f.info?.build && build && build !== f.info.build) problems.push(`build ${build} differs from the app's ${f.info.build}`);
      const hasPm = f.privacyManifests.some((p) => p.bundle === root);
      if (mo && !mo.encrypted && !hasPm && mo.imports.some((i) => /^(NSUserDefaults|_?stat|_?fstat|NSFileSystemFreeSize|systemUptime|mach_absolute_time)/.test(importBaseName(i.name)))) {
        problems.push('uses required-reason APIs but has no PrivacyInfo.xcprivacy of its own');
      }
      if (point === 'com.apple.broadcast-services-upload' && !f.usageDescriptionKeys.includes('NSMicrophoneUsageDescription')) problems.push('screen broadcast without a microphone purpose string (broadcasts usually capture audio)');
      exts.push({ name: root.split('/').pop()!, point, label: extensionLabel(point), bundleId, version, build, hasPrivacyManifest: hasPm, entitlements: entKeys, problems });
    }
    if (exts.length) f.extensions = exts;
  }

  // Firebase client config
  {
    const d = parsePlist(read(`${app}/GoogleService-Info.plist`) ?? Buffer.alloc(0));
    if (d) {
      const apiKey = str(d.API_KEY) ?? '';
      const cfgFull = { apiKey, appId: str(d.GOOGLE_APP_ID) ?? '', projectId: str(d.PROJECT_ID) ?? '', senderId: str(d.GCM_SENDER_ID) ?? '', bundleId: str(d.BUNDLE_ID) ?? f.info?.bundleId ?? '' };
      FIREBASE.set(f, cfgFull);
      f.firebase = { projectId: cfgFull.projectId, appId: cfgFull.appId, senderId: cfgFull.senderId, bundleId: cfgFull.bundleId, apiKey: apiKey ? mask(apiKey) : undefined };
    }
  }

  // String / symbol scan across Mach-O binaries and text resources.
  // Mach-Os that parse give exact evidence (import table, selectors, Swift metadata); strings are the fallback.
  const mainExe = `${app}/${f.info?.executable ?? app.split('/').pop()!.replace(/\.app$/i, '')}`;
  const rrHits = new Map<string, { bundle: string; category: string; label: string; symbol: string }>();
  const usage = new Map<string, { symbol: string; by: Set<string> }>();
  const linked = new Map<string, Set<string>>();
  const uiWebView = new Set<string>();
  const evidence = new Set<string>();
  const debugFound = new Map<string, { evidence: string; files: Set<string> }>();
  /** AuthenticationServices: which part each binary really uses (Sign in with Apple vs web login window…). */
  const authUse = new Map<string, Set<string>>();
  /** Login SDK classes defined or imported per binary (static links included). */
  const loginEvidence = new Map<string, Set<string>>();
  const evImports = [...new Set(Object.values(BACKGROUND_EVIDENCE).flatMap((x) => x.imports))];
  const evSelectors = [...new Set(Object.values(BACKGROUND_EVIDENCE).flatMap((x) => x.selectors))];
  let mainMo: MachOInfo | null = null;
  let mainBuf: Buffer | null = null;
  let mainWhere = '';
  f.binaries = [];
  let budget = MAX_TOTAL_SCAN;
  // Main executable first so it is never skipped by the budget
  const ordered = [...entries].sort((a, b) => Number(b.name === mainExe) - Number(a.name === mainExe));
  for (const { e, name } of ordered) {
    const size = e.header.size;
    const mainFile = name === mainExe;
    // The main executable is always scanned (up to 1.5 GB); everything else respects the caps.
    if (size <= 0 || SKIP_EXT.test(name)) continue;
    if (mainFile ? size > MAX_MAIN_SCAN : size > MAX_FILE_SCAN || size > budget) continue;
    if (name.includes('.appex/')) continue; // extensions have their own Info.plist
    const buf = safeData(e);
    if (!buf) continue;
    const macho = isMachO(buf);
    const isMain = name === mainExe;
    if (!macho && !isMain && !TEXT_EXT.test(name)) continue;
    budget -= size;
    f.scannedFiles++;
    if (isMain) {
      f.executableBytes = size;
      if (macho) f.obfuscation = analyzeObfuscation(buf);
    }
    const where = name.slice(name.lastIndexOf('/', app.length - 1) + 1);
    scanInto(f, buf, macho || isMain, !macho, where);
    if (!macho && !isMain) continue;
    const owner = bundleRootOf(name) ?? app;
    const mo = macho ? parseMachO(buf) : null;
    const precise = Boolean(mo && !mo.encrypted && (mo.imports.length > 0 || mo.dylibs.length > 0));

    if (mo && precise) {
      const who = binaryLabel(where);
      const imp = new Map<string, string>();
      for (const i of mo.imports) imp.set(importBaseName(i.name).replace(/\$.*$/, ''), libShortName(i.lib));
      const has = (x: string) => imp.has(x);
      const sel = (x: string) => mo.selectors.has(x) || mo.selectors.has(`${x}:`);
      const libs = mo.dylibs.map((d) => libShortName(d.path));
      const privateFw = mo.dylibs.filter((d) => /\/PrivateFrameworks\//.test(d.path)).map((d) => libShortName(d.path));
      const modules = new Map<string, number>();
      for (const t of mo.swiftTypes) if (t.module && !SYSTEM_SWIFT_MODULE.test(t.module)) modules.set(t.module, (modules.get(t.module) ?? 0) + 1);
      f.binaries.push({
        path: where,
        kind: isMain ? 'main' : /\.framework\//.test(where) ? 'framework' : /\.dylib$/.test(where) ? 'dylib' : 'other',
        arch: mo.arch,
        dylibs: mo.dylibs.length,
        imports: mo.imports.length,
        swiftTypes: mo.swiftTypes.length,
        objcClasses: mo.objcClasses.length,
        module: [...modules].sort((x, y) => y[1] - x[1])[0]?.[0],
        notable: [...new Set(libs.filter((l) => l in NOTABLE_FRAMEWORKS))],
        privateFrameworks: privateFw,
      });
      if (isMain) {
        mainMo = mo;
        mainBuf = buf;
        f.remoteCode = detectRemoteCode(f, mo, buf, has, sel);
        f.webLinkHandoff = detectWebLinkHandoff(mo, sel);
        mainWhere = where;
        f.preciseImports = true;
      }
      for (const rr of REQUIRED_REASON_APIS) {
        const key = `${owner}|${rr.category}`;
        if (rrHits.has(key)) continue;
        const pr = REQUIRED_REASON_PRECISE[rr.category];
        const sym = pr?.imports.find(has);
        const s2 = sym ? undefined : pr?.selectors.find(sel);
        if (sym) rrHits.set(key, { bundle: owner, ...rr, symbol: `${sym} (imported from ${imp.get(sym)})` });
        else if (s2) rrHits.set(key, { bundle: owner, ...rr, symbol: `${s2} (Objective-C call)` });
      }
      for (const pu of PROTECTED_API_USAGE) {
        const x = pu.symbols.find((y) => has(y) || sel(y));
        if (!x) continue;
        const u = usage.get(pu.key) ?? { symbol: has(x) ? `${x} (${imp.get(x)})` : x, by: new Set<string>() };
        u.by.add(who);
        usage.set(pu.key, u);
      }
      if (has('UIWebView')) uiWebView.add(who);
      for (const x of evImports) if (has(x)) evidence.add(x);
      for (const x of evSelectors) if (mo.selectors.has(x)) evidence.add(x);
      const classes = mo.objcClasses.map((c) => demangleObjCSwiftName(c).name);
      for (const tool of DEBUG_TOOLS) {
        const hit = classes.find((c) => tool.classes.some((k) => c === k || c.startsWith(k)));
        if (!hit) continue;
        const d = debugFound.get(tool.name) ?? { evidence: `class ${hit}`, files: new Set<string>() };
        d.files.add(who);
        debugFound.set(tool.name, d);
      }
      for (const pf of privateFw) {
        const h = `PrivateFrameworks/${pf}`;
        if (!f.stringsHits.privateApiHints.includes(h)) f.stringsHits.privateApiHints.push(h);
        (f.hitLocations![h] ??= []).push(where);
      }
      for (const l of libs) if (l in NOTABLE_FRAMEWORKS) (linked.get(l) ?? linked.set(l, new Set()).get(l)!).add(who);
      for (const [cls, use] of AUTH_SERVICES_USE) if (has(cls)) (authUse.get(who) ?? authUse.set(who, new Set()).get(who)!).add(use);
      const defined = new Set(classes);
      for (const [provider, names] of LOGIN_PROVIDER_CLASSES) {
        const hit = names.find((n) => has(n) || defined.has(n));
        if (hit) (loginEvidence.get(provider) ?? loginEvidence.set(provider, new Set()).get(provider)!).add(`${hit} in ${who}`);
      }
      // Firebase Auth (the app's own email / phone / OTP accounts) — Swift SDK 11+ has no FIR… classes
      if (defined.has('FIRAuth') || has('FIRAuth') || mo.swiftTypes.some((t) => t.module === 'FirebaseAuth')) {
        (loginEvidence.get('Firebase Auth') ?? loginEvidence.set('Firebase Auth', new Set()).get('Firebase Auth')!).add(`FirebaseAuth in ${who}`);
      }
      for (const w of ['WKWebView', 'SFSafariViewController']) if (has(w) && !f.webViewHints!.includes(w)) f.webViewHints!.push(w);
    } else {
      for (const rr of REQUIRED_REASON_APIS) {
        const sym = rr.symbols.find((x) => buf.indexOf(x, 0, 'latin1') !== -1);
        if (sym && !rrHits.has(`${owner}|${rr.category}`)) rrHits.set(`${owner}|${rr.category}`, { bundle: owner, ...rr, symbol: sym });
      }
      for (const pu of PROTECTED_API_USAGE) {
        const sym = pu.symbols.find((x) => buf.indexOf(x, 0, 'latin1') !== -1);
        if (!sym) continue;
        const u = usage.get(pu.key) ?? { symbol: sym, by: new Set<string>() };
        u.by.add(binaryLabel(where));
        usage.set(pu.key, u);
      }
    }
  }
  if (budget <= 0) f.parseNotes.push('Scan budget reached — some large files were skipped.');

  f.requiredReasonApis = [...rrHits.values()].map((h) => ({
    ...h,
    declared: Boolean(f.privacyManifests.find((p) => p.bundle === h.bundle)?.apiCategories.includes(h.category)),
  }));

  const keys = new Set(f.usageDescriptionKeys);
  f.apiUsage = PROTECTED_API_USAGE.filter((pu) => usage.has(pu.key)).map((pu) => ({
    key: pu.key,
    label: pu.label,
    symbol: usage.get(pu.key)!.symbol,
    present: keys.has(pu.key) || (pu.alt ?? []).some((k) => keys.has(k)),
    severity: pu.severity,
    by: [...usage.get(pu.key)!.by].slice(0, 8),
  }));
  f.missingUsageHints = f.apiUsage.filter((u) => !u.present).map((u) => u.key);
  f.linkedApis = [...linked].map(([fw, by]) => {
    if (fw !== 'AuthenticationServices' || !f.preciseImports) return { api: NOTABLE_FRAMEWORKS[fw]!, framework: fw, by: [...by].slice(0, 8) };
    // Say what each binary really uses instead of "Sign in with Apple / web auth"
    const uses = new Set<string>();
    const labelled = [...by].slice(0, 8).map((who) => {
      const u = [...(authUse.get(who) ?? [])];
      u.forEach((x) => uses.add(x));
      return `${who} (${u.length ? u.join(', ') : 'linked, not called'})`;
    });
    return { api: uses.size ? [...uses].join(' · ') : 'linked only — no Sign in with Apple / web login calls', framework: fw, by: labelled };
  });
  f.authServicesUse = Object.fromEntries([...authUse].map(([k, v]) => [k, [...v]]));
  if (f.preciseImports) {
    f.uiWebViewLinkedBy = [...uiWebView];
    f.codeEvidence = [...evidence];
  }
  for (const tool of DEBUG_TOOLS) {
    const fw = f.sdks.find((x) => tool.frameworks.some((n) => n.toLowerCase() === x.name.toLowerCase()));
    if (fw && !debugFound.has(tool.name)) debugFound.set(tool.name, { evidence: `${fw.name}.framework embedded`, files: new Set([`${fw.name}.framework`]) });
  }
  f.debugTools = [...debugFound].map(([name, d]) => ({ name, evidence: d.evidence, files: [...d.files].slice(0, 4) }));

  // Entitlements signed into the main binary vs the provisioning profile
  if (mainMo?.entitlementsXml) {
    const d = parsePlist(Buffer.from(mainMo.entitlementsXml, 'utf8'));
    if (d) {
      const keys = Object.keys(d);
      const profileKeys = new Set(f.provisioning?.entitlements ?? []);
      const domains = strArr(d['com.apple.developer.associated-domains']);
      f.signedEntitlements = {
        keys,
        apsEnvironment: str(d['aps-environment']),
        associatedDomains: domains,
        getTaskAllow: d['get-task-allow'] === true,
        notInProfile: f.provisioning ? keys.filter((k) => !profileKeys.has(k)) : [],
      };
      if (domains.length) f.associatedDomains = domains;
    }
  }

  // Login SDKs from real code, not from strings (FBSDKCoreKit ships "FBSDKLogin…" text without the login kit)
  if (f.preciseImports) {
    for (const s of f.sdks) {
      for (const [provider, sdkRe] of LOGIN_PROVIDER_SDKS) if (sdkRe.test(s.name)) (loginEvidence.get(provider) ?? loginEvidence.set(provider, new Set()).get(provider)!).add(`${s.name} SDK embedded`);
    }
    if (f.signedEntitlements?.keys.includes('com.apple.developer.applesignin')) (loginEvidence.get('Sign in with Apple') ?? loginEvidence.set('Sign in with Apple', new Set()).get('Sign in with Apple')!).add('com.apple.developer.applesignin signed');
    f.loginProviders = [...loginEvidence].map(([name, ev]) => ({ name, evidence: [...ev].slice(0, 4) }));
    const hint = { 'Facebook Login': 'FBSDKLogin', 'Google Sign-In': 'GIDSignIn', 'Sign in with Apple': 'ASAuthorizationAppleID' } as Record<string, string>;
    const precise = f.loginProviders.map((p) => hint[p.name] ?? p.name);
    for (const old of f.stringsHits.loginSdkHints) if (!precise.includes(old)) delete f.hitLocations![old];
    f.stringsHits.loginSdkHints = precise;
  }

  analyzeAppCode(f, app, entries, read, mainMo, mainWhere, mainBuf);
  return f;
}

/** "Zoti.app/Frameworks/LiveKitWebRTC.framework/LiveKitWebRTC" → "LiveKitWebRTC.framework"; "Zoti.app/Zoti" → "Zoti" */
/** Swift's own / system modules — never the app's module. */
const SYSTEM_SWIFT_MODULE = /^(__|_|Swift$|SwiftUI$|Foundation$|UIKit$|Combine$|ObjectiveC$|Darwin$|CoreGraphics$|Dispatch$|os$)/;

function binaryLabel(where: string): string {
  return where.match(/([^/]+\.(?:framework|dylib|appex))(?:\/|$)/)?.[1] ?? where.split('/').pop()!;
}

/**
 * The app's own code: Swift types of the app module (config models, screens, identity prefixes),
 * and the nibs / storyboards it ships (custom classes + UI text).
 */
function analyzeAppCode(
  f: BinaryFindings,
  app: string,
  entries: { e: IZipEntry; name: string }[],
  read: (p: string) => Buffer | null,
  mo: MachOInfo | null,
  mainWhere: string,
  mainBuf: Buffer | null = null,
) {
  const screens: NonNullable<BinaryFindings['screens']> = [];
  const objc = (mo?.objcClasses ?? []).map(demangleObjCSwiftName);
  const exec = f.info?.executable;
  const moduleCounts = new Map<string, number>();
  for (const o of objc) if (o.module && !SYSTEM_SWIFT_MODULE.test(o.module)) moduleCounts.set(o.module, (moduleCounts.get(o.module) ?? 0) + 1);
  const appModule =
    (exec && mo?.swiftTypes.some((t) => t.module === exec) ? exec : undefined) ??
    [...moduleCounts].sort((a, b) => b[1] - a[1])[0]?.[0] ??
    f.binaries?.find((x) => x.kind === 'main')?.module;
  const appTypes = mo && appModule ? mo.swiftTypes.filter((t) => t.module === appModule) : [];
  const mainBin = f.binaries?.find((x) => x.kind === 'main');
  if (mainBin && appModule) mainBin.module = appModule;

  f.appTypeNames = [...new Set(appTypes.map((t) => [...t.parents, t.name].join('.')))].sort().slice(0, 400);

  // Config models: every stored property of the app's own types goes through the config classifier
  const c = cfg(f);
  for (const t of appTypes) {
    const owner = t.name === 'CodingKeys' ? (t.parents.at(-1) ?? t.name) : [...t.parents, t.name].join('.');
    const bag = /(Config|Configuration|Settings?|Meta|Remote|Features?|Flags?|Switch(es)?|Toggles?|Options)$/.test(owner) || t.fields.length >= 25;
    for (const field of t.fields) {
      c.addField(owner, field, mainWhere, bag);
      intel(f).addField(owner, field, mainWhere);
      // Payment apps / methods the server chooses ("PaymentCheckoutGroup.blockedApps", "upiApps")
      const fl = field.replace(/^_+/, '');
      if (owner.split('.').at(-1) !== 'CodingKeys' && (/^(blocked|allowed|upi|payment|pay|psp|wallet|enabled|supported)Apps$/i.test(fl) || /^(payment|upi|pay)(Methods|Options|Modes|Apps|Providers|Gateways)$/i.test(fl) || (/(Payment|Upi|Checkout|Pay)/.test(owner) && /Apps$/.test(fl)))) {
        det(f).add('config-key', `${owner}.${fl}`, 'server-sent list of payment apps / methods', 'medium', mainWhere);
      }
    }
  }

  // Screens: UIKit view controllers (superclass chain) + SwiftUI views (by name) from the app module
  if (mo && appModule) {
    for (const v of viewControllers(mo.swiftTypes).filter((t) => t.module === appModule)) {
      screens.push({ name: v.name, module: appModule, kind: 'uikit', superclass: v.superclass, file: mainWhere });
    }
    for (const t of appTypes) {
      if (t.kind === 'struct' && /(View|Screen|Page)$/.test(t.name) && t.name !== 'View' && !t.parents.length) {
        screens.push({ name: t.name, module: appModule, kind: 'swiftui', file: mainWhere });
      }
    }
  }

  // Nibs / storyboards shipped by the app (not by SDK bundles / frameworks)
  const nibClasses: { name: string; module?: string; file: string }[] = [];
  for (const { name } of entries) {
    if (!name.startsWith(`${app}/`) || !/\.nib$/i.test(name)) continue;
    const rel = name.slice(app.length + 1);
    if (/\.(framework|bundle|appex)\//.test(rel)) continue;
    const buf = read(name);
    const nib = buf ? parseNib(buf) : null;
    if (!nib) continue;
    const where = name.slice(name.lastIndexOf('/', app.length - 1) + 1);
    for (const cls of nib.customClasses) {
      const d = demangleObjCSwiftName(cls);
      nibClasses.push({ name: d.name, module: d.module, file: where });
      if (!screens.some((s) => s.name === d.name)) screens.push({ name: d.name, module: d.module, kind: 'nib', file: where });
    }
    if (nib.strings.length) scanDecodedText(f, nib.strings.join('\n'), where);
  }

  // Payment-looking screens are strong, attributed signals
  const TOPUP_SCREEN = /(Recharge|TopUp|Topup|Talktime|TalkTime|Wallet|Coins?|Diamonds?|Cashier|Checkout|WebPay|H5Pay|Payment|Withdraw|Vip|VIP|Store|Shop)/;
  for (const s of screens) {
    if (TOPUP_SCREEN.test(s.name)) det(f).add('screen', s.name, `${s.kind === 'nib' ? 'screen in nib/storyboard' : s.kind === 'swiftui' ? 'SwiftUI view' : `view controller (subclass of ${s.superclass})`}`, /Web|H5|Recharge|TopUp|Topup|Talktime|TalkTime|Cashier|Checkout/.test(s.name) ? 'strong' : 'medium', s.file);
  }
  f.screens = screens.slice(0, 200);

  // Identity: Xcode target name and shared class-name prefixes ("Zera…ViewController")
  const names = f.identityNames ?? [];
  if (appModule && f.info?.displayName && appModule.toLowerCase() !== f.info.displayName.toLowerCase()) {
    names.push({ name: appModule, source: 'Swift module (Xcode target)' });
  }
  const classNames = [...appTypes.filter((t) => t.kind === 'class').map((t) => t.name), ...nibClasses.map((n) => n.name)];
  const renamed = detectDictionaryRenaming([...appTypes.map((t) => t.name), ...nibClasses.map((n) => n.name)]);
  if (renamed) {
    f.renamedClasses = renamed;
    if (f.obfuscation) {
      f.obfuscation.reasons.push(
        `${renamed.renamed} of ${renamed.total} app type names are random word pairs (${renamed.examples.slice(0, 5).join(', ')}) — the classes were renamed by a dictionary renaming tool. Strings and server keys are still readable.`,
      );
      if (f.obfuscation.verdict === 'none') f.obfuscation.verdict = 'possible';
    }
  }
  const prefixes = new Map<string, number>();
  for (const cn of new Set(classNames)) {
    const pre = cn.match(/^([A-Z][a-z0-9]{2,20})(?=[A-Z])/)?.[1];
    if (pre && !COMMON_SCREEN_WORDS.test(pre)) prefixes.set(pre, (prefixes.get(pre) ?? 0) + 1);
  }
  // Renamed builds: "Amber…", "Crisp…" are dictionary words, not app names
  // A prefix alone is usually a feature word ("Coupon…", "Lobby…"); keep it only when another part of the build
  // uses the same name (legal page, nib, purpose string, bundle id, domain, Firebase project).
  const elsewhere = [
    ...names.map((n) => n.name),
    f.info?.bundleId ?? '',
    f.firebase?.projectId ?? '',
    ...(f.webDomains ?? []),
  ].map((x) => x.toLowerCase());
  const confirmed = (pre: string) => {
    const p = pre.toLowerCase();
    return p.length >= 3 && elsewhere.some((x) => x === p || new RegExp(`(^|[^a-z])${p}([^a-z]|$)`).test(x));
  };
  if (!renamed) for (const [pre, n] of prefixes) if (n >= 3 && confirmed(pre)) names.push({ name: pre, source: `${n} app classes named ${pre}…` });
  f.identityNames = names.filter((n, i) => names.findIndex((x) => x.name.toLowerCase() === n.name.toLowerCase() && x.source === n.source) === i).slice(0, 30);

  // Reachability: which screens code really opens (calls / address loads in the arm64 code), which only a
  // storyboard opens, which are created by name from a string, and which nothing opens
  if (mo && mainBuf && appModule && !mo.encrypted) {
    try {
      const nibNames = new Set(nibClasses.map((n) => n.name));
      const r = analyzeReachability(mainBuf, mo, appTypes, nibNames, appModule);
      if (r.types.length) {
        const byFull = new Map(r.types.map((t) => [t.name, t]));
        const rows = screens
          .filter((s) => s.kind !== 'nib' || s.module === appModule)
          .map((s) => {
            const t = byFull.get(s.name);
            const reach = s.kind === 'nib' ? (t?.reach === 'code' ? 'code' : 'storyboard') : (t?.reach ?? 'unreferenced');
            return { name: s.name, kind: s.kind, reach, refs: t?.refs ?? 0, byName: t?.byName };
          });
        const ns = mo.imports.some((i) => /^_?NSClassFromString$/.test(importBaseName(i.name)));
        f.reachability = {
          screens: rows.slice(0, 250),
          types: r.types.length,
          unreferencedTypes: r.types.filter((t) => t.reach === 'unreferenced').length,
          nsClassFromString: ns,
          storyboardById: mo.selectors.has('instantiateViewControllerWithIdentifier:'),
        };
      } else if (r.note) f.parseNotes.push(`Reachability skipped: ${r.note}.`);
    } catch (e) {
      f.parseNotes.push(`Reachability failed: ${(e as Error).message}`);
    }
  }

  // Obfuscation cross-check: nibs instantiate app classes that the binary no longer names
  const appNib = nibClasses.filter((n) => n.module === appModule);
  if (f.obfuscation && mo && appNib.length >= 3) {
    const known = new Set([...appTypes.map((t) => t.name), ...objc.map((o) => o.name)]);
    const missing = appNib.filter((n) => !known.has(n.name));
    if (missing.length / appNib.length > 0.5) {
      f.obfuscation.reasons.push(`${missing.length} of ${appNib.length} classes used by nibs/storyboards are not named in the binary (${missing.slice(0, 3).map((m) => m.name).join(', ')}) — class names look renamed.`);
      if (f.obfuscation.verdict === 'none') f.obfuscation.verdict = 'possible';
    }
  }
}

/** Second words that real code uses ("LoginView", "UserModel") — a renamer's nouns are not these. */
const CODE_WORD = /^(View|Views|Controller|Controllers|Model|Models|Manager|Cell|Service|Services|Helper|Button|Label|Delegate|Data|Request|Response|Item|Items|Type|Kind|Error|Info|Screen|Store|Provider|Router|Coordinator|Handler|Builder|Factory|Client|Api|Config|Configuration|Settings|State|Action|Actions|Event|Events|Util|Utils|Extension|Protocol|Header|Footer|Section|Sheet|Card|Row|Bar|Tab|Page|Image|Text|Field|Picker|Player|Session|Socket|Token|User|Profile|Message|Chat|Call|Payment|Wallet|Plan|List|Detail|Details|Option|Options|Key|Keys|Result|Status|Mode|Style|Theme|Color|Colors|Font|Fonts|Constants|Wrapper|Container|Layout|Animation|Loader|Cache|Storage|Repository|Interactor|Presenter|Entity|Params|Payload|Case|Delegate|Source|Popup|Alert|Menu|Overlay|Badge|Icon|Avatar|Banner|Toast|Tile|Grid|Stack|Content|Body|Shape|Modifier|Preview|Previews|App|Scene|Window|Navigation|Flow|Step|Task|Job|Queue|Timer|Formatter|Parser|Decoder|Encoder|Mapper|Validator|Observer|Listener|Publisher|Subscriber|Bridge|Plugin|Module|Component|Feature|Effect|Reducer|Environment|Dependency|Container)$/;

/**
 * Dictionary renaming: most app type names are exactly two capitalised words that are not code
 * vocabulary ("AmberBeacon", "CrispCanyon", "SageFalcon"), with many different first words.
 */
export function detectDictionaryRenaming(names: string[]): BinaryFindings['renamedClasses'] | undefined {
  const uniq = [...new Set(names.filter((n) => n !== 'CodingKeys'))];
  if (uniq.length < 30) return undefined;
  const hits: string[] = [];
  const firsts = new Set<string>();
  for (const n of uniq) {
    const m = n.match(/^([A-Z][a-z]{2,11})([A-Z][a-z]{2,11})$/);
    if (!m || CODE_WORD.test(m[2]!) || CODE_WORD.test(m[1]!)) continue;
    hits.push(n);
    firsts.add(m[1]!);
  }
  if (hits.length / uniq.length < 0.4 || firsts.size < 10) return undefined;
  return { total: uniq.length, renamed: hits.length, examples: hits.slice(0, 12) };
}

/** Decoded text (Hermes strings, nib UI text): same checks as raw files, without byte-level guessing. */
function scanDecodedText(f: BinaryFindings, text: string, where: string) {
  const b = Buffer.from(text, 'utf8');
  const add = (bucket: keyof BinaryFindings['stringsHits'], hits: string[]) => {
    for (const h of hits) {
      if (!f.stringsHits[bucket].includes(h)) f.stringsHits[bucket].push(h);
      const locs = (f.hitLocations![h] ??= []);
      if (locs.length < 5 && !locs.includes(where)) locs.push(where);
    }
  };
  add('secretHints', findAll(b, SECRET_HINTS));
  add('paymentHints', findAll(b, PAYMENT_HINTS));
  add('loginSdkHints', findAll(b, LOGIN_HINTS));
  add('objectionableHints', findAll(b, OBJECTIONABLE_HINTS));
  for (const h of findAll(b, WEBVIEW_HINTS)) if (!f.webViewHints!.includes(h)) f.webViewHints!.push(h);
  for (const w of PAYMENT_FLOW_WORDS) {
    if (!text.toLowerCase().includes(w)) continue;
    let row = f.paymentFlowWords!.find((x) => x.word === w);
    if (!row) f.paymentFlowWords!.push((row = { word: w, files: [] }));
    if (row.files.length < 5 && !row.files.includes(where)) row.files.push(where);
  }
  for (const url of extractUrls(b)) noteUrl(f, url, where);
  const d = det(f);
  d.scanBytes(b, where);
  d.scanText(text, where);
  const lower = text.toLowerCase();
  rules(f).scan(text, lower, where);
  sec(f).scan(text, lower, where, rtcPresent(f));
  if (!/\.(framework|appex|bundle)\//i.test(where)) {
    cfg(f).scan(text, where);
    intel(f).scan(text, where);
    intel(f).scanScripts(b, where);
  }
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
  // React Native Hermes bundle: decode the string table so literals / identifiers are scanned one by one
  if (isHermes(buf)) {
    const h = parseHermes(buf);
    if (h) {
      (f.hermes ??= []).push({ file: where, version: h.version, strings: h.strings.length, identifiers: h.identifiers.length });
      scanDecodedText(f, [...h.strings, ...h.identifiers].join('\n'), where);
      return;
    }
    f.parseNotes.push(`${where}: Hermes bytecode could not be decoded — scanned as raw bytes.`);
  }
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
  const d = det(f);
  d.scanBytes(buf, where);
  const rs = rules(f);
  const appLevel = !/\.(framework|appex|bundle)\//i.test(where);
  const plainJs = /\.(js|jsbundle)$/i.test(where);
  const rtc = rtcPresent(f);
  const scanChunk = (text: string) => {
    const lower = text.toLowerCase();
    d.scanText(text, where);
    rs.scan(text, lower, where);
    sec(f).scan(text, lower, where, rtc);
    if (appLevel) cfg(f).scan(plainJs ? text.replace(/[^A-Za-z0-9_$]+/g, '\n') : text, where);
    if (appLevel) intel(f).scan(text, where);
  };
  if (appLevel) intel(f).scanScripts(buf, where);
  const decoded = decodeTextResource(buf, where);
  if (decoded !== null) scanChunk(decoded);
  else forEachTextChunk(buf, scanChunk);
  // Associated Domains live in the code-signature entitlements embedded in the main binary
  for (const prefix of ['applinks:', 'webcredentials:']) {
    let pos = 0;
    for (let n = 0; n < 20; n++) {
      const i = buf.indexOf(prefix, pos, 'latin1');
      if (i === -1) break;
      let j = i + prefix.length;
      while (j < buf.length && j - i < 120 && URL_CHAR[buf[j]!] && buf[j] !== 0x3c) j++;
      pos = j;
      // DER entitlements run straight into the next field — keep only prefix + valid host
      const v = buf.toString('latin1', i, j).match(/^[a-z]+:(\*\.)?[a-z0-9-]+(\.[a-z0-9-]+)*\.[a-z]{2,}(?=[^a-z]|$)/i)?.[0] ?? '';
      if (v) {
        f.associatedDomains ??= [];
        if (!f.associatedDomains.includes(v)) f.associatedDomains.push(v);
      }
    }
  }
}

/** .strings / .stringsdict are UTF-16 or binary plists in shipped bundles — turn them into plain text. */
function decodeTextResource(buf: Buffer, where: string): string | null {
  if (!/\.(strings|stringsdict|plist)$/i.test(where)) return null;
  if (buf.subarray(0, 6).toString('latin1') === 'bplist') {
    const d = parsePlist(buf);
    return d ? flattenPlist(d).join('\n') : null;
  }
  if ((buf[0] === 0xff && buf[1] === 0xfe) || (buf[0] === 0xfe && buf[1] === 0xff)) {
    const le = buf[0] === 0xff;
    const body = buf.subarray(2);
    return le ? body.toString('utf16le') : Buffer.from(body).swap16().toString('utf16le');
  }
  return null;
}

function flattenPlist(v: unknown, out: string[] = []): string[] {
  if (typeof v === 'string') out.push(v);
  else if (Array.isArray(v)) for (const x of v) flattenPlist(x, out);
  else if (isDict(v)) for (const [k, x] of Object.entries(v)) {
    out.push(k);
    flattenPlist(x, out);
  }
  return out;
}

/**
 * Printable-string view (like `strings -n 4`) in ≤32 MB windows. Machine code is dropped,
 * so regexes run on a fraction of the bytes and context samples stay readable.
 */
const CHUNK = 32 * 1024 * 1024;
const MIN_RUN = 4;
export function forEachTextChunk(buf: Buffer, fn: (text: string) => void) {
  const out = Buffer.allocUnsafe(Math.min(buf.length, CHUNK) + 1024);
  for (let start = 0; start < buf.length; start += CHUNK) {
    const end = Math.min(buf.length, start + CHUNK);
    let len = 0;
    let run = -1;
    for (let i = start; i <= end; i++) {
      const c = i < end ? buf[i]! : 0;
      const printable = (c >= 0x20 && c <= 0x7e) || c === 0x09;
      if (printable) {
        if (run < 0) run = i;
        continue;
      }
      if (run >= 0 && i - run >= MIN_RUN) {
        // a run crossing the window end is finished in this window (cheap, avoids split matches)
        let stop = i;
        if (i === end && end < buf.length) while (stop < buf.length && stop - run < 4096 && ((buf[stop]! >= 0x20 && buf[stop]! <= 0x7e) || buf[stop] === 0x09)) stop++;
        if (len + (stop - run) + 1 > out.length) break;
        buf.copy(out, len, run, stop);
        len += stop - run;
        out[len++] = 0x0a;
      }
      run = -1;
    }
    if (len) fn(out.toString('latin1', 0, len));
  }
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
  const c = classifyUrl(url);
  const benign = !c && BENIGN_URL_HOSTS.test(host);
  if (benign) return;
  det(f).noteHost(host);
  let row = f.webUrls!.find((x) => x.url === url);
  if (!row && f.webUrls!.length < 400) f.webUrls!.push((row = { url, files: [] }));
  if (row && row.files.length < 3 && !row.files.includes(where)) row.files.push(where);
  if (c) {
    det(f).add('url', url, c.why, c.strength, where);
    let p = f.paymentUrls!.find((x) => x.url === url);
    if (!p && f.paymentUrls!.length < 100) f.paymentUrls!.push((p = { url, reason: c.why, files: [] }));
    if (p && p.files.length < 3 && !p.files.includes(where)) p.files.push(where);
  }
}

/**
 * Code that downloads or runs code after review (2.5.2): hot-patch engines (JSPatch, Rollout, OCRunner, MangoFix,
 * Wax / Lua), JavaScriptCore evaluateScript in the app's own code, OTA bundle updaters (CodePush, Expo Updates),
 * dlopen / NSBundle loading of downloaded frameworks.
 */
/**
 * The app's WKWebView navigation delegate passes links it does not load itself (upi://, phonepe://, paytmmp://, tez://)
 * to iOS with UIApplication.open. A gateway's web checkout then opens UPI / wallet apps even though no payment-app
 * scheme is written anywhere in the app.
 */
function detectWebLinkHandoff(mo: MachOInfo, sel: (x: string) => boolean): BinaryFindings['webLinkHandoff'] {
  const policy = ['webView:decidePolicyForNavigationAction:decisionHandler:', 'webView:decidePolicyForNavigationAction:preferences:decisionHandler:'].find(sel);
  const open = ['openURL:options:completionHandler:', 'openURL:'].find(sel);
  const wk = mo.dylibs.some((d) => /WebKit\.framework/.test(d.path));
  if (!policy || !open || !wk) return undefined;
  const bridge = ['userContentController:didReceiveScriptMessage:', 'userContentController:didReceiveScriptMessage:replyHandler:'].find(sel);
  return { evidence: [policy, open, ...(bridge ? [bridge] : [])] };
}

function detectRemoteCode(
  f: BinaryFindings,
  mo: MachOInfo,
  buf: Buffer,
  has: (x: string) => boolean,
  sel: (x: string) => boolean,
): NonNullable<BinaryFindings['remoteCode']> {
  const out: NonNullable<BinaryFindings['remoteCode']> = [];
  const classes = new Set(mo.objcClasses.map((c) => demangleObjCSwiftName(c).name));
  const swiftMods = new Set(mo.swiftTypes.map((t) => t.module).filter(Boolean) as string[]);
  const sdk = (re: RegExp) => f.sdks.find((s) => re.test(s.name))?.name;
  const str = (s: string) => buf.indexOf(s, 0, 'latin1') !== -1;
  const add = (name: string, evidence: string, severity: 'fail' | 'warn' | 'info', why: string) => out.push({ name, evidence, severity, why });

  const hotPatch: [string, string[], string[], RegExp][] = [
    ['JSPatch', ['JPEngine', 'JPBoxing'], ['JSPatch', 'jspatch.com'], /^JSPatch/i],
    ['Rollout.io', ['ROXCore', 'Rollout', 'RolloutTweaks'], ['rollout.io'], /^Rollout/i],
    ['OCRunner', ['ORInterpreter', 'MFOCRunner'], ['OCRunner'], /^OCRunner/i],
    ['MangoFix', ['MFContext', 'MFInterpreter'], ['MangoFix'], /^MangoFix/i],
    ['Wax (Lua)', ['WaxPatch'], ['wax_start', 'wax_runLuaString'], /^wax/i],
    ['DynamicCocoa / OCEval', ['DCInterpreter', 'OCEval'], ['DynamicCocoa'], /^(DynamicCocoa|OCEval)/i],
  ];
  for (const [name, cls, strs, sdkRe] of hotPatch) {
    const c = cls.find((x) => classes.has(x) || has(x));
    const s = c ? undefined : strs.find(str);
    const k = sdk(sdkRe);
    if (c || s || k) add(name, c ? `class ${c}` : k ? `${k}.framework` : `string "${s}"`, 'fail', 'hot-patch engine — replaces native code with scripts downloaded after review (Apple rejects these outright)');
  }
  if (has('luaL_loadbuffer') || has('luaL_loadstring') || has('lua_pcall')) add('Lua interpreter', 'imports lua_pcall / luaL_load*', 'warn', 'embedded script interpreter — scripts must ship in the bundle, not be downloaded to change features');

  // JavaScriptCore used by the app's own code (React Native uses Hermes / JSC inside its frameworks)
  if ((has('JSContext') || classes.has('JSContext')) && (sel('evaluateScript:') || sel('evaluateScript:withSourceURL:'))) {
    const jsUrl = (f.webUrls ?? []).find((u) => /\.js(\?|#|$)/i.test(u.url))?.url;
    if (jsUrl) add('JavaScriptCore + remote script', `JSContext + evaluateScript: and ${jsUrl}`, 'fail', 'downloads a script and runs it in JavaScriptCore — features change after review (2.5.2)');
    else add('JavaScriptCore', 'JSContext + evaluateScript: in the main binary', 'warn', 'runs JavaScript inside the app — fine for bundled scripts, a 2.5.2 rejection if the script is downloaded to add features');
  }
  // OTA bundle updates
  const codePush = classes.has('CodePush') || sdk(/^CodePush/i) || (str('codepush.appcenter.ms') ? 'codepush.appcenter.ms' : '');
  if (codePush) add('CodePush', typeof codePush === 'string' ? codePush : 'class CodePush', 'warn', 'over-the-air JS updates — allowed only for fixes that do not change the app\'s features (3.3.1(b) / 2.5.2)');
  const expo = classes.has('EXUpdatesAppController') || swiftMods.has('EXUpdates') || sdk(/^EXUpdates/i) || (str('u.expo.dev') ? 'u.expo.dev' : '');
  if (expo) add('Expo Updates', typeof expo === 'string' ? expo : 'EXUpdates', 'info', 'over-the-air JS updates — keep them to fixes; new features must go through review');
  if (str('.jsbundle') && /https?:\/\/[^\s"']+\.jsbundle/.test(buf.toString('latin1', 0, Math.min(buf.length, 64 * 1024 * 1024)))) {
    add('Remote JS bundle', 'http(s) URL ending in .jsbundle', 'fail', 'React Native bundle downloaded from a server — the reviewed JS is not what users run');
  }
  // Loading compiled code at runtime
  if (has('dlopen') && (str('/Documents/') || str('Library/Caches/')) && str('.framework')) {
    add('dlopen of downloaded frameworks', 'dlopen + Documents / Caches path + .framework', 'warn', 'loads native code from a writable folder — code-signing blocks it on device, and App Review rejects the attempt');
  }
  if (sel('loadAndReturnError:') && sel('bundleWithPath:') && (str('/Documents/') || str('Library/Caches/'))) {
    add('NSBundle loading', 'bundleWithPath: + loadAndReturnError: with a writable path', 'warn', 'loads a code bundle at runtime');
  }
  return out;
}
