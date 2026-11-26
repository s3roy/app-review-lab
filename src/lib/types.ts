export type CheckStatus = 'pass' | 'warn' | 'fail' | 'info';

export type GuidelineSection =
  | 'safety'
  | 'performance'
  | 'business'
  | 'design'
  | 'legal';

export type CheckResult = {
  id: string;
  section: GuidelineSection;
  guideline: string;
  title: string;
  status: CheckStatus;
  detail: string;
  automatable: 'full' | 'partial' | 'human';
};

export type SubmissionMeta = {
  appName: string;
  bundleId?: string;
  category: string;
  ageRating: string;
  hasLogin: boolean;
  demoAccount?: string;
  demoPassword?: string;
  supportUrl?: string;
  hasUgc: boolean;
  kidsCategory: boolean;
  hasIap: boolean;
  hasExternalPayments: boolean;
  hasThirdPartyLogin: boolean;
  hasSignInWithApple: boolean;
  medicalClaims: boolean;
  cryptoFeatures: boolean;
  /** Opt-in: fetch the app's live Firebase Remote Config (own apps only). */
  fetchRemoteConfig?: boolean;
};

export type BundleInfo = {
  bundleId?: string;
  displayName?: string;
  version?: string;
  build?: string;
  minOS?: string;
  executable?: string;
  sdkVersion?: string;
  xcodeVersion?: string;
  deviceFamily: number[];
  requiresFullScreen: boolean;
  orientationsIpad: string[];
  iconName?: string;
  hasPrimaryIcon: boolean;
  hasLaunchScreen: boolean;
  encryptionExempt?: boolean;
  atsArbitraryLoads: boolean;
  queriesSchemesCount: number;
  queriesSchemes?: string[];
  /** CFBundleURLTypes → schemes other apps / web pages can open this app with (payment callbacks show up here). */
  urlSchemes?: string[];
  atsExceptionDomains?: string[];
  usageStrings: Record<string, string>;
};

export type PrivacyManifest = {
  bundle: string;
  tracking?: boolean;
  trackingDomains: string[];
  apiCategories: string[];
  collectedDataTypes: string[];
};

export type Provisioning = {
  name?: string;
  teamName?: string;
  teamId?: string;
  expiration?: string;
  kind: 'development' | 'ad-hoc' | 'app-store' | 'enterprise' | 'unknown';
  getTaskAllow: boolean;
  apsEnvironment?: string;
  entitlements: string[];
};

export type SdkFinding = { name: string; listed: boolean; hasManifest: boolean; signed: boolean; version?: string };

export type BinaryFindings = {
  fileName: string;
  fileSizeBytes: number;
  uncompressedBytes: number;
  executableBytes?: number;
  isZip: boolean;
  archiveKind: 'ipa' | 'xcarchive' | 'zip' | 'unknown';
  archiveInfo?: {
    bundleId?: string;
    version?: string;
    build?: string;
    signingIdentity?: string;
    teamId?: string;
    name?: string;
  };
  appBundles: string[];
  hasInfoPlist: boolean;
  info?: BundleInfo;
  hasPrivacyManifest: boolean;
  privacyManifests: PrivacyManifest[];
  provisioning?: Provisioning;
  sdks: SdkFinding[];
  /** Purpose-string keys required by API symbols found in the main app binary. */
  apiUsage: { key: string; label: string; symbol: string; present: boolean; severity: 'fail' | 'warn'; by?: string[] }[];
  /** Required-reason API use per bundle, with whether that bundle's manifest declares it. */
  requiredReasonApis: { bundle: string; category: string; label: string; symbol: string; declared: boolean }[];
  usageDescriptionKeys: string[];
  missingUsageHints: string[];
  backgroundModes: string[];
  entitlementsHints: string[];
  stringsHits: {
    privateApiHints: string[];
    deprecatedApiHints: string[];
    paymentHints: string[];
    loginSdkHints: string[];
    secretHints: string[];
    objectionableHints: string[];
  };
  /** Non-SDK web URLs found in binaries / bundles / plists (max 400). */
  webUrls?: { url: string; files: string[] }[];
  /** URLs that look like a checkout / top-up page, with why. */
  paymentUrls?: { url: string; reason: string; files: string[] }[];
  /** Bare top-up words (talktime, recharge…) — catches URLs assembled at runtime. */
  paymentFlowWords?: { word: string; files: string[] }[];
  webViewHints?: string[];
  /** Every web/alt-payment signal: URLs, paths, encoded URLs, config keys, screens, bridges, schemes, SDKs, review gates. */
  paymentSignals?: {
    kind: 'url' | 'path' | 'encoded-url' | 'config-key' | 'screen' | 'bridge' | 'scheme' | 'sdk' | 'gate' | 'word';
    value: string;
    why: string;
    strength: 'strong' | 'medium' | 'weak';
    files: string[];
  }[];
  /** First-party web domains the app talks to / can load in a WebView (URLs, ATS exceptions, Associated Domains). */
  webDomains?: string[];
  /** Server-driven config flags (payment channel, decoy/real app, currency, cash-out, betting…). */
  configFlags?: { name: string; category: string; strength: 'strong' | 'medium'; files: string[]; owner?: string }[];
  /** Names the build uses for itself (bundle name, purpose strings, legal pages, screens). */
  identityNames?: { name: string; source: string }[];
  /** Content-rule matches (see content-rules.ts) with context samples and files. */
  ruleHits?: { id: string; samples: string[]; files: string[] }[];
  associatedDomains?: string[];
  /** Which files each matched string was found in (paths from the .app, max 5 per string). */
  hitLocations?: Record<string, string[]>;
  /** Every Mach-O parsed precisely (imports, Swift metadata). */
  binaries?: {
    path: string;
    kind: 'main' | 'framework' | 'dylib' | 'other';
    arch: string;
    dylibs: number;
    imports: number;
    swiftTypes: number;
    objcClasses: number;
    module?: string;
    notable: string[];
    privateFrameworks: string[];
  }[];
  /** App screens from Swift class metadata, SwiftUI view names and nib / storyboard classes. */
  screens?: { name: string; module?: string; kind: 'uikit' | 'swiftui' | 'nib'; superclass?: string; file: string }[];
  /** Notable system APIs and which binaries import them. */
  linkedApis?: { api: string; framework: string; by: string[] }[];
  /** AuthenticationServices features each binary calls (Sign in with Apple, web login window, passkeys…). */
  authServicesUse?: Record<string, string[]>;
  /** Login providers proven by code / embedded SDKs / signed entitlement. */
  loginProviders?: { name: string; evidence: string[] }[];
  /** App classes renamed to dictionary words ("AmberBeacon", "CrispCanyon") by a renaming tool. */
  renamedClasses?: { total: number; renamed: number; examples: string[] };
  /** Signs the app treats reviewers / regions differently (IP geolocation, time zones, Apple IPs, VPN / TestFlight fields). */
  reviewGates?: { kind: string; value: string; why: string; strength: 'strong' | 'medium' | 'weak'; files: string[] }[];
  /** Backend API paths found in the app's own code, tagged by purpose. */
  endpoints?: { path: string; tags: string[]; files: string[] }[];
  /** On-screen text in non-Latin scripts hidden in code (Hindi, Bengali, Tamil…), with payment words. */
  uiScripts?: { script: string; samples: string[]; files: string[]; payWords: string[] }[];
  /** .lproj localizations shipped by the app (Base excluded). */
  localizations?: string[];
  /** Asset catalogue + bundled resource names, classified. */
  assetNames?: {
    total: number;
    paymentAppLogos: string[];
    topUpArt: string[];
    gamblingArt: string[];
    otherBrands: { brand: string; files: string[] }[];
    randomNames: number;
    sample: string[];
  };
  /** App extensions (PlugIns/*.appex). */
  extensions?: { name: string; point?: string; label: string; bundleId?: string; version?: string; build?: string; hasPrivacyManifest: boolean; entitlements: string[]; problems: string[] }[];
  /** Diff against the previous upload of the same app. */
  sinceLast?: {
    id: string;
    createdAt: string;
    version?: string;
    added: Record<string, string[]>;
    removed: Record<string, string[]>;
    notes: string[];
  };
  /** Which screens the arm64 code really opens (calls / address loads), storyboard-only, by-name only, or none. */
  reachability?: {
    screens: { name: string; kind: string; reach: string; refs: number; byName?: string }[];
    types: number;
    unreferencedTypes: number;
    nsClassFromString: boolean;
    storyboardById: boolean;
  };
  /** Code that downloads / runs code after review (2.5.2). */
  /** WKWebView navigation delegate hands non-web links to UIApplication.open (main binary). */
  webLinkHandoff?: { evidence: string[] };
  remoteCode?: { name: string; evidence: string; severity: 'fail' | 'warn' | 'info'; why: string }[];
  /** Decoded Hermes (React Native) bundles. */
  hermes?: { file: string; version: number; strings: number; identifiers: number }[];
  /** UIWebView imported for real (precise), by binary. Empty when parsed and not linked. */
  uiWebViewLinkedBy?: string[];
  /** Hard-coded credentials (values masked). */
  secrets?: { kind: string; sample: string; severity: 'strong' | 'medium'; why: string; files: string[] }[];
  /** Entitlements signed into the main binary's code signature, compared with the provisioning profile. */
  signedEntitlements?: { keys: string[]; apsEnvironment?: string; associatedDomains: string[]; getTaskAllow: boolean; notInProfile: string[] };
  /** Imports / selectors proving background modes are used (see BACKGROUND_EVIDENCE). */
  codeEvidence?: string[];
  /** Debug / inspection tools embedded in the build. */
  debugTools?: { name: string; evidence: string; files: string[] }[];
  /** SHA-1 of the largest app icon PNG (cross-upload similarity). */
  iconHash?: string;
  /** App-module Swift type names (cross-upload similarity). */
  appTypeNames?: string[];
  /** GoogleService-Info.plist (API key masked). */
  firebase?: { projectId?: string; appId?: string; senderId?: string; bundleId?: string; apiKey?: string };
  /** Other uploaded apps that share this build's code (4.3 spam). */
  similarApps?: { id: string; appName: string; bundleId?: string; createdAt: string; score: number; reasons: string[] }[];
  /** Live Firebase Remote Config, fetched as a US reviewer and as an Indian user (opt-in). */
  remoteConfig?: { project: string; fetchedAt: string; state?: string; error?: string; us?: Record<string, string>; in?: Record<string, string>; differs: string[] };
  /** True when at least the main binary's import table was read. */
  preciseImports?: boolean;
  /** Main-binary obfuscation / FairPlay-encryption analysis — when set to likely/encrypted, string checks are blind. */
  obfuscation?: {
    encrypted: boolean;
    stringDensity: number;
    identifiersSampled: number;
    randomIdentifierRatio: number;
    homoglyphIdentifiers: number;
    obfuscators: string[];
    decryptStubs: string[];
    verdict: 'none' | 'possible' | 'likely' | 'encrypted';
    reasons: string[];
    swiftConfidential?: {
      present: boolean;
      techniques: ('randomization' | 'encryption' | 'compression')[];
      cryptoAlgorithms: string[];
      compressionAlgorithms: string[];
      pipelineHint: number;
    };
  };
  scannedFiles: number;
  parseNotes: string[];
};

export type AnalyzeResponse = {
  ok: boolean;
  error?: string;
  reviewId?: string;
  /** Blob path of the stored IPA / archive (kept for admin download + re-scan). */
  binaryPath?: string;
  meta: SubmissionMeta;
  binary: BinaryFindings | null;
  checks: CheckResult[];
  summary: {
    pass: number;
    warn: number;
    fail: number;
    info: number;
    score: number;
    verdict: 'ready' | 'needs-attention' | 'likely-reject';
    /** Points taken off 100, biggest first. Absent on reports saved before 2026-11-24. */
    deductions?: { id: string; title: string; points: number }[];
  };
};
