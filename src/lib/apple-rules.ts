/**
 * Static rule data for the binary inspector.
 * Sources: Apple "Describing use of required reason API", "Third-party SDK requirements",
 * ITMS-90683 (missing purpose string), ITMS-90809 (UIWebView), App Store Connect upload requirements.
 */

/** Uploads must be built with at least this iOS SDK (Apple requirement effective April 28, 2026). */
export const MIN_IOS_SDK_MAJOR = 26;

/** Protected framework classes → Info.plist purpose-string keys that must exist (ITMS-90683). */
export const PROTECTED_API_USAGE: { key: string; alt?: string[]; label: string; symbols: string[]; severity: 'fail' | 'warn' }[] = [
  { key: 'NSCameraUsageDescription', label: 'Camera', symbols: ['AVCaptureDevice', 'AVCapturePhotoOutput'], severity: 'fail' },
  { key: 'NSMicrophoneUsageDescription', label: 'Microphone', symbols: ['AVAudioRecorder', 'requestRecordPermission'], severity: 'fail' },
  {
    key: 'NSPhotoLibraryUsageDescription',
    alt: ['NSPhotoLibraryAddUsageDescription'],
    label: 'Photo library',
    symbols: ['PHPhotoLibrary', 'PHAssetCreationRequest'],
    severity: 'fail',
  },
  {
    key: 'NSLocationWhenInUseUsageDescription',
    alt: ['NSLocationAlwaysAndWhenInUseUsageDescription'],
    label: 'Location',
    symbols: ['CLLocationManager'],
    severity: 'fail',
  },
  { key: 'NSContactsUsageDescription', label: 'Contacts', symbols: ['CNContactStore'], severity: 'fail' },
  {
    key: 'NSCalendarsUsageDescription',
    alt: ['NSCalendarsFullAccessUsageDescription', 'NSCalendarsWriteOnlyAccessUsageDescription', 'NSRemindersUsageDescription', 'NSRemindersFullAccessUsageDescription'],
    label: 'Calendars / reminders',
    symbols: ['EKEventStore'],
    severity: 'fail',
  },
  { key: 'NSBluetoothAlwaysUsageDescription', label: 'Bluetooth', symbols: ['CBCentralManager', 'CBPeripheralManager'], severity: 'fail' },
  { key: 'NSUserTrackingUsageDescription', label: 'Tracking (ATT)', symbols: ['ATTrackingManager'], severity: 'fail' },
  { key: 'NSHealthShareUsageDescription', label: 'HealthKit', symbols: ['HKHealthStore'], severity: 'fail' },
  { key: 'NSMotionUsageDescription', label: 'Motion', symbols: ['CMMotionActivityManager', 'CMPedometer'], severity: 'fail' },
  { key: 'NSSpeechRecognitionUsageDescription', label: 'Speech recognition', symbols: ['SFSpeechRecognizer'], severity: 'fail' },
  { key: 'NSAppleMusicUsageDescription', label: 'Media library', symbols: ['MPMediaLibrary', 'MPMediaQuery'], severity: 'fail' },
  { key: 'NSFaceIDUsageDescription', label: 'Face ID', symbols: ['LAContext'], severity: 'warn' },
];

/** Required-reason API categories (ITMS-91053) and symbols that indicate use. */
export const REQUIRED_REASON_APIS: { category: string; label: string; symbols: string[] }[] = [
  { category: 'NSPrivacyAccessedAPICategoryUserDefaults', label: 'UserDefaults', symbols: ['NSUserDefaults'] },
  {
    category: 'NSPrivacyAccessedAPICategoryFileTimestamp',
    label: 'File timestamp',
    symbols: ['NSFileCreationDate', 'NSFileModificationDate', 'NSURLContentModificationDateKey', 'NSURLCreationDateKey', 'getattrlist'],
  },
  { category: 'NSPrivacyAccessedAPICategorySystemBootTime', label: 'System boot time', symbols: ['systemUptime', 'mach_absolute_time'] },
  {
    category: 'NSPrivacyAccessedAPICategoryDiskSpace',
    label: 'Disk space',
    symbols: ['NSURLVolumeAvailableCapacityKey', 'NSURLVolumeAvailableCapacityForImportantUsageKey', 'NSFileSystemFreeSize', 'NSFileSystemSize', 'statfs'],
  },
  { category: 'NSPrivacyAccessedAPICategoryActiveKeyboards', label: 'Active keyboards', symbols: ['activeInputModes'] },
];

/** Apple's list of commonly used third-party SDKs that need a privacy manifest + signature (ITMS-91061 / 91065). */
export const LISTED_SDKS = [
  'Abseil', 'AFNetworking', 'Alamofire', 'AppAuth', 'BoringSSL-GRPC', 'openssl_grpc', 'Capacitor', 'Charts',
  'connectivity_plus', 'Cordova', 'device_info_plus', 'DKImagePickerController', 'DKPhotoGallery',
  'FBAEMKit', 'FBLPromises', 'FBSDKCoreKit', 'FBSDKCoreKit_Basics', 'FBSDKLoginKit', 'FBSDKShareKit',
  'file_picker', 'FirebaseABTesting', 'FirebaseAuth', 'FirebaseCore', 'FirebaseCoreDiagnostics',
  'FirebaseCoreExtension', 'FirebaseCoreInternal', 'FirebaseCrashlytics', 'FirebaseDynamicLinks',
  'FirebaseFirestore', 'FirebaseInstallations', 'FirebaseMessaging', 'FirebaseRemoteConfig', 'Flutter',
  'flutter_inappwebview', 'flutter_local_notifications', 'fluttertoast', 'FMDB', 'geolocator_apple',
  'GoogleDataTransport', 'GoogleSignIn', 'GoogleToolboxForMac', 'GoogleUtilities', 'grpcpp', 'GTMAppAuth',
  'GTMSessionFetcher', 'hermes', 'image_picker_ios', 'IQKeyboardManager', 'IQKeyboardManagerSwift',
  'Kingfisher', 'leveldb', 'Lottie', 'MBProgressHUD', 'nanopb', 'OneSignal', 'OneSignalCore',
  'OneSignalExtension', 'OneSignalOutcomes', 'OpenSSL', 'OrderedSet', 'package_info', 'package_info_plus',
  'path_provider', 'path_provider_ios', 'Promises', 'Protobuf', 'Reachability', 'RealmSwift', 'RxCocoa',
  'RxRelay', 'RxSwift', 'SDWebImage', 'share_plus', 'shared_preferences_ios', 'SnapKit', 'sqflite',
  'Starscream', 'SVProgressHUD', 'SwiftyGif', 'SwiftyJSON', 'Toast', 'UnityFramework', 'url_launcher',
  'url_launcher_ios', 'video_player_avfoundation', 'wakelock', 'webview_flutter_wkwebview',
];

/**
 * Concrete private symbols / classes App Review's static scan rejects under 2.5.1.
 * Exact names only — prefixes like "_UIApplication" match public symbols (_UIApplicationMain) in every app.
 */
export const PRIVATE_API_HINTS = [
  '/System/Library/PrivateFrameworks/', // dlopen of a private framework
  'UIGetScreenImage',
  'GSEventGetType',
  'GSSendEvent',
  'LSApplicationWorkspace',
  'LSApplicationProxy',
  'MGCopyAnswer', // MobileGestalt
  'SBSCopyFrontmostApplicationDisplayIdentifier',
  'SBSLaunchApplicationWithIdentifier',
  'CTTelephonyCenterAddObserver',
  'CTCallCopyAddress',
  'UIKeyboardImpl',
  'FBSSystemService',
];
export const DEPRECATED_API_HINTS = ['UIWebView'];
export const PAYMENT_HINTS = ['Stripe', 'stripe.com', 'PayPal', 'braintree', 'Razorpay', 'RevenueCat', 'StoreKit', 'SKPayment'];
/** AuthenticationServices class → what the app does with it. */
export const AUTH_SERVICES_USE: [string, string][] = [
  ['ASAuthorizationAppleIDProvider', 'Sign in with Apple'],
  ['ASAuthorizationAppleIDButton', 'Sign in with Apple'],
  ['ASAuthorizationAppleIDCredential', 'Sign in with Apple'],
  ['ASWebAuthenticationSession', 'web login window'],
  ['ASAuthorizationPlatformPublicKeyCredentialProvider', 'passkeys'],
  ['ASAuthorizationSecurityKeyPublicKeyCredentialProvider', 'passkeys'],
  ['ASAuthorizationPasswordProvider', 'saved-password sign-in'],
  ['ASCredentialIdentityStore', 'password AutoFill'],
  ['ASAuthorizationSingleSignOnProvider', 'enterprise single sign-on'],
];

/** Login providers proven by classes the binary defines (static SDK) or imports. */
export const LOGIN_PROVIDER_CLASSES: [string, string[]][] = [
  ['Facebook Login', ['FBSDKLoginManager', 'FBSDKLoginButton', 'FBSDKLoginManagerLoginResult', 'FBLoginButton']],
  ['Google Sign-In', ['GIDSignIn', 'GIDSignInButton', 'GIDGoogleUser']],
  ['Sign in with Apple', ['ASAuthorizationAppleIDProvider', 'ASAuthorizationAppleIDButton', 'ASAuthorizationAppleIDCredential']],
  ['Truecaller', ['TCTrueSDK', 'TCTrueProfile', 'TCTrueProfileRequest']],
  ['Snapchat Login', ['SCSDKLoginClient']],
  ['X / Twitter Login', ['TWTRLogInButton', 'TWTRTwitter']],
  ['LINE Login', ['LineSDKLoginManager']],
];
export const LOGIN_PROVIDER_SDKS: [string, RegExp][] = [
  ['Facebook Login', /^FBSDKLoginKit$/i],
  ['Google Sign-In', /^GoogleSignIn(Swift)?$/i],
  ['Truecaller', /^TrueSDK$/i],
  ['Snapchat Login', /^SCSDKLoginKit$/i],
  ['LINE Login', /^LineSDK$/i],
];
/** Third-party / social logins that trigger 4.8 (Sign in with Apple or an equivalent must also be offered). */
export const THIRD_PARTY_LOGINS = /^(Facebook Login|Google Sign-In|Truecaller|Snapchat Login|X \/ Twitter Login|LINE Login)$/;

export const LOGIN_HINTS = ['FBSDKLogin', 'GoogleSignIn', 'GIDSignIn', 'ASAuthorizationAppleID', 'SignInWithApple'];
export const SECRET_HINTS = ['sk_live_', 'rk_live_', 'sk_test_', 'service_role', 'BEGIN PRIVATE KEY', 'BEGIN RSA PRIVATE KEY', 'aws_secret_access_key', 'xoxb-', 'ghp_', 'sk-ant-', 'sk-proj-'];
export const OBJECTIONABLE_HINTS = ['porn', 'xxx', 'escort', 'onlyfans'];

/** Purpose strings Apple rejects under 5.1.1(ii) for not explaining why. */
export function purposeStringProblem(value: string): string | null {
  const v = value.trim();
  if (!v) return 'empty';
  if (/\$\(|\$\{/.test(v)) return 'unresolved build variable';
  if (/\b(todo|lorem|ipsum|placeholder|test(ing)?)\b/i.test(v)) return 'placeholder text';
  if (v.length < 25) return 'too short to explain the purpose';
  if (/^(this )?app (needs|requires|wants|uses) (access to )?(your )?\w+\.?$/i.test(v)) return 'says what, not why';
  return null;
}

/** Payment gateways commonly loaded in a WebView checkout (India-heavy + global). */
export const PAYMENT_GATEWAY_HOSTS = [
  'razorpay.com', 'rzp.io', 'cashfree.com', 'payu.in', 'payumoney.com', 'paytm.com', 'paytm.in', 'phonepe.com',
  'ccavenue.com', 'instamojo.com', 'juspay.in', 'billdesk.com', 'easebuzz.in', 'mobikwik.com', 'paypal.com',
  'checkout.stripe.com', 'buy.stripe.com', 'stripe.com/pay', 'paddle.com', 'lemonsqueezy.com', 'gumroad.com',
  'xsolla.com', 'pay.google.com', 'upi://',
];

/** Path / query words that usually mean "buy digital currency or access" when found on a web URL. */
export const PAYMENT_PATH_WORDS =
  /(talk-?time|recharge|top-?up|wallet|coins?|diamonds?|gems?|beans|gifts?|vip|premium|subscri(be|ption)|checkout|purchase|payment|pay(now)?|buy|deposit|order|plans?|pricing|billing|credits?)(\b|[/?#._-]|$)/i;

/** Hosts that appear in nearly every app via SDKs — never payment pages. */
export const BENIGN_URL_HOSTS =
  /(^|\.)(apple\.com|icloud\.com|w3\.org|xmlsoap\.org|schemas?\.|facebook\.(com|net)|fb\.(com|gg|me)|fbcdn\.net|instagram\.com|google(apis|usercontent|tagmanager|-analytics|adservices|syndication)?\.com|gstatic\.com|doubleclick\.net|firebase(io|app)?\.com|firebaseinstallations|crashlytics\.com|app-measurement\.com|adjust\.(com|net|io)|adj\.st|github\.com|githubusercontent\.com|livekit\.io|tencent(cloud)?\.com|qcloud\.com|myqcloud\.com|trtc\.io|ffmpeg\.org|unicode\.org|openssl\.org|mozilla\.org|webrtc\.org|chromium\.org|example\.(com|org)|localhost|127\.0\.0\.1|lottiefiles\.com|cocoapods\.org|swift\.org|microsoft\.com|whyrtc\.com|tencent-cloud\.com|qq\.com|zego(cloud)?\.(im|com)|app-ads-services\.com|app-analytics-services(-att)?\.com|goo\.gl|ietf\.org|adobe\.com|curl\.se|github\.io|entrust\.net|digicert\.com|comodoca\.com|sectigo\.com|securetrust\.com|globalsign\.(com|net)|letsencrypt\.org|accv\.es|catcert\.net|dhimyotis\.com|xrampsecurity\.com|verisign\.com|geotrust\.com|thawte\.com|usertrust\.com|identrust\.com|amazontrust\.com|example\.invalid|fakeurl\.com|invalid|test|onelink\.me|branch\.io|appsflyer\.com|onesignal\.com|sentry\.io|bugsnag\.com|segment\.(io|com)|mixpanel\.com|amplitude\.com|revenuecat\.com|cloudflare\.com|jsdelivr\.net|unpkg\.com|expo\.(dev|io)|reactnative\.dev|flutter\.dev|pub\.dev|npmjs\.(com|org)|apache\.org|gnu\.org|opensource\.org|creativecommons\.org|python\.org|docs\.rs|crates\.io|rust-lang\.org|googlesource\.com|crbug\.com|wikipedia\.org|wikimedia\.org|csdn\.net|comodo\.(com|net)|stackoverflow\.com|golang\.org|nodejs\.org|json-schema\.org|yaml\.org|ecma-international\.org|khronos\.org|webkit\.org|mozilla\.net|iana\.org|w3c\.org|opengl\.org|sqlite\.org|zlib\.net|libpng\.org|ffmpeg\.org|videolan\.org|xiph\.org|webmproject\.org|aomedia\.org|bitbucket\.org|gitlab\.com|sourceforge\.net|apache\.org)$/i;

/** Certificate / revocation infrastructure hosts (crl.*, ocsp.*, pki.*). */
export const CERT_HOST = /^(crl\d*|ocsp\d*|pki|certs?|cacerts?|aia|secure)\.|\.(crl|pki)\./i;

/** Real top-level domains only — drops truncated hosts like "www.entru" from partial decodes. */
export const KNOWN_TLD = /\.(com|net|org|in|io|app|co|me|dev|live|vip|xyz|club|fun|top|site|online|store|shop|info|biz|tv|cc|us|uk|ai|gg|ly|so|to|pro|link|cloud|tech|world|space|life|chat|social|games?|bet|win|money|pay|finance|cn|hk|tw|sg|my|id|ph|th|vn|jp|kr|ae|sa|pk|bd|lk|np|ru|de|fr|es|it|nl|br|mx|ca|au|nz|eu|asia)$/i;

/** Bare words that signal a web top-up flow even when the URL is assembled at runtime (base host + path). */
export const PAYMENT_FLOW_WORDS = ['talktime', 'talk-time', 'recharge', 'topup', 'top-up', 'buycoins', 'buy-coins', 'coinstore', 'coin-store', 'diamondstore'];
/** Symbols that show the app embeds a web view. */
export const WEBVIEW_HINTS = ['WKWebView', 'SFSafariViewController', 'RNCWebView', 'flutter_inappwebview', 'webview_flutter'];

/**
 * Exact evidence for required-reason APIs from the import table / selector list (Apple's published API list).
 * Used when the Mach-O parses; the string list in REQUIRED_REASON_APIS is the fallback.
 */
export const REQUIRED_REASON_PRECISE: Record<string, { imports: string[]; selectors: string[] }> = {
  NSPrivacyAccessedAPICategoryUserDefaults: {
    imports: ['NSUserDefaults', 'CFPreferencesCopyAppValue', 'CFPreferencesCopyValue', 'CFPreferencesSetAppValue', 'CFPreferencesSetValue', 'CFPreferencesAppSynchronize', 'CFPreferencesCopyKeyList'],
    selectors: [],
  },
  NSPrivacyAccessedAPICategoryFileTimestamp: {
    imports: ['NSFileCreationDate', 'NSFileModificationDate', 'NSURLContentModificationDateKey', 'NSURLCreationDateKey', 'getattrlist', 'getattrlistbulk', 'fgetattrlist', 'getattrlistat', 'stat', 'fstat', 'fstatat', 'lstat'],
    selectors: ['fileModificationDate', 'fileCreationDate'],
  },
  NSPrivacyAccessedAPICategorySystemBootTime: { imports: ['mach_absolute_time'], selectors: ['systemUptime'] },
  NSPrivacyAccessedAPICategoryDiskSpace: {
    imports: ['NSURLVolumeAvailableCapacityKey', 'NSURLVolumeAvailableCapacityForImportantUsageKey', 'NSURLVolumeAvailableCapacityForOpportunisticUsageKey', 'NSURLVolumeTotalCapacityKey', 'NSFileSystemFreeSize', 'NSFileSystemSize', 'statfs', 'statvfs', 'fstatfs', 'fstatvfs'],
    selectors: ['volumeAvailableCapacityForImportantUsage', 'volumeAvailableCapacityForOpportunisticUsage'],
  },
  NSPrivacyAccessedAPICategoryActiveKeyboards: { imports: [], selectors: ['activeInputModes'] },
};

/** System frameworks worth calling out when linked (what they imply for review). */
export const NOTABLE_FRAMEWORKS: Record<string, string> = {
  StoreKit: 'in-app purchase',
  AdSupport: 'advertising identifier (IDFA)',
  AppTrackingTransparency: 'ATT prompt',
  WebKit: 'web views',
  SafariServices: 'in-app browser',
  CallKit: 'CallKit (blocked on China storefront)',
  PushKit: 'VoIP push',
  NetworkExtension: 'VPN / network extension',
  LocalAuthentication: 'Face ID / Touch ID',
  CoreLocation: 'location',
  Contacts: 'contacts',
  Photos: 'photo library',
  HealthKit: 'HealthKit',
  CoreBluetooth: 'Bluetooth',
  AVFoundation: 'camera / microphone',
  AuthenticationServices: 'Sign in with Apple / web auth',
  ReplayKit: 'screen recording',
  CoreTelephony: 'carrier info',
  UserNotifications: 'notifications',
  EventKit: 'calendars',
  Speech: 'speech recognition',
  MediaPlayer: 'media library',
  CoreMotion: 'motion',
};

/** UIBackgroundModes → code that must exist for the mode to be legitimate (2.5.4). Any import / selector counts. */
export const BACKGROUND_EVIDENCE: Record<string, { label: string; imports: string[]; selectors: string[]; hard?: boolean }> = {
  audio: { label: 'background audio playback', imports: ['AVAudioSession', 'AVAudioPlayer', 'AVPlayer', 'AVQueuePlayer', 'AVAudioEngine', 'AVAudioRecorder'], selectors: ['setCategory:error:', 'setCategory:mode:options:error:', 'setCategory:withOptions:error:'] },
  location: { label: 'background location', imports: [], selectors: ['setAllowsBackgroundLocationUpdates:', 'startMonitoringSignificantLocationChanges', 'startMonitoringVisits', 'startMonitoringForRegion:'] },
  voip: { label: 'VoIP push (PushKit)', imports: ['PKPushRegistry'], selectors: [], hard: true },
  fetch: { label: 'background fetch', imports: ['BGTaskScheduler', 'BGAppRefreshTaskRequest'], selectors: ['setMinimumBackgroundFetchInterval:', 'application:performFetchWithCompletionHandler:'] },
  processing: { label: 'background processing', imports: ['BGProcessingTaskRequest', 'BGTaskScheduler'], selectors: [] },
  'remote-notification': { label: 'silent push', imports: ['UNUserNotificationCenter'], selectors: ['registerForRemoteNotifications', 'application:didReceiveRemoteNotification:fetchCompletionHandler:'] },
  'bluetooth-central': { label: 'Bluetooth central', imports: ['CBCentralManager'], selectors: [] },
  'bluetooth-peripheral': { label: 'Bluetooth peripheral', imports: ['CBPeripheralManager'], selectors: [] },
  'external-accessory': { label: 'external accessory', imports: ['EAAccessoryManager', 'EASession'], selectors: [] },
};

/** Debug / inspection tools that must not ship to the App Store. */
export const DEBUG_TOOLS: { name: string; classes: string[]; frameworks: string[] }[] = [
  { name: 'FLEX', classes: ['FLEXManager', 'FLEXExplorerViewController'], frameworks: ['FLEX'] },
  { name: 'Flipper', classes: ['FlipperClient', 'FlipperKitLayoutPlugin'], frameworks: ['FlipperKit', 'Flipper'] },
  { name: 'Reveal', classes: ['RevealServer', 'IBARevealLoader'], frameworks: ['RevealServer'] },
  { name: 'Hyperion', classes: ['HYPPluginMenu', 'HyperionManager'], frameworks: ['HyperioniOS'] },
  { name: 'DoraemonKit / DoKit', classes: ['DoraemonManager', 'DoKitManager'], frameworks: ['DoraemonKit', 'DoKit'] },
  { name: 'Lookin', classes: ['LookinServer', 'LKS_ConnectionManager'], frameworks: ['LookinServer'] },
  { name: 'CocoaDebug', classes: ['CocoaDebug', '_OCLoggerFormat'], frameworks: ['CocoaDebug'] },
  { name: 'Wormholy', classes: ['Wormholy'], frameworks: ['Wormholy'] },
  { name: 'netfox', classes: ['NFX', 'NFXListController'], frameworks: ['netfox'] },
  { name: 'Atlantis', classes: ['Atlantis'], frameworks: ['Atlantis'] },
  { name: 'Pulse', classes: ['PulseUI'], frameworks: ['Pulse', 'PulseUI'] },
  { name: 'MLeaksFinder', classes: ['MLeaksFinder', 'MLeakedObjectProxy'], frameworks: ['MLeaksFinder'] },
  { name: 'FBRetainCycleDetector', classes: ['FBRetainCycleDetector'], frameworks: ['FBRetainCycleDetector'] },
  { name: 'DBDebugToolkit', classes: ['DBDebugToolkit'], frameworks: ['DBDebugToolkit'] },
  { name: 'Bagel', classes: ['Bagel', 'BagelController'], frameworks: ['Bagel'] },
  { name: 'InAppViewDebugger', classes: ['InAppViewDebugger'], frameworks: ['InAppViewDebugger'] },
];

/** First SDK versions that ship a privacy manifest (vendor changelogs). Prefix match on framework name. */
export const SDK_MANIFEST_SINCE: { prefix: string; version: string }[] = [
  { prefix: 'Alamofire', version: '5.9.0' },
  { prefix: 'FBSDK', version: '17.0.0' },
  { prefix: 'FBAEMKit', version: '17.0.0' },
  { prefix: 'Firebase', version: '10.22.0' },
  { prefix: 'GoogleSignIn', version: '7.1.0' },
  { prefix: 'Lottie', version: '4.4.0' },
];

/** What common analytics / attribution SDKs collect — must appear in the App Store privacy label. */
export const SDK_COLLECTS: { match: RegExp; sdk: string; types: string[] }[] = [
  { match: /^(FirebaseAnalytics|GoogleAppMeasurement)/, sdk: 'Firebase Analytics', types: ['Device ID', 'Product Interaction', 'Other Usage Data'] },
  { match: /^FirebaseCrashlytics/, sdk: 'Crashlytics', types: ['Crash Data', 'Device ID'] },
  { match: /^FBSDKCoreKit$|^FBAEMKit/, sdk: 'Facebook SDK', types: ['Device ID', 'Product Interaction', 'Advertising Data'] },
  { match: /^Adjust/, sdk: 'Adjust', types: ['Device ID', 'Advertising Data', 'Product Interaction'] },
  { match: /^AppsFlyer/, sdk: 'AppsFlyer', types: ['Device ID', 'Advertising Data', 'Product Interaction'] },
  { match: /^Branch/, sdk: 'Branch', types: ['Device ID', 'Product Interaction'] },
  { match: /^OneSignal/, sdk: 'OneSignal', types: ['Device ID', 'Product Interaction'] },
  { match: /^Mixpanel|^Amplitude|^Segment/, sdk: 'Product analytics', types: ['Product Interaction', 'Device ID'] },
  { match: /^Sentry/, sdk: 'Sentry', types: ['Crash Data', 'Performance Data'] },
];

/** "NSPrivacyCollectedDataTypeDeviceID" → "Device ID" */
export function dataTypeLabel(t: string): string {
  return t
    .replace(/^NSPrivacyCollectedDataType/, '')
    .replace(/ID$/, ' ID')
    .replace(/([a-z])([A-Z])/g, '$1 $2')
    .trim();
}
