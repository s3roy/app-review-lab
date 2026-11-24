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
