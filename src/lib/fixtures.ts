export type FixtureMeta = {
  file: string;
  note: string;
  expect?: string;
  flags?: Partial<{
    hasUgc: boolean;
    kidsCategory: boolean;
    hasIap: boolean;
    hasExternalPayments: boolean;
    hasThirdPartyLogin: boolean;
    hasSignInWithApple: boolean;
    medicalClaims: boolean;
    cryptoFeatures: boolean;
    hasLogin: boolean;
  }>;
};

/** Sample IPAs shipped under /fixtures — use these to exercise the scanner. */
export const FIXTURES: FixtureMeta[] = [
  { file: '01-clean-pass.ipa', note: 'Clean baseline', expect: 'Mostly pass', flags: { hasIap: true } },
  { file: '02-missing-privacy-manifest.ipa', note: 'No PrivacyInfo.xcprivacy', expect: 'Fail · privacy' },
  { file: '03-hardcoded-secrets.ipa', note: 'sk_live / API keys in binary', expect: 'Fail · secrets' },
  {
    file: '04-google-login-no-siwa.ipa',
    note: 'Google/FB login, no Apple',
    expect: 'Fail · 4.8',
    flags: { hasThirdPartyLogin: true, hasSignInWithApple: false },
  },
  {
    file: '05-google-login-with-siwa.ipa',
    note: 'Google + Sign in with Apple',
    expect: 'Pass · 4.8',
    flags: { hasThirdPartyLogin: true, hasSignInWithApple: true },
  },
  {
    file: '06-external-payments-stripe.ipa',
    note: 'Stripe/PayPal strings',
    expect: 'Fail · payments',
    flags: { hasExternalPayments: true, hasIap: false },
  },
  { file: '07-iap-storekit-ok.ipa', note: 'StoreKit IAP', expect: 'Pass w/ IAP flag', flags: { hasIap: true } },
  {
    file: '08-kids-category-ads.ipa',
    note: 'Kids + ad/payment SDKs',
    expect: 'Warn/Fail · kids',
    flags: { kidsCategory: true },
  },
  { file: '09-ugc-social.ipa', note: 'UGC social app', expect: 'Warn · 1.2', flags: { hasUgc: true } },
  { file: '10-objectionable-strings.ipa', note: 'Adult keyword hits', expect: 'Warn · 1.1' },
  { file: '11-background-voip.ipa', note: 'voip/audio/location modes', expect: 'Info · 2.5.4' },
  { file: '12-att-tracking.ipa', note: 'ATT tracking string', expect: 'Info · ATT' },
  { file: '13-camera-mic-permissions.ipa', note: 'Camera/mic usage strings', expect: 'Pass · permissions' },
  { file: '14-private-api-hints.ipa', note: 'Private API heuristics', expect: 'Warn · 2.5.1' },
  { file: '15-incomplete-not-an-app.zip', note: 'Not a real IPA', expect: 'Warn · structure' },
  { file: '16-uiwebview-old-sdk.ipa', note: 'UIWebView + iOS 17 SDK', expect: 'Fail · ITMS-90809 · SDK' },
  { file: '17-undeclared-reason-apis.ipa', note: 'UserDefaults/camera w/o declarations', expect: 'Fail · ITMS-91053 · 90683' },
  { file: '18-dev-signed.ipa', note: 'Development-signed IPA', expect: 'Fail · signing' },
  { file: '19-weak-purpose-strings.ipa', note: 'Vague strings, ATS off, iPad', expect: 'Fail · 5.1.1 · 90474' },
  { file: '20-sdk-missing-manifest.ipa', note: 'FirebaseCore w/o manifest', expect: 'Fail · ITMS-91061' },
  { file: '21-webview-talktime.ipa', note: 'WebView talktime + Razorpay', expect: 'Fail · 3.1.1 web checkout' },
  { file: '22-hidden-web-payments.ipa', note: 'Web pay hidden 10 ways + isAudit', expect: 'Fail · 3.1.1 web · 2.3.1' },
  { file: '23-sdk-noise-clean.ipa', note: 'StoreKit/FB/Adjust plumbing only', expect: 'Pass · no false alarm' },
  { file: '25-server-decoy-config.ipa', note: 'Decoy switch + payment-route config', expect: 'Fail · 2.3.1 decoy · identity' },
  { file: '26-obfuscated-build.ipa', note: 'Obfuscated (look-alike names, decrypt stub)', expect: 'Warn · obfuscation' },
  { file: '27-fairplay-encrypted.ipa', note: 'App Store download (FairPlay)', expect: 'Fail · encrypted' },
  { file: '28-react-native-hermes.ipa', note: 'React Native Hermes bundle (real hermesc)', expect: 'Fail · 3.1.1 web · config' },
  { file: '29-real-ios-binary.ipa', note: 'Real arm64 binary (Xcode) imports', expect: 'Fail · 90809 · 90683 · 91053' },
  { file: '30-real-binary-signed.ipa', note: 'Signed real binary: entitlements, bg modes, FLEX, secrets', expect: 'Fail · entitlements · 2.5.4 · secrets · age' },
  { file: '31-hidden-screens-remote-js.ipa', note: 'Real Swift binary: unreachable + by-name screens, remote JS', expect: 'Fail · 2.3.1 hidden screens · 2.5.2' },
  { file: '24-everything-risky.ipa', note: 'Talktime/live app: every content rule', expect: 'Fail · many' },
];
