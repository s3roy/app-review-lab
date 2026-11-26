# App Review Lab

Pre-flight checker for **Apple App Store Review Guidelines** and App Store Connect upload validation.
Next.js 16 + Chakra UI · live at https://app-review-lab.vercel.app

```bash
npm install
vercel env pull .env.local   # Blob store OIDC credentials
npm run dev                  # http://localhost:5190
```

## What it does

1. Upload an `.ipa`, a zipped `.xcarchive`, or drop the `.xcarchive` folder (zipped in-browser, dSYMs skipped) + submission metadata
2. The browser uploads straight to a **private Vercel Blob** store via a presigned URL (no 4.5 MB function limit, up to 1 GB); the analyze function reads it; the binary is **kept** under `uploads/` for admin download + re-scan
3. Parses XML + binary plists, privacy manifests, `embedded.mobileprovision`, embedded frameworks, and scans every Mach-O for symbols
4. Scores Pass / Warn / Fail across Safety · Performance · Business · Design · Legal with a verdict (`ready` / `needs-attention` / `likely-reject`)
5. Saves the report (including demo account + password) to Blob → share link `/?r=<id>`, Markdown / JSON export, draft "Notes for Review"

### Checks that map to real rejections

ITMS-90683 missing purpose string · ITMS-91053 required-reason APIs · ITMS-91061/91065 listed SDK manifests + signatures ·
ITMS-90809 UIWebView · iOS 26 SDK requirement · ITMS-90060/90061 version format · ITMS-90713 icon · launch screen ·
ITMS-90474 iPad orientations · distribution signing / get-task-allow / expired profile · purpose-string quality (5.1.1) ·
export compliance · ATS · tracking consistency · 4.8 Sign in with Apple · 3.1.1 IAP vs external payments · secrets · size.

### Web / alternative payments & review evasion (`src/lib/payment-detect.ts`)

Finds payment flows in any disguise, not one URL: checkout URLs on any domain (path / host / money query),
relative paths built at runtime (`/h5/recharge`), base64 / percent-encoded / reversed URLs, config keys
(`rechargeH5Url`), top-up screens (`TopUpWebViewController`), JS-bridge callbacks (`onPaySuccess`,
`messageHandlers.recharge`), UPI / wallet schemes (`upi://`, `phonepe://`, `LSApplicationQueriesSchemes`),
gateway SDKs (Razorpay, Cashfree, PayU, Paytm, PhonePe, Juspay, Stripe, PayPal, Alipay, WeChat Pay),
Chinese / Hindi words (充值, 支付, 钻石, रिचार्ज), and review switches (`isAudit`, `webPaySwitch`, `pay_channel`, 审核).
The report also lists the app's own web domains (URLs, ATS exceptions, Associated Domains).

### Server-driven config schemas (`src/lib/config-schema.ts`)

Flag names compiled into the app (`_showRealApp`, `use_razorpay`, `livestreamWebViewBaseUrl`) are split into
words and classified by meaning: decoy / real-app switches, payment-channel switches, WebView content,
virtual currency, cash-out, betting, random chat, pay-to-unlock, region switches. The build's own names
(bundle name, purpose strings, bundled privacy/terms pages, screen prefixes) are compared to catch reused or
decoy builds and privacy policies written for another app.

False-alarm guards: names defined by Apple / statically linked SDKs (`paymentMode` = StoreKit
`SKProductDiscount`, `payment_type` = Firebase Analytics parameter, Facebook / Firebase In-App Messaging web-view
names) only count when an app type owns them as a field. A class prefix ("Zera…") is an identity name only when
another part of the build uses it too (legal page, nib, purpose string, bundle id, domain, Firebase project).

### Precise binary reading

- **Mach-O** (`src/lib/macho.ts`): load commands, linked libraries, imported symbols with the library each comes
  from (symtab two-level namespace + chained-fixups imports), ObjC class names and selectors, and Swift type
  metadata (`__swift5_types` / `__swift5_fieldmd`: type names, module, superclass, stored properties). Matches
  `nm -m` on real iOS binaries. Drives exact, attributed evidence for ITMS-90683 (which binary uses the camera),
  ITMS-91053 (`NSFileSystemFreeSize imported from Foundation`), ITMS-90809 (only a real UIWebView import counts),
  ITMS-90338 (private frameworks), plus IDFA / CallKit / VPN, with string matching as the fallback.
- **Swift metadata** feeds config detection by type (`ApplicationUserMeta.rupeeToBean`), screens (UIKit view
  controllers via the superclass chain, SwiftUI views) and identity (shared class prefixes, Xcode target name).
- **Login methods from code**: Facebook Login / Google Sign-In / Truecaller / Snapchat / LINE / X only when their
  classes or kits are really in the build (FBSDKCoreKit ships "FBSDKLogin" strings without the login kit),
  Sign in with Apple from `ASAuthorizationAppleIDProvider` or the *signed* entitlement (the profile allowing it is not
  enough), Firebase Auth as the app's own login. AuthenticationServices is labelled per binary (Sign in with Apple,
  web login window, passkeys, password AutoFill). 4.8 uses only this evidence.
- **Nibs / storyboards** (`src/lib/nib.ts`, NIBArchive): custom classes and UI text; checks nib classes against
  the binary as an obfuscation tell.
- **Hermes** (`src/lib/hermes.ts`): decodes React Native bytecode string tables (validated on hermesc v98 output
  up to 6.5 MB bundles) so literals and identifiers are scanned one by one.

### More checks (`src/lib/extra-checks.ts`, `secrets.ts`, `similarity.ts`, `remote-config.ts`)

- **4.3 look-alike apps** — every upload stores a fingerprint (`fingerprints/<id>.json`: app types, config keys,
  screens, SDKs, class prefixes, team, icon hash). New uploads are compared on the *count* of shared distinctive
  names, so a reskin that adds a decoy UI still matches. `POST /api/fingerprints` backfills old reports.
- **Hard-coded secrets** — AWS, Stripe, Razorpay secret, FCM server key, private keys, service accounts, Supabase
  service_role, Zego appSign / TRTC SecretKey / Agora certificate / LiveKit secret, Tencent `GenerateTestUserSig`,
  Slack / GitHub / OpenAI / SendGrid / Mapbox, JWTs. Values are masked in reports.
- **Signed entitlements** read from the code signature and compared with the provisioning profile
  (keys not allowed, aps-environment mismatch, get-task-allow).
- **Background modes vs code** (2.5.4) from imports / selectors — voip without PushKit fails.
- **Debug tools** (FLEX, Flipper, Reveal, DoKit, Lookin, CocoaDebug, netfox, Pulse…) and app debug switches.
- **SDK versions** from framework Info.plists; outdated SDKs name the first version with a privacy manifest.
- **Privacy label** — data types the app must declare, from manifests and known analytics / attribution SDKs.
- **Age rating vs content** (2.3.6, 13+ / 16+ / 18+ tiers).
- **Live Firebase Remote Config** (opt-in "Fetch live Remote Config", own apps only; or `POST /api/reports/:id/rescan?remoteConfig=1`)
  — fetched as a US reviewer and as a user in India; differences and switched-on decoy keys fail.

### Build intelligence (`src/lib/build-intel.ts`, `intel-checks.ts`)

- **Reviewer / region detection** (2.3.1): IP-geolocation services (ipinfo, ip-api, ipapi, Cloudflare trace…),
  public-IP lookups, hard-coded time zones (ignored inside tz databases), Apple's 17.0.0.0/8 range, VPN interface
  checks, jailbreak checks, and app-type fields such as `isReviewer`, `vpnConnected`, `simCountry`, `storefront`.
- **UPI / wallet payment apps** (3.1.1): LSApplicationQueriesSchemes, `upi://`-style links, payment callback URL
  schemes, payment-app logos (image file and image-set names in Assets.car), payment-app ids in code
  (`phonepe`, `tez`, `paytm`, `amazonpay` — two or more), options typed into nibs, server-sent payment-app lists
  (`PaymentCheckoutGroup.blockedApps`), and the **WebView hand-off**: a payment web page plus a WKWebView delegate
  (`decidePolicyForNavigationAction`) and `openURL` — the gateway page opens UPI apps, so no scheme is in the app.
- **Backend endpoint map**: API paths from the app's own code and first-party URLs, SDK paths filtered, tagged
  payment / cash-out / games / calls / auth / config / review.
- **Asset catalogue**: rendition names read from `Assets.car` (CSI headers) plus bundled Lottie / images — payment-app
  logos, top-up and gambling art, other apps' branding (`Zera_logo` in Zoti), randomised asset names.
- **On-screen text scripts**: UTF-8 scan for Hindi, Bengali, Tamil, Telugu, Gujarati, Kannada, Malayalam, Odia,
  Punjabi, Thai text in code, with top-up words (टॉकटाइम = talktime) — even without .lproj localizations.
- **App extensions**: type (broadcast upload, notification service, widget, VPN…), bundle-id prefix (ITMS-90355),
  version match (ITMS-90473), own privacy manifest, entitlements.
- **Since last upload**: diff against the previous upload of the same app — server switches, config keys, SDKs,
  domains, endpoints, gates, assets, screens / types, renaming, bundle id, team, icon, Firebase project.

### Reachability & downloaded code (`src/lib/reachability.ts`)

- **Screens nothing opens**: one pass over the arm64 `__text` finds calls (BL / B) to each Swift type's metadata
  accessor and address loads (ADRP + ADD / LDR) of its own metadata, descriptor and ObjC class object; plus
  `__objc_classrefs`, mangled type names used by code in `__swift5_typeref` (generic instantiations like
  `UIHostingController<RootView>`; stored-property types are skipped) and storyboard / nib classes. Each screen
  is *opened by code*, *storyboard only*, *by name* (its `Module.Type` name is a string literal — NSClassFromString)
  or *opened by nothing*. Validated on a test app compiled at -Onone / -O / -Osize (`scripts/assets/ReachTest.swift`,
  fixture 31) and on real builds (~40 ms per binary).
- **2.5.2 downloaded code**: JSPatch, Rollout, OCRunner, MangoFix, Wax / Lua, JavaScriptCore `evaluateScript:` in the
  app's own code (fail when a `.js` URL ships too), CodePush / Expo Updates, remote `.jsbundle` URLs, `dlopen` /
  NSBundle loading from writable folders.

### Obfuscation & encryption (`src/lib/obfuscation.ts`)

Reads `cryptid` from the Mach-O (`LC_ENCRYPTION_INFO`) to spot FairPlay-encrypted App Store downloads, and flags
obfuscated builds by named protectors (iXGuard, Arxan, Promon, Hikari, OLLVM, Appdome, Zimperium…), string-decrypt
stubs (`datadiv_decode`), look-alike identifiers (`lIlIlI`, `O0O0O0`), readable-string density and the share of
random-looking names (calibrated: normal binaries 9–16 % readable, 1–6 % random). When a build is encrypted or
likely obfuscated, string-based passes become "unknown" and the score drops (−20 / −15 / −5).

**swift-confidential** (`src/lib/swift-confidential.ts`): detects the securevale/swift-confidential library
(`ConfidentialCore` + `DataShuffler` / `DataCrypter` / `DataCompressor`) and reports which techniques and ciphers
are linked. This hides only the literals a developer marked (keys, hosts, a payment URL), not the whole binary, so
the verdict is "possible" and no passes are marked unknown. Static recovery is unreliable (per-secret step order is
compiled as code, names stripped), so the report hands the user a **runtime reveal snippet** (Frida + LLDB): every
secret is JSON-decoded the instant the app reads it, so one hook on the decoded bytes prints all hidden values — run
against your own build, nothing leaves the device.

**Dictionary renaming** (`AmberBeacon`, `CrispCanyon`, `SageFalcon`): when ≥40 % of app type names are two non-code
words with ≥10 different first words (normal apps measured at 9–23 %, renamed builds 89 %), the build is marked
"possible" obfuscation, the class-prefix identity names are dropped, and look-alike matching skips type / screen
names and uses server keys, own domains, SDKs, icon and Firebase project instead.

### Content rules (`src/lib/content-rules.ts`)

Reviewer / region detection (IP-geo APIs, Cupertino timezone, Apple 17.0.0.0/8), hot-patching (JSPatch,
MangoFix…), OTA JS updates, sideloading (`itms-services`, `.apk`), steering to web purchase, loot boxes,
cash-out, incentivised ratings, loans, crypto mining, stranger / random video chat, sexual content,
real-money gaming, KYC / Aadhaar, Android / Google Play mentions, beta / coming-soon, placeholder text,
dev / staging endpoints, VPN, CallKit (China). Required-presence checks: account deletion, Restore
Purchases, subscription terms, in-app privacy link, IDFA without ATT, ad SDKs vs Kids / manifest, cleartext
HTTP, thin web wrapper. Every finding shows the matched text with context and the file it came from.

Rule data lives in `src/lib/apple-rules.ts`; binary checks in `src/lib/binary-checks.ts` and `src/lib/rule-checks.ts`.

## Reports & admin

- `GET /api/reports/:id` — one report (anyone with the 12-char id)
- `GET /api/reports` with header `x-admin-key: $REPORTS_ADMIN_KEY` — every review
- `GET /api/reports/:id/ipa` (admin) — download the stored IPA / archive
- `POST /api/reports/:id/rescan` (admin) — re-run current checks on the stored IPA, same id / link
- UI: `/?admin=<key>` lists all reviews; opening one shows **Download IPA** and **Re-scan**; "Your recent reviews" is per-browser

## Env (Vercel)

| Var | Purpose |
|-----|---------|
| `BLOB_STORE_ID`, `BLOB_WEBHOOK_PUBLIC_KEY` | Added by `vercel storage connect` (OIDC, no static token) |
| `REPORTS_ADMIN_KEY` | Admin list of all reports |

## Fixtures

`python3 scripts/make-fixtures.py` regenerates the 30 sample IPAs (28 = real hermesc bundle, 29 / 30 = real Xcode arm64 binaries, 30 code-signed with entitlements; sources in `scripts/assets/`) in `public/fixtures/`, one per check.

## Not Apple

Live device testing, taste/safety judgment, and legal licensing still need humans. This is a pre-flight gate.

Deploy: `vercel deploy --prod --yes`
