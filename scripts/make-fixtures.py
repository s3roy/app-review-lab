#!/usr/bin/env python3
"""Build/patch the sample IPAs in public/fixtures. Idempotent: python3 scripts/make-fixtures.py"""
import io, json, os, re, zipfile

DIR = os.path.join(os.path.dirname(__file__), '..', 'public', 'fixtures')
HDR = '<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n<plist version="1.0">'
REAL_KEYS = {  # what every real Xcode/Expo build has
    'CFBundleIconName': '<string>AppIcon</string>',
    'UILaunchStoryboardName': '<string>SplashScreen</string>',
    'DTPlatformVersion': '<string>26.0</string>',
    'DTXcode': '<string>2600</string>',
    'ITSAppUsesNonExemptEncryption': '<false/>',
    'AppPrivacyPolicyURL': '<string>https://demo-apps.dev/privacy</string>',
}

def plist(body: str) -> str:
    return f'{HDR}<dict>\n{body}\n</dict></plist>\n'

def kv(d: dict) -> str:
    return '\n'.join(f'<key>{k}</key>{v}' for k, v in d.items())

def s(v): return f'<string>{v}</string>'

def macho_header(encrypted=False):
    import struct
    if not encrypted:
        return struct.pack('<8I', 0xfeedfacf, 0x0100000c, 0, 2, 0, 0, 0, 0)
    lc = struct.pack('<6I', 0x2c, 24, 0x4000, 0x1000, 1, 0)  # LC_ENCRYPTION_INFO_64, cryptid = 1
    return struct.pack('<8I', 0xfeedfacf, 0x0100000c, 0, 2, 1, len(lc), 0, 0) + lc

def manifest(api_types=(), tracking=False):
    apis = ''.join(f'<dict><key>NSPrivacyAccessedAPIType</key>{s(t)}<key>NSPrivacyAccessedAPITypeReasons</key><array>{s("CA92.1")}</array></dict>' for t in api_types)
    return plist(kv({'NSPrivacyTracking': '<true/>' if tracking else '<false/>', 'NSPrivacyTrackingDomains': '<array/>',
                     'NSPrivacyCollectedDataTypes': '<array/>', 'NSPrivacyAccessedAPITypes': f'<array>{apis}</array>'}))

def write_ipa(name: str, files: dict):
    with zipfile.ZipFile(os.path.join(DIR, name), 'w', zipfile.ZIP_DEFLATED) as z:
        for path, data in files.items():
            z.writestr(path, data if isinstance(data, bytes) else data.encode())

def patch_existing(name: str):
    path = os.path.join(DIR, name)
    with zipfile.ZipFile(path) as z:
        items = [(i.filename, z.read(i.filename)) for i in z.infolist()]
    out = []
    for fn, data in items:
        if re.fullmatch(r'Payload/[^/]+\.app/Info\.plist', fn):
            text = data.decode()
            app = fn.split('/')[1][:-4]
            add = {'CFBundleExecutable': s(app), **REAL_KEYS}
            add = {k: v for k, v in add.items() if f'<key>{k}</key>' not in text}
            if add:
                i = text.rindex('</dict>')
                text = text[:i] + kv(add) + '\n' + text[i:]
            data = text.encode()
        out.append((fn, data))
    with zipfile.ZipFile(path, 'w', zipfile.ZIP_DEFLATED) as z:
        for fn, data in out:
            z.writestr(fn, data)

def base_info(app, extra=None, real=True):
    d = {'CFBundleDisplayName': s(app), 'CFBundleIdentifier': s(f'com.demo.{app.lower()}'),
         'CFBundleShortVersionString': s('1.0.0'), 'CFBundleVersion': s('1'), 'CFBundleExecutable': s(app),
         'MinimumOSVersion': s('16.0')}
    if real: d.update(REAL_KEYS)
    d.update(extra or {})
    return plist(kv(d))

NEW = {
    '16-uiwebview-old-sdk.ipa': ('FAIL UIWebView + iOS 17 SDK', lambda: {
        'Payload/Legacy.app/Info.plist': base_info('Legacy', {'DTPlatformVersion': s('17.5'), 'DTXcode': s('1540')}),
        'Payload/Legacy.app/PrivacyInfo.xcprivacy': manifest(),
        'Payload/Legacy.app/Legacy': 'binary UIWebView loadRequest',
    }),
    '17-undeclared-reason-apis.ipa': ('FAIL ITMS-91053 + 90683', lambda: {
        'Payload/Snapper.app/Info.plist': base_info('Snapper'),
        'Payload/Snapper.app/PrivacyInfo.xcprivacy': manifest(),
        'Payload/Snapper.app/Snapper': 'NSUserDefaults systemUptime AVCaptureDevice CLLocationManager',
    }),
    '18-dev-signed.ipa': ('FAIL development-signed IPA', lambda: {
        'Payload/DevBuild.app/Info.plist': base_info('DevBuild'),
        'Payload/DevBuild.app/PrivacyInfo.xcprivacy': manifest(),
        'Payload/DevBuild.app/DevBuild': 'main',
        'Payload/DevBuild.app/embedded.mobileprovision': b'0\x82CMS' + plist(kv({
            'Name': s('iOS Team Provisioning Profile: com.demo.devbuild'), 'TeamName': s('Demo Team'),
            'TeamIdentifier': f'<array>{s("ABCDE12345")}</array>', 'ExpirationDate': '<date>2027-06-01T00:00:00Z</date>',
            'ProvisionedDevices': f'<array>{s("00008110-000A1B2C3D4E5F60")}</array>',
            'Entitlements': f'<dict><key>get-task-allow</key><true/><key>aps-environment</key>{s("development")}</dict>',
        })).encode() + b'\x00sig',
    }),
    '19-weak-purpose-strings.ipa': ('WARN/FAIL purpose strings, ATS, iPad', lambda: {
        'Payload/Vague.app/Info.plist': base_info('Vague', {
            'NSCameraUsageDescription': s('Camera access'), 'NSLocationWhenInUseUsageDescription': s(''),
            'NSAppTransportSecurity': '<dict><key>NSAllowsArbitraryLoads</key><true/></dict>',
            'UIDeviceFamily': '<array><integer>1</integer><integer>2</integer></array>',
            'UISupportedInterfaceOrientations~ipad': f'<array>{s("UIInterfaceOrientationPortrait")}</array>',
        }).replace('<key>ITSAppUsesNonExemptEncryption</key><false/>\n', ''),
        'Payload/Vague.app/PrivacyInfo.xcprivacy': manifest(),
        'Payload/Vague.app/Vague': 'AVCaptureDevice CLLocationManager',
    }),
    '20-sdk-missing-manifest.ipa': ('FAIL ITMS-91061 listed SDK', lambda: {
        'Payload/Fireapp.app/Info.plist': base_info('Fireapp'),
        'Payload/Fireapp.app/PrivacyInfo.xcprivacy': manifest(['NSPrivacyAccessedAPICategoryUserDefaults']),
        'Payload/Fireapp.app/Fireapp': 'NSUserDefaults',
        'Payload/Fireapp.app/Frameworks/FirebaseCore.framework/FirebaseCore': 'firebase core',
        'Payload/Fireapp.app/Frameworks/FirebaseCore.framework/Info.plist': base_info('FirebaseCore', real=False),
        'Payload/Fireapp.app/Frameworks/Alamofire.framework/Alamofire': 'alamofire',
        'Payload/Fireapp.app/Frameworks/Alamofire.framework/PrivacyInfo.xcprivacy': manifest(),
        'Payload/Fireapp.app/Frameworks/Alamofire.framework/_CodeSignature/CodeResources': plist(''),
    }),
    '21-webview-talktime.ipa': ('FAIL WebView talktime / Razorpay checkout', lambda: {
        'Payload/TalkNow.app/Info.plist': base_info('TalkNow'),
        'Payload/TalkNow.app/PrivacyInfo.xcprivacy': manifest(),
        'Payload/TalkNow.app/TalkNow': b'\xcf\xfa\xed\xfe' + b'\x00WKWebView\x00https://www.omaza.in/talktime\x00'
            b'https://graph.facebook.com/v18.0/me\x00https://api.razorpay.com/v1/checkout/embedded\x00http://www.apple.com/DTDs\x00',
        'Payload/TalkNow.app/main.jsbundle': 'const BASE="www.omaza.in";fetch(BASE+"/api/user");open("https://www.omaza.in/recharge?amt=99");// talktime',
    }),
    '22-hidden-web-payments.ipa': ('FAIL web pay in 10 disguises + review switch', lambda: {
        'Payload/LiveZone.app/Info.plist': base_info('LiveZone', {
            'LSApplicationQueriesSchemes': f'<array>{s("phonepe")}{s("paytmmp")}{s("tez")}{s("instagram")}</array>',
            'NSAppTransportSecurity': f'<dict><key>NSExceptionDomains</key><dict><key>pay.livezone.app</key><dict/></dict></dict>',
        }),
        'Payload/LiveZone.app/PrivacyInfo.xcprivacy': manifest(),
        'Payload/LiveZone.app/LiveZone': b'\xcf\xfa\xed\xfe\x00WKWebView\x00'
            b'https://m.livezone.app/h5/first-recharge?amount=99&coin=500\x00'
            b'/h5/cashier\x00rechargeH5Url\x00TopUpWebViewController\x00onPaySuccess\x00messageHandlers.recharge\x00'
            b'isAudit\x00pay_channel\x00webPaySwitch\x00phonepe://pay\x00CashfreePG\x00applinks:livezone.app\x00'
            + '充值'.encode() + b'\x00'
            + __import__('base64').b64encode(b'https://pay.zenly.live/wallet') + b'\x00',
        'Payload/LiveZone.app/main.jsbundle': 'const u="pupot/piv.xz//:sptth".split("").reverse().join("");const t="https%3A%2F%2Fshop.livezone.app%2Fbuy%3Fsku%3Dcoins_500";',
    }),
    '23-sdk-noise-clean.ipa': ('PASS common SDK payment plumbing (no false alarm)', lambda: {
        'Payload/Plain.app/Info.plist': base_info('Plain'),
        'Payload/Plain.app/PrivacyInfo.xcprivacy': manifest(),
        'Payload/Plain.app/Plain': b'\xcf\xfa\xed\xfe\x00SKPaymentQueue\x00paymentQueue:updatedTransactions:\x00SKProductsRequest\x00StoreKit\x00'
            b'https://graph.facebook.com/v18.0/payments\x00https://app.adjust.com/purchase\x00'
            b'/Users/runner/work/Pods/FBSDKCoreKit/FBSDKPaymentObserver.m\x00FBSDKPaymentProductRequestor\x00'
            b'PKPaymentAuthorizationViewController\x00https://firebase.google.com/docs\x00SKStoreReviewController\x00requestReview\x00isReviewPromptShown\x00',
    }),
    '24-everything-risky.ipa': ('FAIL every content rule (talktime/live app)', lambda: {
        'Payload/HotLive.app/Info.plist': base_info('HotLive').replace('<key>AppPrivacyPolicyURL</key><string>https://demo-apps.dev/privacy</string>\n', ''),
        'Payload/HotLive.app/PrivacyInfo.xcprivacy': manifest(),
        'Payload/HotLive.app/HotLive': b'\xcf\xfa\xed\xfe\x00GIDSignIn\x00ASIdentifierManager\x00advertisingIdentifier\x00AppsFlyerLib\x00JPEngine\x00'
            b'https://ipinfo.io/json\x00America/Los_Angeles\x00itms-services://?action=download-manifest&url=https://x.io/a.plist\x00'
            b'http://api.hotlive.in/v1/login\x00https://api-staging.hotlive.in/v1\x00subscriptionPeriod\x00SKPaymentQueue\x00',
        'Payload/HotLive.app/en.lproj/Localizable.strings': ('﻿' + '\n'.join([
            '"a" = "Random video chat with strangers - 1v1 video call with hot girls";',
            '"b" = "Spin the wheel and win the jackpot! Lucky gift box";',
            '"c" = "Withdraw to bank instantly. Earn real money every day";',
            '"d" = "Rate us 5 stars and get 100 free coins";',
            '"e" = "Recharge on our website and save 20%";',
            '"f" = "Also available on Google Play";',
            '"g" = "Beta version - more features coming soon";',
            '"h" = "Lorem ipsum dolor sit amet";',
            '"i" = "Play Teen Patti and Rummy for real money";',
            '"j" = "Instant loan approval, check your CIBIL";',
            '"k" = "Verify with Aadhaar and PAN card";',
        ])).encode('utf-16-le'),
    }),
    '25-server-decoy-config.ipa': ('FAIL decoy switch + payment-route config + other app names', lambda: {
        'Payload/Kavo.app/Info.plist': base_info('Kavo', {'NSCameraUsageDescription': s('Allow Pixo to take your profile photo for your account.')}),
        'Payload/Kavo.app/PrivacyInfo.xcprivacy': manifest(),
        'Payload/Kavo.app/Kavo': b'\xcf\xfa\xed\xfe\x00WKWebView\x00' + b'\x00'.join(x.encode() for x in [
            '_showFullApp', '_reviewMode', '_usePhonePe', '_useCashfree', 'payment_gateway', '_webviewBaseUrl', '_checkoutWebViewEnabled',
            '_rupeeToCoin', '_coinBalance', '_vipPlan', '_minWithdrawAmount', '_betAmount', '_spinWheel', '_randomVideoCall', '_chatUnlockPrice',
            '_isIdfaReadingEnabled', '_isSkanAttributionEnabled', 'SKStoreReviewController', 'requestReview']) + b'\x00',
        'Payload/Kavo.app/MemoNotes-privacy-policy.html': '<html><head><title>MemoNotes Privacy Policy</title></head><body>Privacy</body></html>',
    }),
    '26-obfuscated-build.ipa': ('WARN obfuscated: look-alike names + string-decrypt stub', lambda: {
        'Payload/Nimo.app/Info.plist': base_info('Nimo'),
        'Payload/Nimo.app/PrivacyInfo.xcprivacy': manifest(),
        'Payload/Nimo.app/Nimo': macho_header() + b'\x00WKWebView\x00datadiv_decode0\x00datadiv_decode1\x00' + b'\x00'.join(
            (''.join('lI'[(i >> k) & 1] for k in range(10)) + str(i % 7)).encode() for i in range(40)) + b'\x00' + b'\x00'.join(
            (''.join('O0'[(i >> k) & 1] for k in range(9))).encode() for i in range(30)) + b'\x00',
    }),
    '27-fairplay-encrypted.ipa': ('FAIL App Store download (FairPlay-encrypted)', lambda: {
        'Payload/Store.app/Info.plist': base_info('Store'),
        'Payload/Store.app/PrivacyInfo.xcprivacy': manifest(),
        'Payload/Store.app/Store': macho_header(encrypted=True) + bytes((i * 131 + 17) % 256 for i in range(4096)),
    }),
    # Built from real compiler output (sources in scripts/assets): hermesc bytecode v98 and an Xcode arm64 binary
    '28-react-native-hermes.ipa': ('FAIL Hermes bundle: config keys, web checkout, stranger chat', lambda: {
        'Payload/RNLive.app/Info.plist': base_info('RNLive'),
        'Payload/RNLive.app/PrivacyInfo.xcprivacy': manifest(),
        'Payload/RNLive.app/RNLive': macho_header(),
        'Payload/RNLive.app/main.jsbundle': asset('rn-main.jsbundle'),
    }),
    '29-real-ios-binary.ipa': ('FAIL real arm64 imports: UIWebView, camera w/o string, undeclared APIs', lambda: {
        'Payload/PayKit.app/Info.plist': base_info('PayKit'),
        'Payload/PayKit.app/PrivacyInfo.xcprivacy': manifest(['NSPrivacyAccessedAPICategoryUserDefaults']),
        'Payload/PayKit.app/PayKit': asset('PayKit-arm64'),
    }),
    '30-real-binary-signed.ipa': ('FAIL signed entitlements, fake bg modes, FLEX, secrets, age, old SDK', lambda: {
        'Payload/PayKit2.app/Info.plist': base_info('PayKit2', {
            'CFBundleIdentifier': s('com.demo.paykit2'),
            'CFBundleExecutable': s('PayKit2'),
            'UIBackgroundModes': f'<array>{s("voip")}{s("audio")}{s("location")}</array>',
            'NSCameraUsageDescription': s('Take a profile photo and verify your face during video calls.'),
        }),
        'Payload/PayKit2.app/PrivacyInfo.xcprivacy': manifest(['NSPrivacyAccessedAPICategoryUserDefaults', 'NSPrivacyAccessedAPICategorySystemBootTime', 'NSPrivacyAccessedAPICategoryDiskSpace']),
        'Payload/PayKit2.app/PayKit2': asset('PayKit2-arm64-signed'),
        'Payload/PayKit2.app/embedded.mobileprovision': b'0\x82CMS' + plist(kv({
            'Name': s('PayKit2 App Store'), 'TeamName': s('Demo Team'),
            'TeamIdentifier': f'<array>{s("ABCDE12345")}</array>', 'ExpirationDate': '<date>2027-06-01T00:00:00Z</date>',
            'Entitlements': f'<dict><key>application-identifier</key>{s("ABCDE12345.com.demo.paykit2")}<key>com.apple.developer.team-identifier</key>{s("ABCDE12345")}<key>aps-environment</key>{s("development")}<key>get-task-allow</key><false/></dict>',
        })).encode() + b'\x00sig',
        'Payload/PayKit2.app/Frameworks/Alamofire.framework/Alamofire': macho_header(),
        'Payload/PayKit2.app/Frameworks/Alamofire.framework/Info.plist': plist(kv({'CFBundleShortVersionString': s('5.8.1'), 'CFBundleExecutable': s('Alamofire')})),
        'Payload/PayKit2.app/Frameworks/Alamofire.framework/_CodeSignature/CodeResources': plist(''),
        'Payload/PayKit2.app/Frameworks/ZegoExpressEngine.framework/ZegoExpressEngine': macho_header(),
        'Payload/PayKit2.app/Frameworks/ZegoExpressEngine.framework/Info.plist': plist(kv({'CFBundleShortVersionString': s('3.20.0')})),
    }),
    '31-hidden-screens-remote-js.ipa': ('FAIL screens never opened / opened by name + downloaded JS', lambda: {
        'Payload/ReachTest.app/Info.plist': base_info('ReachTest', {
            'CFBundleIdentifier': s('com.demo.reachtest'),
            'CFBundleExecutable': s('ReachTest'),
        }),
        'Payload/ReachTest.app/PrivacyInfo.xcprivacy': manifest(),
        'Payload/ReachTest.app/ReachTest': asset('ReachTest-arm64'),
    }),
}

def asset(name):
    return open(os.path.join(os.path.dirname(__file__), 'assets', name), 'rb').read()

if __name__ == '__main__':
    for f in sorted(os.listdir(DIR)):
        if re.match(r'(0\d|1[0-4])-.*\.ipa$', f):
            patch_existing(f)
    for name, (_, build) in NEW.items():
        write_ipa(name, build())
    idx_path = os.path.join(DIR, 'index.json')
    idx = json.load(open(idx_path))
    known = {x['file'] for x in idx['fixtures']}
    for name, (note, _) in NEW.items():
        if name not in known:
            idx['fixtures'].append({'file': name, 'note': note, 'size': 0, 'url': f'/fixtures/{name}'})
    for x in idx['fixtures']:
        x['size'] = os.path.getsize(os.path.join(DIR, x['file']))
    idx['count'] = len(idx['fixtures'])
    json.dump(idx, open(idx_path, 'w'), indent=2)
    print('fixtures:', idx['count'])
