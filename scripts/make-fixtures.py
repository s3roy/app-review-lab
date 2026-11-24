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
}

def plist(body: str) -> str:
    return f'{HDR}<dict>\n{body}\n</dict></plist>\n'

def kv(d: dict) -> str:
    return '\n'.join(f'<key>{k}</key>{v}' for k, v in d.items())

def s(v): return f'<string>{v}</string>'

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
}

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
