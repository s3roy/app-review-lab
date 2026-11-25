/**
 * Hard-coded credentials, including vendor formats used by live-streaming / payment apps
 * (Zego appSign, Tencent TRTC SecretKey, LiveKit, Agora, Razorpay) and common cloud keys.
 * Values are MASKED before they leave the scanner — reports are shareable.
 */

export type SecretFinding = { kind: string; sample: string; severity: 'strong' | 'medium'; why: string; files: string[] };

type Pattern = { kind: string; re: RegExp; severity: 'strong' | 'medium'; why: string; group?: number; needles: string[] };

const P: Pattern[] = [
  { kind: 'AWS access key', re: /\b(AKIA|ASIA)[0-9A-Z]{16}\b/g, severity: 'strong', why: 'AWS credential — full account access if the secret is also present', needles: ['akia', 'asia'] },
  { kind: 'Stripe secret key', re: /\b(sk|rk)_live_[0-9a-zA-Z]{20,}\b/g, severity: 'strong', why: 'live Stripe secret key — can move money', needles: ['_live_'] },
  { kind: 'Stripe test key', re: /\bsk_test_[0-9a-zA-Z]{20,}\b/g, severity: 'medium', why: 'Stripe test secret key', needles: ['sk_test_'] },
  { kind: 'Razorpay secret', re: /(?:key_?secret|razorpay_?secret)["'\s:=]{1,8}["']?([A-Za-z0-9]{20,32})/gi, group: 1, severity: 'strong', why: 'Razorpay key_secret — server-side only', needles: ['secret'] },
  { kind: 'Razorpay live key id', re: /\brzp_live_[A-Za-z0-9]{14}\b/g, severity: 'medium', why: 'Razorpay live key id (public, but shows a non-IAP payment route)', needles: ['rzp_live_'] },
  { kind: 'FCM server key', re: /\bAAAA[A-Za-z0-9_-]{7}:APA91b[A-Za-z0-9_-]{100,}/g, severity: 'strong', why: 'Firebase Cloud Messaging server key — anyone can push to all users', needles: [':apa91b'] },
  { kind: 'Private key', re: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----/g, severity: 'strong', why: 'private key in the bundle', needles: ['private key-----'] },
  { kind: 'Google service account', re: /[a-z0-9-]+@[a-z0-9-]+\.iam\.gserviceaccount\.com/g, severity: 'strong', why: 'service-account identity (usually shipped with its private key)', needles: ['gserviceaccount'] },
  { kind: 'Supabase service_role key', re: /eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]*c2VydmljZV9yb2xl[A-Za-z0-9_-]*\.[A-Za-z0-9_-]{10,}/g, severity: 'strong', why: 'Supabase service_role JWT — bypasses row-level security', needles: ['c2vydmljzv9yb2xl'] },
  { kind: 'Tencent TRTC test UserSig generator', re: /\bGenerateTestUserSig\b|\bSDKSECRETKEY\b|\bSECRETKEY\b/g, severity: 'strong', why: 'Tencent demo helper that embeds the TRTC SecretKey in the app — anyone can sign in as any user', needles: ['generatetestusersig', 'secretkey'] },
  { kind: 'Zego / TRTC / Agora secret', re: /(?:app_?sign|appSign|server_?secret|secret_?key|secretKey|app_?certificate|appCertificate|primary_?certificate)["'\s:=]{1,8}["']?([0-9a-fA-F]{32,64})\b/g, group: 1, severity: 'strong', why: 'RTC signing secret (Zego appSign / TRTC SecretKey / Agora certificate) — lets anyone mint call tokens on your bill', needles: ['sign', 'secret', 'certificate'] },
  { kind: 'LiveKit API secret', re: /(?:LIVEKIT_API_SECRET|livekit_?api_?secret|apiSecret)["'\s:=]{1,8}["']?([A-Za-z0-9]{32,64})/g, group: 1, severity: 'strong', why: 'LiveKit API secret — can mint room tokens', needles: ['secret'] },
  { kind: 'Slack token', re: /\bxox[abprs]-[0-9A-Za-z-]{10,}/g, severity: 'strong', why: 'Slack token', needles: ['xox'] },
  { kind: 'GitHub token', re: /\b(ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{60,})/g, severity: 'strong', why: 'GitHub token', needles: ['ghp_', 'github_pat_'] },
  { kind: 'OpenAI / Anthropic key', re: /\b(sk-proj-[A-Za-z0-9_-]{20,}|sk-ant-[A-Za-z0-9_-]{20,})/g, severity: 'strong', why: 'LLM API key — billable', needles: ['sk-proj-', 'sk-ant-'] },
  { kind: 'SendGrid key', re: /\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b/g, severity: 'strong', why: 'SendGrid key — can send email as you', needles: ['sg.'] },
  { kind: 'Twilio key', re: /\bSK[0-9a-f]{32}\b/g, severity: 'medium', why: 'Twilio API key sid', needles: ['sk'] },
  { kind: 'Mapbox secret token', re: /\bsk\.eyJ[A-Za-z0-9_-]{20,}/g, severity: 'strong', why: 'Mapbox secret token', needles: ['sk.eyj'] },
  { kind: 'JWT', re: /\beyJ[A-Za-z0-9_-]{15,}\.eyJ[A-Za-z0-9_-]{15,}\.[A-Za-z0-9_-]{20,}/g, severity: 'medium', why: 'hard-coded JWT (session / API token)', needles: ['eyj'] },
  { kind: 'Generic secret assignment', re: /(?:client_?secret|api_?secret|app_?secret|access_?secret|private_?key|secret)["']?\s*[:=]\s*["']([A-Za-z0-9+/_-]{24,})["']/gi, group: 1, severity: 'medium', why: 'value assigned to a "secret" key', needles: ['secret', 'private'] },
];

/** 64-hex values with no label — Zego appSign / TRTC SecretKey shape; only meaningful when those SDKs ship. */
const HEX64 = /(?:^|\n)([0-9a-f]{64})(?=\n|$)/g;

export function mask(v: string): string {
  if (v.length <= 12) return `${v.slice(0, 3)}…`;
  return `${v.slice(0, 6)}…${v.slice(-4)} (${v.length} chars)`;
}

export class SecretScanner {
  found = new Map<string, SecretFinding>();

  scan(text: string, lower: string, where: string, rtcSdkPresent: boolean) {
    const appLevel = !/\.(framework|bundle)\//.test(where);
    for (const p of P) {
      // SDKs ship sample / doc strings: medium patterns and Tencent's demo helper only count in the app's own code
      if (!appLevel && (p.severity === 'medium' || p.kind.startsWith('Tencent'))) continue;
      if (!p.needles.some((n) => lower.includes(n))) continue;
      p.re.lastIndex = 0;
      let m: RegExpExecArray | null;
      let n = 0;
      while ((m = p.re.exec(text)) && n++ < 20) {
        const v = p.group ? m[p.group] : m[0];
        if (!v || looksPlaceholder(v)) continue;
        this.add(p.kind, v, p.severity, p.why, where);
      }
    }
    // Unlabelled 64-hex strings in the app's own code next to an RTC SDK
    if (rtcSdkPresent && !/\.(framework|bundle)\//.test(where)) {
      HEX64.lastIndex = 0;
      let m: RegExpExecArray | null;
      let n = 0;
      while ((m = HEX64.exec(text)) && n++ < 10) {
        if (!looksPlaceholder(m[1]!)) this.add('Possible RTC signing secret (64-hex)', m[1]!, 'medium', 'unlabelled 64-hex value in app code — the shape of a Zego appSign / TRTC SecretKey', where);
      }
    }
  }

  private add(kind: string, value: string, severity: 'strong' | 'medium', why: string, where: string) {
    const key = `${kind}|${value}`;
    let f = this.found.get(key);
    if (!f) {
      if (this.found.size >= 60) return;
      // Class / constant names (not secret values) are shown as-is
      const sample = kind.startsWith('Tencent') ? value : mask(value);
      this.found.set(key, (f = { kind, sample, severity, why, files: [] }));
    }
    if (f.files.length < 4 && !f.files.includes(where)) f.files.push(where);
  }

  result(): SecretFinding[] {
    return [...this.found.values()].sort((a, b) => Number(a.severity === 'medium') - Number(b.severity === 'medium'));
  }
}

function looksPlaceholder(v: string): boolean {
  return /^(.)\1+$/.test(v) || /^(0123456789abcdef)+$/i.test(v) || /x{6,}|your_?|example|placeholder|changeme|dummy|sample/i.test(v) || /^0+$/.test(v);
}
