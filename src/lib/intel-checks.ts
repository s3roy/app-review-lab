import type { BinaryFindings, CheckResult, SubmissionMeta } from './types';

const list = (xs: string[], n = 6) => xs.slice(0, n).join(', ') + (xs.length > n ? ` +${xs.length - n} more` : '');
const UPI_SCHEME = /^(upi|phonepe|paytmmp|paytm|tez|gpay|bhim|credpay|cred|mobikwik|freecharge|amazonpay|ppe|navipay|supermoney|phonepeupi)$/i;

/** Checks built on build-intel.ts: reviewer gating, payment apps, endpoints, assets, UI text, extensions, diff. */
export function intelChecks(b: BinaryFindings, meta?: SubmissionMeta): CheckResult[] {
  const out: CheckResult[] = [];
  const digitalGoods =
    (b.configFlags ?? []).some((x) => ['currency', 'unlock', 'cash-out'].includes(x.category)) ||
    (b.paymentFlowWords?.length ?? 0) > 0 ||
    (b.uiScripts ?? []).some((s) => s.payWords.length > 0);

  // —— 2.3.1 Reviewer / region gating ——
  {
    const gates = b.reviewGates ?? [];
    const region = (b.configFlags ?? []).filter((x) => x.category === 'region' || x.category === 'decoy');
    const strong = gates.filter((g) => g.strength === 'strong');
    const medium = gates.filter((g) => g.strength === 'medium');
    const decisive = strong.some((g) => g.kind === 'apple-ip' || g.kind === 'field' || g.kind === 'testflight') || (strong.length > 0 && region.length > 0);
    out.push({
      id: '2.3.1-reviewer',
      section: 'performance',
      guideline: '2.3.1 Hidden features · reviewer detection',
      title: 'Shows reviewers the same app as users',
      status: decisive ? 'fail' : strong.length || medium.length ? 'warn' : gates.length ? 'info' : 'pass',
      detail: gates.length
        ? `${gates
            .slice(0, 10)
            .map((g) => `${g.value} — ${g.why} (${g.files.slice(0, 2).join(', ')})`)
            .join(' · ')}.${region.length ? ` Together with server switches ${list(region.map((x) => x.name), 5)}.` : ''} Apple reviews from the US on Apple networks; code that checks country, IP, time zone, VPN or TestFlight to show a different app is a 2.3.1 rejection and can terminate the account (5.6).`
        : 'No IP-geolocation services, Apple IP ranges, hard-coded region time zones, VPN / TestFlight / reviewer fields found in the app\'s own code.',
      automatable: 'partial',
    });
  }

  // —— 3.1.1 External payment apps (UPI / wallets) ——
  {
    const queried = (b.info?.queriesSchemes ?? []).filter((s) => UPI_SCHEME.test(s));
    const links = (b.paymentSignals ?? []).filter((x) => x.kind === 'scheme').map((x) => `${x.value} (${x.files[0] ?? '?'})`);
    const logos = b.assetNames?.paymentAppLogos ?? [];
    const serverLists = (b.paymentSignals ?? []).filter((x) => x.kind === 'config-key' && /apps?\b|methods?\b|options?\b/i.test(x.value) && x.why.includes('payment app')).map((x) => x.value);
    const uiOptions = (b.paymentSignals ?? []).filter((x) => x.why === 'payment app offered as an option in the UI').map((x) => `${x.value} (${x.files[0] ?? '?'})`);
    const codeIds = [...new Set((b.paymentSignals ?? []).filter((x) => x.why === 'payment app id in the code (UPI / wallet app list)').map((x) => x.value))];
    // A payment web page inside the app, plus a WebView delegate that hands its non-web links to iOS
    const payWeb = (b.paymentSignals ?? []).filter((x) => x.strength === 'strong' && (x.kind === 'bridge' || (x.kind === 'screen' && /web/i.test(x.why)) || (x.kind === 'config-key' && /payment page/.test(x.why)))).map((x) => x.value);
    const handoff = b.webLinkHandoff && payWeb.length ? b.webLinkHandoff : undefined;
    const callback = (b.info?.urlSchemes ?? []).filter((s) => /rzp|razorpay|phonepe|paytm|cashfree|easebuzz|payu|juspay|upi|pay/i.test(s));
    const any = queried.length + links.length + logos.length + serverLists.length + callback.length + uiOptions.length + codeIds.length + (handoff ? 1 : 0);
    out.push({
      id: '3.1.1-payment-apps',
      section: 'business',
      guideline: '3.1.1 In-App Purchase · UPI / wallet apps',
      title: 'No hand-off to UPI / wallet payment apps for digital goods',
      status: !any ? 'pass' : (queried.length || links.length || callback.length || handoff) && digitalGoods ? 'fail' : 'warn',
      detail: any
        ? [
            queried.length ? `Declares it opens: ${queried.map((s) => `${s}://`).join(', ')} (LSApplicationQueriesSchemes).` : '',
            links.length ? `Payment-app links in code: ${list(links, 5)}.` : '',
            callback.length ? `Payment callback URL scheme(s): ${callback.join(', ')} (CFBundleURLTypes).` : '',
            logos.length ? `Payment-app logos in the asset catalogue: ${list(logos, 6)}.` : '',
            uiOptions.length ? `Payment apps offered in the app's screens: ${list(uiOptions, 5)}.` : '',
            handoff
              ? `The payment web page can open UPI / wallet apps: the app loads a payment page (${list([...new Set(payWeb)], 4)}) and its WebView delegate can pass links it does not load (upi://, phonepe://, paytmmp://, tez://) to iOS (${handoff.evidence.join(', ')}). The payment-app links come from the web page, so none are written in the app.`
              : '',
            codeIds.length ? `Payment-app ids in the app's code (a "pay with" list): ${list(codeIds, 8)}.` : '',
            serverLists.length ? `Server-sent payment-app lists: ${list(serverLists, 5)}.` : '',
            digitalGoods
              ? 'The app also sells talktime / coins / unlocks — paying for those through UPI or wallets instead of In-App Purchase is a 3.1.1 rejection.'
              : 'Fine for physical goods / services; digital content must use In-App Purchase.',
          ]
            .filter(Boolean)
            .join(' ')
        : 'No UPI / wallet app schemes, payment callback schemes, payment-app logos, on-screen payment-app options or server payment-app lists found.',
      automatable: 'partial',
    });
  }

  // —— Backend endpoint map ——
  {
    const eps = b.endpoints ?? [];
    if (eps.length) {
      const byTag = new Map<string, string[]>();
      for (const e of eps) for (const t of e.tags) (byTag.get(t) ?? byTag.set(t, []).get(t)!).push(e.path);
      const risky = ['games', 'cash-out', 'review / region'].filter((t) => byTag.has(t));
      out.push({
        id: 'api-endpoints',
        section: 'performance',
        guideline: '2.3.1 / 3.1.1 Backend features',
        title: 'Backend endpoints match the reviewed app',
        status: risky.length || (byTag.has('payment') && digitalGoods && !meta?.hasIap) ? 'warn' : 'info',
        detail: `${eps.length} API path(s) in the app's own code. ${byTag.size ? [...byTag].map(([t, ps]) => `${t}: ${list(ps, 5)}`).join(' · ') : list(eps.map((e) => e.path), 8)}.${risky.length ? ` Features behind ${risky.join(', ')} endpoints must be visible to App Review and allowed (5.3 real-money gaming needs licences; cash-out needs 3.1.1 compliance).` : ''}`,
        automatable: 'partial',
      });
    }
  }

  // —— Asset catalogue ——
  {
    const a = b.assetNames;
    if (a && a.total) {
      const brands = a.otherBrands;
      const problems: string[] = [];
      if (brands.length) problems.push(`branding of other apps: ${brands.map((x) => `${x.brand} (${x.files.join(', ')})`).join(' · ')}`);
      if (a.gamblingArt.length) problems.push(`gambling art: ${list(a.gamblingArt, 6)}`);
      if (a.topUpArt.length) problems.push(`top-up / currency art: ${list(a.topUpArt, 6)}`);
      if (a.randomNames >= 30 || (a.randomNames >= 10 && a.randomNames / a.total > 0.3)) problems.push(`${a.randomNames} of ${a.total} asset names are random strings (renamed to hide what they show)`);
      out.push({
        id: 'assets',
        section: 'design',
        guideline: '2.3.7 / 4.3 / 5.3 Bundled assets',
        title: 'Bundled images belong to this app and its reviewed features',
        status: brands.length || a.gamblingArt.length ? 'warn' : problems.length ? 'info' : 'pass',
        detail: `${a.total} asset / resource names read (Assets.car + bundled files).${problems.length ? ` ${problems.join('; ')}.` : ' Nothing unusual.'}${
          brands.length ? ' Another app\'s logo or splash in the bundle points to reused code (4.3) and wrong metadata (2.3.7).' : ''
        }`,
        automatable: 'partial',
      });
    }
  }

  // —— On-screen text in Indian / other scripts ——
  {
    const sc = b.uiScripts ?? [];
    if (sc.length) {
      const pay = sc.flatMap((s) => s.payWords);
      const loc = b.localizations ?? [];
      out.push({
        id: 'ui-text-scripts',
        section: 'design',
        guideline: '2.3 Accurate metadata · 3.1.1',
        title: 'On-screen languages are declared and reviewed',
        status: pay.length ? 'warn' : 'info',
        detail: `UI text in ${sc.map((s) => `${s.script}: "${s.samples.slice(0, 3).join('", "')}"`).join(' · ')}.${
          pay.length ? ` Payment wording: ${[...new Set(pay)].join(', ')} — the reviewer (English, US) will not see these screens unless told; describe them in review notes and sell digital items through IAP.` : ''
        }${loc.length ? ` Localizations shipped: ${loc.join(', ')}.` : ' The text is hard-coded (no .lproj localizations) — list these languages on the App Store page.'}`,
        automatable: 'partial',
      });
    }
  }

  // —— App extensions ——
  {
    const ex = b.extensions ?? [];
    if (ex.length) {
      const bad = ex.filter((x) => x.problems.length);
      out.push({
        id: 'extensions',
        section: 'performance',
        guideline: 'ITMS-90355 / 90473 · App extensions',
        title: 'App extensions are consistent with the app',
        status: bad.some((x) => x.problems.some((p) => /ITMS-90355/.test(p))) ? 'fail' : bad.length ? 'warn' : 'pass',
        detail: ex
          .map((x) => `${x.name}: ${x.label}${x.bundleId ? ` (${x.bundleId})` : ''}${x.entitlements.length ? `, entitlements ${list(x.entitlements, 4)}` : ''}${x.problems.length ? ` — ${x.problems.join('; ')}` : ''}`)
          .join(' · '),
        automatable: 'full',
      });
    }
  }

  // —— Screens nothing opens / opened only by name ——
  {
    const r = b.reachability;
    if (r && r.screens.length) {
      const PAYISH = /(Recharge|TopUp|Topup|Talktime|TalkTime|Wallet|Coin|Diamond|Bean|Cashier|Checkout|WebPay|H5|Payment|Withdraw|Payout|Vip|VIP|Store|Shop|Game|Bet|Spin|Lucky|Live|Stream|Random|Match|Call)/;
      const byName = r.screens.filter((x) => x.reach === 'by-name');
      const none = r.screens.filter((x) => x.reach === 'unreferenced');
      const story = r.screens.filter((x) => x.reach === 'storyboard');
      const hiddenPay = [...byName, ...none].filter((x) => PAYISH.test(x.name));
      const gated = (b.configFlags ?? []).some((x) => x.category === 'decoy');
      out.push({
        id: '2.3.1-hidden-screens',
        section: 'performance',
        guideline: '2.3.1 Hidden features · unreachable screens',
        title: 'Every screen is reachable in the reviewed app',
        status: hiddenPay.length && (byName.length || gated) ? 'fail' : hiddenPay.length || byName.length ? 'warn' : none.length ? 'info' : 'pass',
        detail: `${r.screens.length} screens checked in the arm64 code: ${r.screens.filter((x) => x.reach === 'code').length} opened by code, ${story.length} only by storyboard / nib, ${byName.length} only by name, ${none.length} opened by nothing.${
          byName.length ? ` Created from a string: ${list(byName.map((x) => `${x.name} ("${x.byName}")`), 6)}${r.nsClassFromString ? ' — the app imports NSClassFromString' : ''}. A class name that arrives from the server opens screens the reviewer never sees.` : ''
        }${none.length ? ` Never opened: ${list(none.map((x) => x.name), 8)} — dead code, or reached only by name / server switch.` : ''}${
          hiddenPay.length ? ` Payment / live / game screens among them: ${list(hiddenPay.map((x) => x.name), 6)}.` : ''
        }${r.storyboardById ? ' Storyboard screens can also be opened by identifier string (instantiateViewControllerWithIdentifier:).' : ''} (${r.unreferencedTypes} of ${r.types} app types have no reference; namespaces and static helpers are normal there.)`,
        automatable: 'partial',
      });
    }
  }

  // —— Downloaded / interpreted code (2.5.2) ——
  {
    const rc = b.remoteCode ?? [];
    if (b.preciseImports) {
      out.push({
        id: '2.5.2-remote-code',
        section: 'performance',
        guideline: '2.5.2 Software requirements · downloaded code',
        title: 'No code downloaded or patched after review',
        status: rc.some((x) => x.severity === 'fail') ? 'fail' : rc.some((x) => x.severity === 'warn') ? 'warn' : rc.length ? 'info' : 'pass',
        detail: rc.length
          ? `${rc.map((x) => `${x.name} (${x.evidence}) — ${x.why}`).join(' · ')}.`
          : 'No hot-patch engines (JSPatch, Rollout, OCRunner, MangoFix, Wax), JavaScriptCore evaluateScript in app code, OTA bundle updaters, remote .jsbundle URLs or runtime framework loading found.',
        automatable: 'partial',
      });
    }
  }

  // —— Since last upload ——
  {
    const d = b.sinceLast;
    if (d) {
      const parts = [
        ...d.notes,
        ...Object.entries(d.added).map(([k, v]) => `+ ${k}: ${list(v, 6)}`),
        ...Object.entries(d.removed).map(([k, v]) => `− ${k}: ${list(v, 6)}`),
      ];
      const hidSwitches = (d.removed['server switches (payment / decoy / currency…)'] ?? []).length > 0 && (b.renamedClasses || (b.obfuscation?.verdict ?? 'none') !== 'none');
      out.push({
        id: 'since-last',
        section: 'performance',
        guideline: 'Changes since the previous upload',
        title: 'What changed since the last upload',
        status: hidSwitches ? 'warn' : 'info',
        detail: `Compared with the upload of ${d.createdAt.slice(0, 16).replace('T', ' ')}: ${parts.length ? parts.join(' · ') : 'no differences in the recorded data'}.${
          hidSwitches ? ' Server switches disappeared while the code got renamed / obfuscated — review sees through renaming; the behaviour must have really been removed.' : ''
        }`,
        automatable: 'full',
      });
    }
  }

  return out;
}
