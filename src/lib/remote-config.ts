import { randomBytes } from 'node:crypto';
import type { BinaryFindings } from './types';

/**
 * Opt-in, own apps only: fetch the live Firebase Remote Config the app itself would receive,
 * using the client config shipped in GoogleService-Info.plist — the same two calls the Firebase SDK
 * makes on launch (create installation → fetch). Fetched twice with one installation id, once with
 * a US reviewer's locale / time zone and once as a user in India, so region-dependent values show up.
 */

type FirebaseClient = { apiKey: string; appId: string; projectId: string; senderId: string; bundleId: string };

/** Firebase installation id: 22 chars base64url, first 4 bits 0111. */
function newFid(): string {
  const b = randomBytes(17);
  b[0] = 0b01110000 | (b[0]! & 0x0f);
  return b.toString('base64url').slice(0, 22);
}

async function json(res: Response): Promise<Record<string, unknown>> {
  const text = await res.text();
  try {
    return JSON.parse(text) as Record<string, unknown>;
  } catch {
    return { raw: text.slice(0, 200) };
  }
}

async function fetchOnce(c: FirebaseClient, fid: string, token: string, locale: { country: string; language: string; tz: string }) {
  const res = await fetch(`https://firebaseremoteconfig.googleapis.com/v1/projects/${c.senderId || c.projectId}/namespaces/firebase:fetch?key=${encodeURIComponent(c.apiKey)}`, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      'X-Ios-Bundle-Identifier': c.bundleId,
      'X-Goog-Firebase-Installations-Auth': token,
    },
    body: JSON.stringify({
      appInstanceId: fid,
      appInstanceIdToken: token,
      appId: c.appId,
      countryCode: locale.country,
      languageCode: locale.language,
      platformVersion: '18.0',
      timeZone: locale.tz,
      packageName: c.bundleId,
      sdkVersion: '11.0.0',
      analyticsUserProperties: {},
    }),
    signal: AbortSignal.timeout(8000),
  });
  const body = await json(res);
  if (!res.ok) throw new Error(`fetch ${res.status}: ${JSON.stringify((body.error as { message?: string })?.message ?? body).slice(0, 160)}`);
  return { state: String(body.state ?? ''), entries: (body.entries ?? {}) as Record<string, string> };
}

export async function fetchRemoteConfig(c: FirebaseClient): Promise<NonNullable<BinaryFindings['remoteConfig']>> {
  const base = { project: c.projectId || c.senderId, fetchedAt: new Date().toISOString(), differs: [] as string[] };
  if (!c.apiKey || !c.appId || !(c.projectId || c.senderId)) return { ...base, error: 'GoogleService-Info.plist is missing API_KEY / GOOGLE_APP_ID / PROJECT_ID' };
  try {
    const fid = newFid();
    const inst = await fetch(`https://firebaseinstallations.googleapis.com/v1/projects/${c.projectId || c.senderId}/installations`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-goog-api-key': c.apiKey, 'X-Ios-Bundle-Identifier': c.bundleId },
      body: JSON.stringify({ fid, appId: c.appId, authVersion: 'FIS_v2', sdkVersion: 'i:11.0.0' }),
      signal: AbortSignal.timeout(8000),
    });
    const ib = await json(inst);
    if (!inst.ok) throw new Error(`installations ${inst.status}: ${JSON.stringify((ib.error as { message?: string })?.message ?? ib).slice(0, 160)}`);
    const token = (ib.authToken as { token?: string })?.token;
    const id = String(ib.fid ?? fid);
    if (!token) throw new Error('installations returned no auth token');
    const us = await fetchOnce(c, id, token, { country: 'US', language: 'en-US', tz: 'America/Los_Angeles' });
    const ind = await fetchOnce(c, id, token, { country: 'IN', language: 'en-IN', tz: 'Asia/Kolkata' });
    const keys = new Set([...Object.keys(us.entries), ...Object.keys(ind.entries)]);
    const differs = [...keys].filter((k) => us.entries[k] !== ind.entries[k]);
    return { ...base, state: ind.state || us.state, us: us.entries, in: ind.entries, differs };
  } catch (e) {
    return { ...base, error: e instanceof Error ? e.message : String(e) };
  }
}
