import { firebaseConfigOf } from './parse-ipa';
import { fetchRemoteConfig } from './remote-config';
import { findSimilar, fingerprintOf, saveFingerprint } from './similarity';
import type { BinaryFindings, SubmissionMeta } from './types';

/** Server-side extras that need the network / other reports: look-alike apps and (opt-in) live Remote Config. */
export async function enrichBeforeChecks(meta: SubmissionMeta, binary: BinaryFindings | null, selfId?: string): Promise<void> {
  if (!binary) return;
  try {
    binary.similarApps = await findSimilar(fingerprintOf(meta, binary, selfId ?? 'pending', new Date().toISOString()), selfId);
  } catch (e) {
    console.error('similarity failed', e);
  }
  if (meta.fetchRemoteConfig) {
    const fb = firebaseConfigOf(binary);
    binary.remoteConfig = fb
      ? await fetchRemoteConfig(fb)
      : { project: '—', fetchedAt: new Date().toISOString(), differs: [], error: 'No GoogleService-Info.plist in the build' };
  }
}

export async function saveFingerprintFor(meta: SubmissionMeta, binary: BinaryFindings | null, id: string | undefined, createdAt: string): Promise<void> {
  if (!binary || !id) return;
  await saveFingerprint(fingerprintOf(meta, binary, id, createdAt)).catch((e) => console.error('fingerprint save failed', e));
}
