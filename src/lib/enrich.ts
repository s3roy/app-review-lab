import { firebaseConfigOf } from './parse-ipa';
import { fetchRemoteConfig } from './remote-config';
import { diffFingerprints, findPrevious, findSimilar, fingerprintOf, loadFingerprints, saveFingerprint } from './similarity';
import type { BinaryFindings, SubmissionMeta } from './types';

/** Server-side extras that need the network / other reports: look-alike apps and (opt-in) live Remote Config. */
export async function enrichBeforeChecks(meta: SubmissionMeta, binary: BinaryFindings | null, selfId?: string, createdAt?: string): Promise<void> {
  if (!binary) return;
  try {
    const fp = fingerprintOf(meta, binary, selfId ?? 'pending', createdAt ?? new Date().toISOString());
    const all = await loadFingerprints();
    binary.similarApps = await findSimilar(fp, selfId, all);
    const prev = findPrevious(fp, all);
    if (prev) binary.sinceLast = diffFingerprints(prev, fp);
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
