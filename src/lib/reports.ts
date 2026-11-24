import { randomBytes } from 'node:crypto';
import { get, list, put } from '@vercel/blob';
import { REPORT_ID, REPORT_PREFIX, reportPath } from './blob-server';
import type { AnalyzeResponse } from './types';

export type StoredReport = AnalyzeResponse & { reviewId: string; createdAt: string; rescannedAt?: string };

/**
 * Persist a finished review (private blob), including the demo account + password
 * so the review notes can be regenerated. Readable by anyone holding the report id.
 */
export async function saveReport(
  result: AnalyzeResponse,
  existing?: { id: string; createdAt: string },
): Promise<string | undefined> {
  const id = existing?.id ?? randomBytes(9).toString('base64url');
  const doc: StoredReport = {
    ...result,
    reviewId: id,
    createdAt: existing?.createdAt ?? new Date().toISOString(),
    ...(existing ? { rescannedAt: new Date().toISOString() } : {}),
  };
  try {
    await put(reportPath(id), JSON.stringify(doc), {
      access: 'private',
      contentType: 'application/json',
      addRandomSuffix: false,
      allowOverwrite: Boolean(existing),
    });
    return id;
  } catch (e) {
    console.error('report save failed', e);
    return undefined;
  }
}

export async function loadReport(id: string): Promise<StoredReport | null> {
  if (!REPORT_ID.test(id)) return null;
  const res = await get(reportPath(id), { access: 'private', useCache: false });
  if (!res || res.statusCode !== 200) return null;
  return (await new Response(res.stream).json()) as StoredReport;
}

export type ReportRow = {
  id: string;
  createdAt: string;
  appName: string;
  bundleId?: string;
  fileName?: string;
  archiveKind?: string;
  score: number;
  verdict?: string;
  fail: number;
  warn: number;
  hasBinary: boolean;
};

export async function listReports(limit = 50): Promise<ReportRow[]> {
  const { blobs } = await list({ prefix: REPORT_PREFIX, limit: 1000 });
  const recent = blobs.sort((a, b) => +new Date(b.uploadedAt) - +new Date(a.uploadedAt)).slice(0, limit);
  const rows: (ReportRow | null)[] = await Promise.all(
    recent.map(async (b) => {
      const id = b.pathname.slice(REPORT_PREFIX.length, -'.json'.length);
      const r = await loadReport(id).catch(() => null);
      if (!r) return null;
      return {
        id,
        createdAt: r.createdAt,
        appName: r.meta.appName,
        bundleId: r.binary?.info?.bundleId ?? r.meta.bundleId,
        fileName: r.binary?.fileName,
        archiveKind: r.binary?.archiveKind,
        score: r.summary.score,
        verdict: r.summary.verdict,
        fail: r.summary.fail,
        warn: r.summary.warn,
        hasBinary: Boolean(r.binaryPath),
      };
    }),
  );
  return rows.filter((r): r is ReportRow => r !== null);
}
