import { NextResponse } from 'next/server';
import { isAdmin } from '@/lib/admin';
import { loadReport, saveReport } from '@/lib/reports';
import { runChecks } from '@/lib/run-checks';
import { analyzeStored } from '@/lib/stored-binary';

export const runtime = 'nodejs';
export const maxDuration = 300;

/** Admin: re-run the current checks on the stored IPA and overwrite the report (same id / link). */
export async function POST(req: Request, ctx: { params: Promise<{ id: string }> }) {
  if (!isAdmin(req)) return NextResponse.json({ ok: false, error: 'Unauthorized' }, { status: 401 });
  const { id } = await ctx.params;
  const old = await loadReport(id).catch(() => null);
  if (!old) return NextResponse.json({ ok: false, error: 'Report not found' }, { status: 404 });
  if (!old.binaryPath) return NextResponse.json({ ok: false, error: 'This report has no stored IPA (uploaded before storage was enabled)' }, { status: 409 });
  try {
    const result = runChecks(old.meta, await analyzeStored(old.binaryPath));
    result.binaryPath = old.binaryPath;
    result.reviewId = await saveReport(result, { id, createdAt: old.createdAt });
    if (!result.reviewId) throw new Error('Could not save re-scanned report');
    return NextResponse.json(result);
  } catch (e) {
    return NextResponse.json({ ok: false, error: e instanceof Error ? e.message : 'Re-scan failed' }, { status: 500 });
  }
}
