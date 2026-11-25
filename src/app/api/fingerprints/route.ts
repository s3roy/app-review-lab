import { NextResponse } from 'next/server';
import { isAdmin } from '@/lib/admin';
import { listReports, loadReport } from '@/lib/reports';
import { fingerprintFromReport, saveFingerprint } from '@/lib/similarity';

export const runtime = 'nodejs';
export const maxDuration = 300;

/** Backfill fingerprints for reports saved before look-alike detection existed (idempotent). */
export async function POST(req: Request) {
  if (!isAdmin(req)) return NextResponse.json({ ok: false, error: 'Unauthorized' }, { status: 401 });
  const rows = await listReports(1000);
  let saved = 0;
  for (const row of rows) {
    const r = await loadReport(row.id).catch(() => null);
    const fp = r ? fingerprintFromReport(r) : null;
    if (!fp) continue;
    await saveFingerprint(fp);
    saved++;
  }
  return NextResponse.json({ ok: true, reports: rows.length, fingerprints: saved });
}
