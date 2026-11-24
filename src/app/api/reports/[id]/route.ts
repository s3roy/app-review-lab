import { NextResponse } from 'next/server';
import { loadReport } from '@/lib/reports';

export const runtime = 'nodejs';

/** Anyone with the unguessable 12-char id can read the report (share link). */
export async function GET(_req: Request, ctx: { params: Promise<{ id: string }> }) {
  const { id } = await ctx.params;
  const report = await loadReport(id).catch(() => null);
  if (!report) return NextResponse.json({ ok: false, error: 'Report not found' }, { status: 404 });
  return NextResponse.json(report, { headers: { 'cache-control': 'private, max-age=60' } });
}
