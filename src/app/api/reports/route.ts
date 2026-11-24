import { timingSafeEqual } from 'node:crypto';
import { NextRequest, NextResponse } from 'next/server';
import { listReports } from '@/lib/reports';

export const runtime = 'nodejs';

function authorized(key: string | null): boolean {
  const want = process.env.REPORTS_ADMIN_KEY;
  if (!want || !key) return false;
  const a = Buffer.from(key);
  const b = Buffer.from(want);
  return a.length === b.length && timingSafeEqual(a, b);
}

/** Admin: every review anyone has run. GET /api/reports  (header x-admin-key or ?key=) */
export async function GET(req: NextRequest) {
  const key = req.headers.get('x-admin-key') ?? req.nextUrl.searchParams.get('key');
  if (!authorized(key)) return NextResponse.json({ ok: false, error: 'Unauthorized' }, { status: 401 });
  return NextResponse.json({ ok: true, reports: await listReports() });
}
