import { NextRequest, NextResponse } from 'next/server';
import { isAdmin } from '@/lib/admin';
import { listReports } from '@/lib/reports';

export const runtime = 'nodejs';

/** Admin: every review anyone has run. GET /api/reports  (header x-admin-key or ?key=) */
export async function GET(req: NextRequest) {
  if (!isAdmin(req)) return NextResponse.json({ ok: false, error: 'Unauthorized' }, { status: 401 });
  return NextResponse.json({ ok: true, reports: await listReports() });
}
