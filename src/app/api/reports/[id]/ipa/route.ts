import { get } from '@vercel/blob';
import { NextResponse } from 'next/server';
import { isAdmin } from '@/lib/admin';
import { isUploadPath } from '@/lib/blob-server';
import { loadReport } from '@/lib/reports';

export const runtime = 'nodejs';
export const maxDuration = 60;

/** Admin: download the stored IPA / archive behind a report. */
export async function GET(req: Request, ctx: { params: Promise<{ id: string }> }) {
  if (!isAdmin(req)) return NextResponse.json({ ok: false, error: 'Unauthorized' }, { status: 401 });
  const { id } = await ctx.params;
  const report = await loadReport(id).catch(() => null);
  const path = report?.binaryPath;
  if (!path || !isUploadPath(path)) return NextResponse.json({ ok: false, error: 'No stored binary for this report' }, { status: 404 });
  const res = await get(path, { access: 'private', useCache: false });
  if (!res || res.statusCode !== 200) return NextResponse.json({ ok: false, error: 'Stored binary missing' }, { status: 404 });
  const name = path.split('/').pop() || 'app.ipa';
  return new Response(res.stream, {
    headers: {
      'content-type': 'application/octet-stream',
      'content-disposition': `attachment; filename="${name.replace(/"/g, '')}"`,
      ...(res.blob.size ? { 'content-length': String(res.blob.size) } : {}),
      'cache-control': 'private, no-store',
    },
  });
}
