import { timingSafeEqual } from 'node:crypto';

/** Admin key from header `x-admin-key` or `?key=`; compared in constant time against REPORTS_ADMIN_KEY. */
export function isAdmin(req: Request): boolean {
  const want = process.env.REPORTS_ADMIN_KEY;
  const key = req.headers.get('x-admin-key') ?? new URL(req.url).searchParams.get('key');
  if (!want || !key) return false;
  const a = Buffer.from(key);
  const b = Buffer.from(want);
  return a.length === b.length && timingSafeEqual(a, b);
}
