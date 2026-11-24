import { parse as parseXmlPlist } from 'plist';
import { parseFileSync as parseBplist } from 'bplist-parser';

export type PlistDict = Record<string, unknown>;

/** Parse an XML or binary plist. Returns null when neither works. */
export function parsePlist(buf: Buffer): PlistDict | null {
  try {
    if (buf.subarray(0, 6).toString('latin1') === 'bplist') {
      const [root] = parseBplist(buf);
      return isDict(root) ? root : null;
    }
    const text = buf.toString('utf8');
    const start = text.indexOf('<?xml');
    const end = text.lastIndexOf('</plist>');
    if (end < 0) return null;
    const root = parseXmlPlist(text.slice(Math.max(0, start), end + 8));
    return isDict(root) ? (root as PlistDict) : null;
  } catch {
    return null;
  }
}

/** embedded.mobileprovision is CMS-signed; the XML plist sits inside in plain text. */
export function parseMobileProvision(buf: Buffer): PlistDict | null {
  const text = buf.toString('latin1');
  const start = text.indexOf('<?xml');
  const end = text.indexOf('</plist>');
  if (start < 0 || end < 0) return null;
  return parsePlist(Buffer.from(text.slice(start, end + 8), 'latin1'));
}

export function isDict(v: unknown): v is PlistDict {
  return typeof v === 'object' && v !== null && !Array.isArray(v) && !(v instanceof Date) && !Buffer.isBuffer(v);
}

export function str(v: unknown): string | undefined {
  return typeof v === 'string' ? v : typeof v === 'number' ? String(v) : undefined;
}

export function strArr(v: unknown): string[] {
  return Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string') : [];
}
