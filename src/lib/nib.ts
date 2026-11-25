/**
 * Compiled nib / storyboard reader ("NIBArchive" binary format). Extracts the custom classes a nib
 * instantiates (UIClassName / UIOriginalClassName), the archived UIKit classes, and the user-facing
 * text it contains (labels, button titles, placeholders, image names).
 */

export type NibInfo = {
  customClasses: string[];
  archivedClasses: string[];
  /** Printable string values (UI text, image names, identifiers). */
  strings: string[];
};

const MAGIC = 'NIBArchive';

/** NIBArchive varint: 7 bits per byte, the LAST byte has its high bit set. */
function varint(buf: Buffer, pos: { p: number }): number {
  let result = 0;
  let shift = 0;
  for (let i = 0; i < 5 && pos.p < buf.length; i++) {
    const b = buf[pos.p++]!;
    result += (b & 0x7f) * 2 ** shift;
    shift += 7;
    if (b & 0x80) break;
  }
  return result;
}

export function isNib(buf: Buffer): boolean {
  return buf.length > 50 && buf.toString('latin1', 0, 10) === MAGIC;
}

export function parseNib(buf: Buffer): NibInfo | null {
  if (!isNib(buf)) return null;
  const u = (o: number) => buf.readUInt32LE(o);
  const keyCount = u(26);
  const keysOff = u(30);
  const valueCount = u(34);
  const valuesOff = u(38);
  const classCount = u(42);
  const classesOff = u(46);
  if (keysOff > buf.length || valuesOff > buf.length || classesOff > buf.length) return null;

  const keys: string[] = [];
  const kp = { p: keysOff };
  for (let i = 0; i < keyCount && kp.p < buf.length; i++) {
    const len = varint(buf, kp);
    keys.push(buf.toString('utf8', kp.p, kp.p + len));
    kp.p += len;
  }

  const archivedClasses: string[] = [];
  const cp = { p: classesOff };
  for (let i = 0; i < classCount && cp.p < buf.length; i++) {
    const len = varint(buf, cp);
    const extra = varint(buf, cp);
    cp.p += extra * 4;
    archivedClasses.push(buf.toString('utf8', cp.p, cp.p + len).replace(/\0+$/, ''));
    cp.p += len;
  }

  // Objects: (class index, first value index, value count)
  const objectCount = u(18);
  const objectsOff = u(22);
  const objects: { first: number; count: number }[] = [];
  const op = { p: objectsOff };
  for (let i = 0; i < objectCount && op.p < buf.length; i++) {
    varint(buf, op); // class index
    const first = varint(buf, op);
    const count = varint(buf, op);
    objects.push({ first, count });
  }

  // Values: key + typed payload. Class names are object refs → an NSString object whose NS.bytes holds the name.
  const values: { key: string; data?: string; ref?: number }[] = [];
  const vp = { p: valuesOff };
  for (let i = 0; i < valueCount && vp.p < buf.length; i++) {
    const key = keys[varint(buf, vp)] ?? '';
    const type = buf[vp.p++]!;
    if (type === 8) {
      const len = varint(buf, vp);
      values.push({ key, data: buf.toString('utf8', vp.p, vp.p + len).replace(/\0+$/, '') });
      vp.p += len;
    } else if (type === 10) {
      values.push({ key, ref: vp.p + 4 <= buf.length ? buf.readUInt32LE(vp.p) : undefined });
      vp.p += 4;
    } else {
      const size = [1, 2, 4, 8, 0, 0, 4, 8, 0, 0][type];
      if (size === undefined) break; // unknown type — stop rather than misread
      values.push({ key });
      vp.p += size;
    }
  }

  const stringOf = (objIndex: number | undefined): string | undefined => {
    const o = objIndex === undefined ? undefined : objects[objIndex];
    if (!o) return undefined;
    for (let k = o.first; k < o.first + o.count && k < values.length; k++) {
      const v = values[k]!;
      if (v.data !== undefined && (v.key === 'NS.bytes' || v.key === 'NS.string')) return v.data;
    }
    return undefined;
  };

  const CLASS_KEYS = new Set(['UIClassName', 'UIOriginalClassName', 'NSClassName']);
  const custom = new Set<string>();
  const strings = new Set<string>();
  for (const v of values) {
    if (CLASS_KEYS.has(v.key)) {
      const name = v.data ?? stringOf(v.ref);
      if (name && /^[A-Za-z_][\w.]*$/.test(name)) custom.add(name);
    } else if (v.data !== undefined) {
      const t = v.data;
      if (t.length >= 2 && t.length <= 400 && /^[\x20-\x7e\u00a0-\uffff]+$/.test(t) && !/\uFFFD/.test(t)) strings.add(t);
    }
  }
  for (const c of custom) strings.delete(c);

  return {
    customClasses: [...custom].filter((c) => !/^(UI|NS|IB|_UI)/.test(c)),
    archivedClasses,
    strings: [...strings].slice(0, 500),
  };
}
