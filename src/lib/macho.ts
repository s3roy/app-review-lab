/**
 * Minimal Mach-O reader (no native tools): load commands, linked libraries, imported symbols with
 * the library each comes from (symtab two-level namespace + chained-fixups import table), ObjC class
 * names and selectors, and Swift type metadata (type names, module, superclass, stored-property names).
 * Validated against otool / nm -m on real iOS binaries.
 */

export type MachOSegment = { name: string; vmaddr: number; vmsize: number; fileoff: number; filesize: number };
export type MachOSection = { seg: string; sect: string; addr: number; size: number; offset: number };
export type SwiftType = {
  name: string;
  kind: 'class' | 'struct' | 'enum';
  /** Type context descriptor address and its metadata accessor function (vm addresses). */
  descriptor?: number;
  accessor?: number;
  module?: string;
  /** Enclosing types, outermost first (e.g. ["Settings"] for Settings.Remote). */
  parents: string[];
  superclass?: string;
  fields: string[];
};
export type MachOInfo = {
  arch: string;
  is64: boolean;
  fileType: number;
  encrypted: boolean;
  dylibs: { path: string; weak: boolean }[];
  imports: { name: string; lib: string; weak: boolean }[];
  objcClasses: string[];
  selectors: Set<string>;
  swiftTypes: SwiftType[];
  /** Entitlements XML signed into the code signature (what the app really claims). */
  entitlementsXml?: string;
  /** Raw layout for deeper passes (reachability): slice offset, segments, sections. */
  layout: { base: number; segments: MachOSegment[]; sections: MachOSection[] };
  errors: string[];
};

const CPU: Record<number, string> = { 0x0100000c: 'arm64', 0x0200000c: 'arm64_32', 0x01000007: 'x86_64', 12: 'arm', 7: 'i386' };

const LC_SEGMENT = 0x1;
const LC_SYMTAB = 0x2;
const LC_LOAD_DYLIB = 0xc;
const LC_SEGMENT_64 = 0x19;
const LC_LAZY_LOAD_DYLIB = 0x20;
const LC_ENCRYPTION_INFO = 0x21;
const LC_ENCRYPTION_INFO_64 = 0x2c;
const LC_LOAD_WEAK_DYLIB = 0x80000018;
const LC_REEXPORT_DYLIB = 0x8000001f;
const LC_LOAD_UPWARD_DYLIB = 0x80000023;
const LC_DYLD_CHAINED_FIXUPS = 0x80000034;
const LC_CODE_SIGNATURE = 0x1d;

/** Pick the arm64 slice of a fat binary (else the first). Returns the slice offset. */
function sliceBase(buf: Buffer): number | null {
  if (buf.length < 8) return null;
  const magic = buf.readUInt32BE(0);
  if (magic !== 0xcafebabe && magic !== 0xcafebabf) return 0;
  const n = buf.readUInt32BE(4);
  if (n < 1 || n > 32) return null;
  const wide = magic === 0xcafebabf;
  const step = wide ? 32 : 20;
  let first: number | null = null;
  for (let i = 0; i < n; i++) {
    const p = 8 + i * step;
    if (p + step > buf.length) break;
    const cpu = buf.readUInt32BE(p);
    const off = wide ? Number(buf.readBigUInt64BE(p + 8)) : buf.readUInt32BE(p + 8);
    if (first === null) first = off;
    if (cpu === 0x0100000c) return off;
  }
  return first;
}

function cstr(buf: Buffer, off: number, max = 4096): string {
  if (off < 0 || off >= buf.length) return '';
  let end = off;
  const lim = Math.min(buf.length, off + max);
  while (end < lim && buf[end] !== 0) end++;
  return buf.toString('utf8', off, end);
}

export function parseMachO(buf: Buffer): MachOInfo | null {
  const base = sliceBase(buf);
  if (base === null || base + 32 > buf.length) return null;
  const magic = buf.readUInt32LE(base);
  const is64 = magic === 0xfeedfacf;
  if (!is64 && magic !== 0xfeedface) return null;

  const info: MachOInfo = {
    arch: CPU[buf.readUInt32LE(base + 4)] ?? `cpu ${buf.readUInt32LE(base + 4).toString(16)}`,
    is64,
    fileType: buf.readUInt32LE(base + 12),
    encrypted: false,
    dylibs: [],
    imports: [],
    objcClasses: [],
    selectors: new Set(),
    swiftTypes: [],
    layout: { base: 0, segments: [], sections: [] },
    errors: [],
  };
  const ncmds = buf.readUInt32LE(base + 16);
  const segments: MachOSegment[] = [];
  const sections: MachOSection[] = [];
  let symtab: { symoff: number; nsyms: number; stroff: number; strsize: number } | null = null;
  let chained: { off: number; size: number } | null = null;
  let codeSig: { off: number; size: number } | null = null;

  let p = base + (is64 ? 32 : 28);
  for (let i = 0; i < ncmds && i < 4096; i++) {
    if (p + 8 > buf.length) break;
    const cmd = buf.readUInt32LE(p);
    const size = buf.readUInt32LE(p + 4);
    if (size < 8 || p + size > buf.length) break;
    if (cmd === LC_SEGMENT_64 || cmd === LC_SEGMENT) {
      const w = cmd === LC_SEGMENT_64;
      const name = cstr(buf, p + 8, 16);
      const seg: MachOSegment = w
        ? { name, vmaddr: Number(buf.readBigUInt64LE(p + 24)), vmsize: Number(buf.readBigUInt64LE(p + 32)), fileoff: Number(buf.readBigUInt64LE(p + 40)), filesize: Number(buf.readBigUInt64LE(p + 48)) }
        : { name, vmaddr: buf.readUInt32LE(p + 24), vmsize: buf.readUInt32LE(p + 28), fileoff: buf.readUInt32LE(p + 32), filesize: buf.readUInt32LE(p + 36) };
      segments.push(seg);
      const nsects = buf.readUInt32LE(p + (w ? 64 : 48));
      const sz = w ? 80 : 68;
      let s = p + (w ? 72 : 56);
      for (let j = 0; j < nsects && s + sz <= p + size; j++, s += sz) {
        sections.push({
          sect: cstr(buf, s, 16),
          seg: cstr(buf, s + 16, 16),
          addr: w ? Number(buf.readBigUInt64LE(s + 32)) : buf.readUInt32LE(s + 32),
          size: w ? Number(buf.readBigUInt64LE(s + 40)) : buf.readUInt32LE(s + 36),
          offset: buf.readUInt32LE(s + (w ? 48 : 40)),
        });
      }
    } else if ([LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB, LC_LAZY_LOAD_DYLIB, LC_LOAD_UPWARD_DYLIB].includes(cmd)) {
      info.dylibs.push({ path: cstr(buf, p + buf.readUInt32LE(p + 8), size), weak: cmd === LC_LOAD_WEAK_DYLIB });
    } else if (cmd === LC_SYMTAB) {
      symtab = { symoff: buf.readUInt32LE(p + 8), nsyms: buf.readUInt32LE(p + 12), stroff: buf.readUInt32LE(p + 16), strsize: buf.readUInt32LE(p + 20) };
    } else if (cmd === LC_DYLD_CHAINED_FIXUPS) {
      chained = { off: buf.readUInt32LE(p + 8), size: buf.readUInt32LE(p + 12) };
    } else if (cmd === LC_CODE_SIGNATURE) {
      codeSig = { off: buf.readUInt32LE(p + 8), size: buf.readUInt32LE(p + 12) };
    } else if (cmd === LC_ENCRYPTION_INFO || cmd === LC_ENCRYPTION_INFO_64) {
      if (buf.readUInt32LE(p + 16) !== 0) info.encrypted = true;
    }
    p += size;
  }

  const libFor = (ordinal: number): string => {
    if (ordinal === 0) return 'self';
    if (ordinal === 0xff) return 'main executable';
    if (ordinal === 0xfe) return 'flat lookup';
    if (ordinal === 0xfd) return 'weak lookup';
    return info.dylibs[ordinal - 1]?.path ?? `ordinal ${ordinal}`;
  };

  // —— Imports from the symbol table (undefined externals carry the library ordinal in n_desc) ——
  try {
    if (symtab) {
      const ent = is64 ? 16 : 12;
      const end = Math.min(symtab.nsyms, Math.floor((buf.length - (base + symtab.symoff)) / ent));
      const seen = new Set<string>();
      for (let i = 0; i < end; i++) {
        const e = base + symtab.symoff + i * ent;
        const type = buf[e + 4]!;
        if (type & 0xe0) continue; // debugging symbol
        if ((type & 0x0e) !== 0 || !(type & 0x01)) continue; // not undefined external
        const desc = buf.readUInt16LE(e + 6);
        const name = cstr(buf, base + symtab.stroff + buf.readUInt32LE(e), 1024);
        if (!name || seen.has(name)) continue;
        seen.add(name);
        info.imports.push({ name, lib: libFor((desc >> 8) & 0xff), weak: Boolean(desc & 0x40) });
      }
    }
  } catch (e) {
    info.errors.push(`symtab: ${(e as Error).message}`);
  }

  // —— Chained-fixups import table (modern binaries; fills gaps when symtab is stripped) ——
  try {
    if (chained && info.imports.length === 0) {
      const h = base + chained.off;
      const importsOff = buf.readUInt32LE(h + 8);
      const symbolsOff = buf.readUInt32LE(h + 12);
      const count = buf.readUInt32LE(h + 16);
      const format = buf.readUInt32LE(h + 20);
      const stride = format === 1 ? 4 : format === 2 ? 8 : 16;
      for (let i = 0; i < count && i < 200000; i++) {
        const e = h + importsOff + i * stride;
        if (e + stride > buf.length) break;
        let ordinal: number;
        let weak: boolean;
        let nameOff: number;
        if (format === 3) {
          const v = buf.readBigUInt64LE(e);
          ordinal = Number(v & BigInt(0xffff));
          weak = Boolean((v >> BigInt(16)) & BigInt(1));
          nameOff = Number(v >> BigInt(32));
          if (ordinal >= 0xfff0) ordinal = ordinal - 0xff00; // -1..-3 encoded in 16 bits
        } else {
          const v = buf.readUInt32LE(e);
          ordinal = v & 0xff;
          weak = Boolean((v >> 8) & 1);
          nameOff = v >>> 9;
        }
        info.imports.push({ name: cstr(buf, h + symbolsOff + nameOff, 1024), lib: libFor(ordinal), weak });
      }
    }
  } catch (e) {
    info.errors.push(`chained fixups: ${(e as Error).message}`);
  }

  info.layout = { base, segments, sections };
  const sect = (seg: string, name: string) => sections.find((s) => s.sect === name && (s.seg === seg || seg === '*'));
  const strings = (s: MachOSection | undefined, cap: number): string[] => {
    if (!s || !s.size) return [];
    const out: string[] = [];
    const start = base + s.offset;
    const end = Math.min(buf.length, start + s.size);
    let q = start;
    while (q < end && out.length < cap) {
      let z = q;
      while (z < end && buf[z] !== 0) z++;
      if (z > q) out.push(buf.toString('utf8', q, z));
      q = z + 1;
    }
    return out;
  };

  // Code signature SuperBlob (big-endian): find the entitlements blob (type 5, magic 0xfade7171, XML plist)
  try {
    if (codeSig) {
      const sb = base + codeSig.off;
      if (sb + 12 <= buf.length && buf.readUInt32BE(sb) === 0xfade0cc0) {
        const count = buf.readUInt32BE(sb + 8);
        for (let i = 0; i < count && i < 64; i++) {
          const type = buf.readUInt32BE(sb + 12 + i * 8);
          const off = buf.readUInt32BE(sb + 16 + i * 8);
          const blob = sb + off;
          if (type === 5 && blob + 8 <= buf.length && buf.readUInt32BE(blob) === 0xfade7171) {
            const len = buf.readUInt32BE(blob + 4);
            if (len > 8 && blob + len <= buf.length) info.entitlementsXml = buf.toString('utf8', blob + 8, blob + len);
          }
        }
      }
    }
  } catch (e) {
    info.errors.push(`code signature: ${(e as Error).message}`);
  }

  if (!info.encrypted) {
    info.objcClasses = strings(sect('*', '__objc_classname'), 50000);
    for (const s of strings(sect('*', '__objc_methname'), 400000)) info.selectors.add(s);
    try {
      info.swiftTypes = readSwiftTypes(buf, base, segments, sections);
    } catch (e) {
      info.errors.push(`swift metadata: ${(e as Error).message}`);
    }
  }
  return info;
}

// ——— Swift metadata (__swift5_types / __swift5_fieldmd / __swift5_reflstr) ———

function readSwiftTypes(buf: Buffer, base: number, segments: MachOSegment[], sections: MachOSection[]): SwiftType[] {
  const types = sections.find((s) => s.sect === '__swift5_types');
  if (!types || !types.size) return [];

  const toFile = (vm: number): number => {
    for (const s of segments) {
      if (vm >= s.vmaddr && vm < s.vmaddr + s.vmsize && vm - s.vmaddr < s.filesize) return base + s.fileoff + (vm - s.vmaddr);
    }
    return -1;
  };
  const i32 = (vm: number): number | null => {
    const fo = toFile(vm);
    return fo >= 0 && fo + 4 <= buf.length ? buf.readInt32LE(fo) : null;
  };
  const u32 = (vm: number): number | null => {
    const fo = toFile(vm);
    return fo >= 0 && fo + 4 <= buf.length ? buf.readUInt32LE(fo) : null;
  };
  const relTarget = (vm: number): number | null => {
    const v = i32(vm);
    return v === null || v === 0 ? null : vm + v;
  };
  const nameAt = (vm: number | null): string => {
    if (vm === null) return '';
    const fo = toFile(vm);
    return fo < 0 ? '' : cstr(buf, fo, 512);
  };

  const KIND: Record<number, SwiftType['kind']> = { 16: 'class', 17: 'struct', 18: 'enum' };
  const descName = new Map<number, { name: string; kind: number; parent: number | null }>();
  const readDesc = (vm: number) => {
    let d = descName.get(vm);
    if (d) return d;
    const flags = u32(vm);
    if (flags === null) return null;
    const rawParent = i32(vm + 4);
    // Parent is an "indirectable" relative pointer: low bit set = indirect (other image) — not followed.
    const parent = rawParent && !(rawParent & 1) ? vm + 4 + rawParent : null;
    d = { name: nameAt(relTarget(vm + 8)), kind: flags & 0x1f, parent };
    descName.set(vm, d);
    return d;
  };

  /** Superclass mangled name → readable (handles "So16UIViewControllerC" and symbolic refs). */
  const superName = (vm: number | null): string | undefined => {
    if (vm === null) return undefined;
    const fo = toFile(vm);
    if (fo < 0 || fo >= buf.length) return undefined;
    if (buf[fo] === 0x01) {
      const rel = i32(vm + 1);
      return rel === null ? undefined : readDesc(vm + 1 + rel)?.name || undefined;
    }
    if (buf[fo]! < 0x20) return undefined;
    const m = cstr(buf, fo, 256);
    const ids: string[] = [];
    const re = /(\d+)/g;
    let x: RegExpExecArray | null;
    while ((x = re.exec(m))) {
      const len = Number(x[1]);
      const start = x.index + x[1]!.length;
      if (len > 0 && start + len <= m.length) {
        ids.push(m.slice(start, start + len));
        re.lastIndex = start + len;
      }
    }
    return ids.at(-1);
  };

  const out: SwiftType[] = [];
  const count = Math.floor(types.size / 4);
  for (let i = 0; i < count && i < 100000; i++) {
    const entryVm = types.addr + i * 4;
    const raw = i32(entryVm);
    if (raw === null) continue;
    if ((raw & 3) !== 0) continue; // indirect record — descriptor lives elsewhere
    const vm = entryVm + raw;
    const d = readDesc(vm);
    if (!d || !KIND[d.kind] || !d.name) continue;

    // Walk parents for module + enclosing types
    const parents: string[] = [];
    let module: string | undefined;
    let pv = d.parent;
    for (let depth = 0; pv !== null && depth < 8; depth++) {
      const pd = readDesc(pv);
      if (!pd) break;
      if (pd.kind === 0) {
        module = pd.name;
        break;
      }
      if (KIND[pd.kind] && pd.name) parents.unshift(pd.name);
      pv = pd.parent;
    }

    // Stored properties / enum cases
    const fields: string[] = [];
    const fdVm = relTarget(vm + 16);
    if (fdVm !== null) {
      const recSize = (() => {
        const fo = toFile(fdVm + 10);
        return fo >= 0 && fo + 2 <= buf.length ? buf.readUInt16LE(fo) : 0;
      })();
      const n = u32(fdVm + 12) ?? 0;
      if (recSize >= 12 && n < 2000) {
        for (let k = 0; k < n; k++) {
          const rec = fdVm + 16 + k * recSize;
          const name = nameAt(relTarget(rec + 8));
          if (name) fields.push(name);
        }
      }
    }

    out.push({
      name: d.name,
      kind: KIND[d.kind]!,
      descriptor: vm,
      accessor: relTarget(vm + 12) ?? undefined,
      module,
      parents,
      superclass: d.kind === 16 ? superName(relTarget(vm + 20)) : undefined,
      fields,
    });
  }
  return out;
}

// ——— Helpers ———

/** "_OBJC_CLASS_$_AVCaptureDevice" → "AVCaptureDevice"; "_mach_absolute_time" → "mach_absolute_time". */
export function importBaseName(sym: string): string {
  return sym.replace(/^_OBJC_(CLASS|METACLASS|EHTYPE)_\$_/, '').replace(/^_/, '');
}

/** "/System/Library/Frameworks/AVFoundation.framework/AVFoundation" → "AVFoundation" */
export function libShortName(path: string): string {
  const fw = path.match(/([^/]+)\.framework\//);
  if (fw) return fw[1]!;
  return path.split('/').pop()!.replace(/\.B\.dylib$|\.dylib$/, '');
}

/** "_TtC4Zera26ZeraUserLoginViewController" → { module: "Zera", name: "ZeraUserLoginViewController" } */
export function demangleObjCSwiftName(s: string): { module?: string; name: string } {
  const m = s.match(/^_Tt[CPV]{1,2}(\d+)([A-Za-z_][\w]*)$/);
  if (!m) return { name: s };
  const rest = m[1]! + m[2]!;
  const ids: string[] = [];
  let i = 0;
  while (i < rest.length) {
    const d = rest.slice(i).match(/^(\d+)/);
    if (!d) break;
    const len = Number(d[1]);
    const start = i + d[1]!.length;
    ids.push(rest.slice(start, start + len));
    i = start + len;
    if (rest[i] === 'C' || rest[i] === 'V' || rest[i] === 'O') i++;
  }
  return ids.length >= 2 ? { module: ids[0], name: ids.at(-1)! } : { name: s };
}

const VC_BASES = new Set(['UIViewController', 'UITableViewController', 'UICollectionViewController', 'UINavigationController', 'UITabBarController', 'UIPageViewController', 'UISplitViewController', 'UIHostingController', 'UIInputViewController', 'UIReferenceLibraryViewController']);

/** Swift classes whose superclass chain reaches a UIKit view controller. */
export function viewControllers(types: SwiftType[]): SwiftType[] {
  const byName = new Map(types.filter((t) => t.kind === 'class').map((t) => [t.name, t]));
  const isVC = (t: SwiftType, depth = 0): boolean => {
    if (!t.superclass || depth > 12) return false;
    if (VC_BASES.has(t.superclass) || /ViewController$/.test(t.superclass)) return true;
    const sup = byName.get(t.superclass);
    return sup ? isVC(sup, depth + 1) : false;
  };
  return types.filter((t) => t.kind === 'class' && isVC(t));
}
