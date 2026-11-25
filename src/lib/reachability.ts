/**
 * Static reachability of the app's own types, from the arm64 machine code (no disassembler):
 *  - calls (BL / B) to each Swift type's metadata accessor
 *  - address loads (ADRP + ADD / LDR) of the type's own metadata / cache / descriptor / ObjC class object
 *  - ObjC class references (__objc_classrefs / __objc_superrefs)
 * plus storyboard / nib instantiation and class names stored as strings (NSClassFromString-style loading).
 *
 * A screen with none of these is never opened by code the reviewer can reach directly — it is dead code,
 * or it is created by name from a string (often one that comes from the server).
 */
import { demangleObjCSwiftName, type MachOInfo, type SwiftType } from './macho';

export type Reach = 'code' | 'storyboard' | 'by-name' | 'unreferenced';
export type TypeReach = { name: string; refs: number; reach: Reach; byName?: string };

export function analyzeReachability(
  buf: Buffer,
  mo: MachOInfo,
  types: SwiftType[],
  nibClassNames: Set<string>,
  module?: string,
): { types: TypeReach[]; scannedBytes: number; note?: string } {
  const { base, segments, sections } = mo.layout;
  const text = sections.find((s) => s.seg === '__TEXT' && s.sect === '__text');
  const textSeg = segments.find((s) => s.name === '__TEXT');
  if (!text || !textSeg || mo.arch !== 'arm64') return { types: [], scannedBytes: 0, note: 'not an arm64 binary with a __text section' };

  const toFile = (vm: number): number => {
    for (const s of segments) if (vm >= s.vmaddr && vm < s.vmaddr + s.vmsize && vm - s.vmaddr < s.filesize) return base + s.fileoff + (vm - s.vmaddr);
    return -1;
  };
  const textVm = textSeg.vmaddr;
  /** Rebase pointer (raw, or chained DYLD_CHAINED_PTR_64 / 64_OFFSET). Binds (bit 63) → null. */
  const ptrAt = (vm: number): number | null => {
    const fo = toFile(vm);
    if (fo < 0 || fo + 8 > buf.length) return null;
    const v = buf.readBigUInt64LE(fo);
    if (v >> BigInt(63)) return null;
    let t = Number(v & BigInt('0xFFFFFFFFF'));
    if (t < textVm) t += textVm;
    return t;
  };
  const cstrAt = (vm: number | null): string => {
    if (vm === null) return '';
    const fo = toFile(vm);
    if (fo < 0) return '';
    let e = fo;
    while (e < buf.length && e - fo < 512 && buf[e] !== 0) e++;
    return buf.toString('utf8', fo, e);
  };

  // —— ObjC class objects: name → address ——
  const classAddr = new Map<string, number>();
  const classlist = sections.find((s) => s.sect === '__objc_classlist');
  if (classlist) {
    for (let i = 0; i < classlist.size / 8 && i < 100000; i++) {
      const cls = ptrAt(classlist.addr + i * 8);
      if (cls === null) continue;
      const data = ptrAt(cls + 32);
      if (data === null) continue;
      const ro = data - (data % 8);
      const name = cstrAt(ptrAt(ro + 24));
      if (name) classAddr.set(demangleObjCSwiftName(name).name, cls);
    }
  }
  const classRefCount = new Map<number, number>();
  for (const sn of ['__objc_classrefs', '__objc_superrefs']) {
    const sec = sections.find((s) => s.sect === sn);
    if (!sec) continue;
    for (let i = 0; i < sec.size / 8 && i < 200000; i++) {
      const t = ptrAt(sec.addr + i * 8);
      if (t !== null && sn === '__objc_classrefs') classRefCount.set(t, (classRefCount.get(t) ?? 0) + 1);
    }
  }

  // —— Per type: addresses that identify it ——
  const owner = new Map<number, number>(); // address → type index
  const shared = new Set<number>();
  const claim = (addr: number | undefined | null, i: number) => {
    if (addr === undefined || addr === null) return;
    const prev = owner.get(addr);
    if (prev !== undefined && prev !== i) shared.add(addr);
    else owner.set(addr, i);
  };
  const accessorOf = new Map<number, number>(); // accessor vm → type index
  const textEnd = text.addr + text.size;
  types.forEach((t, i) => {
    if (t.descriptor) claim(t.descriptor, i);
    const cls = classAddr.get(t.name);
    if (cls) claim(cls, i);
    if (t.accessor && t.accessor >= text.addr && t.accessor < textEnd) {
      accessorOf.set(t.accessor, i);
      // Metadata / cache addresses the accessor loads (first instructions) — unique to this type
      const regs: (number | undefined)[] = [];
      for (let k = 0; k < 24; k++) {
        const pc = t.accessor + k * 4;
        const fo = toFile(pc);
        if (fo < 0) break;
        const ins = buf.readUInt32LE(fo);
        const r = decode(ins, pc, regs);
        if (r !== undefined && (r < text.addr || r >= textEnd)) claim(r, i);
        if (ins === 0xd65f03c0) break; // ret
      }
    }
  });
  for (const a of shared) owner.delete(a);

  // —— One pass over __text ——
  const refs = new Array<number>(types.length).fill(0);
  for (const [addr, i] of owner) {
    const n = classRefCount.get(addr);
    if (n) refs[i]! += n;
  }
  const start = toFile(text.addr);
  const regs: (number | undefined)[] = [];
  const limit = Math.min(text.size, buf.length - start);
  for (let off = 0; off + 4 <= limit; off += 4) {
    const ins = buf.readUInt32LE(start + off);
    const pc = text.addr + off;
    // BL / B imm26
    if ((ins & 0x7c000000) === 0x14000000) {
      let imm = ins & 0x3ffffff;
      if (imm & 0x2000000) imm -= 0x4000000;
      const target = pc + imm * 4;
      const i = accessorOf.get(target);
      if (i !== undefined) refs[i]!++;
      continue;
    }
    const addr = decode(ins, pc, regs);
    if (addr === undefined) continue;
    const i = owner.get(addr);
    if (i === undefined) continue;
    const acc = types[i]!.accessor;
    if (acc && pc >= acc && pc < acc + 96) continue; // the accessor loading its own metadata
    refs[i]!++;
  }

  // —— Mangled type names used by code (generic instantiations such as UIHostingController<RootView>) ——
  // Optimised code reaches these through a demangling cache, so the only trace is a symbolic reference
  // (0x01 / 0x02 + rel32) to the type's descriptor in __swift5_typeref. Names used only as stored-property
  // types or by a type's own field descriptor are skipped — they describe data, not code that opens a screen.
  const descOwner = new Map<number, number>();
  types.forEach((t, i) => t.descriptor && descOwner.set(t.descriptor, i));
  const i32 = (vm: number): number | null => {
    const fo = toFile(vm);
    return fo >= 0 && fo + 4 <= buf.length ? buf.readInt32LE(fo) : null;
  };
  const fieldNames = new Set<number>();
  const fieldmd = sections.find((s) => s.sect === '__swift5_fieldmd');
  if (fieldmd) {
    let vm = fieldmd.addr;
    const end = fieldmd.addr + fieldmd.size;
    for (let n = 0; vm + 16 <= end && n < 200000; n++) {
      for (const o of [0, 4]) {
        const r = i32(vm + o);
        if (r) fieldNames.add(vm + o + r);
      }
      const fo = toFile(vm);
      const recSize = buf.readUInt16LE(fo + 10);
      const count = buf.readUInt32LE(fo + 12);
      if (recSize < 12 || count > 5000) break;
      for (let k = 0; k < count; k++) {
        const rec = vm + 16 + k * recSize;
        const r = i32(rec + 4);
        if (r) fieldNames.add(rec + 4 + r);
      }
      vm += 16 + count * recSize;
    }
  }
  const typeref = sections.find((s) => s.sect === '__swift5_typeref');
  if (typeref) {
    const s0 = toFile(typeref.addr);
    const end = Math.min(buf.length, s0 + typeref.size);
    let q = s0;
    let strStart = typeref.addr;
    while (q < end) {
      const c = buf[q]!;
      const vm = typeref.addr + (q - s0);
      if (c === 0) {
        q++;
        strStart = typeref.addr + (q - s0);
        continue;
      }
      if (c >= 0x01 && c <= 0x17) {
        if (!fieldNames.has(strStart) && (c === 0x01 || c === 0x02) && q + 5 <= end) {
          const rel = buf.readInt32LE(q + 1);
          let target: number | null = vm + 1 + rel;
          if (c === 0x02) target = ptrAt(target);
          const i = target === null ? undefined : descOwner.get(target);
          if (i !== undefined) refs[i]!++;
        }
        q += 5;
        continue;
      }
      if (c >= 0x18 && c <= 0x1f) {
        q += 9;
        continue;
      }
      q++;
    }
  }

  // —— Class names kept as strings (created by name) ——
  const cstrings = new Set<string>();
  const cs = sections.find((s) => s.seg === '__TEXT' && s.sect === '__cstring');
  if (cs) {
    const s0 = toFile(cs.addr);
    const end = Math.min(buf.length, s0 + cs.size);
    let q = s0;
    while (q < end && cstrings.size < 600000) {
      let z = q;
      while (z < end && buf[z] !== 0) z++;
      if (z - q >= 3 && z - q <= 200) cstrings.add(buf.toString('latin1', q, z));
      q = z + 1;
    }
  }

  const out: TypeReach[] = types.map((t, i) => {
    const full = [...t.parents, t.name].join('.');
    // Module-qualified names always count; a bare name only when it is long and top-level ("Event" is everywhere)
    const byName = [module ? `${module}.${full}` : '', !t.parents.length && t.name.length >= 10 ? t.name : ''].find((n) => n && cstrings.has(n));
    const reach: Reach = refs[i]! > 0 ? 'code' : nibClassNames.has(t.name) ? 'storyboard' : byName ? 'by-name' : 'unreferenced';
    return { name: full, refs: refs[i]!, reach, byName };
  });
  return { types: out, scannedBytes: limit };
}

/**
 * Track ADRP page per register; return the address formed by ADD-immediate or LDR/STR (unsigned offset)
 * on an ADRP'd register. Mutates `regs`.
 */
function decode(ins: number, pc: number, regs: (number | undefined)[]): number | undefined {
  // ADRP Xd, page
  if ((ins & 0x9f000000) >>> 0 === 0x90000000) {
    const rd = ins & 31;
    const immlo = (ins >>> 29) & 3;
    let immhi = (ins >>> 5) & 0x7ffff;
    let imm = immhi * 4 + immlo;
    if (imm & 0x100000) imm -= 0x200000;
    immhi = 0;
    regs[rd] = Math.floor(pc / 4096) * 4096 + imm * 4096;
    return undefined;
  }
  // ADD Xd, Xn, #imm{, lsl 12}
  if ((ins & 0xff800000) >>> 0 === 0x91000000) {
    const rn = (ins >>> 5) & 31;
    const rd = ins & 31;
    const page = regs[rn];
    if (page === undefined) {
      regs[rd] = undefined;
      return undefined;
    }
    const imm = ((ins >>> 10) & 0xfff) * ((ins >>> 22) & 1 ? 4096 : 1);
    regs[rd] = undefined;
    return page + imm;
  }
  // LDR Xt, [Xn, #imm] (64-bit, unsigned offset)
  if ((ins & 0xffc00000) >>> 0 === 0xf9400000) {
    const rn = (ins >>> 5) & 31;
    const rt = ins & 31;
    const page = regs[rn];
    regs[rt] = undefined;
    if (page === undefined) return undefined;
    return page + ((ins >>> 10) & 0xfff) * 8;
  }
  return undefined;
}
