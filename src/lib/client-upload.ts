'use client';

import { zip as fflateZip, type Zippable } from 'fflate';
import { uploadPresigned } from '@vercel/blob/client';

type PathFile = { path: string; file: File };

// Debug symbols are huge and irrelevant to review checks.
const SKIP = /(^|\/)(dSYMs|BCSymbolMaps|\.DS_Store$|__MACOSX)(\/|$)/;

/** Files from a <input webkitdirectory> pick. */
export function filesFromFolderInput(list: FileList): PathFile[] {
  return [...list].map((file) => ({ path: file.webkitRelativePath || file.name, file }));
}

/** Files + folders from a drag-and-drop (a Finder .xcarchive drops as a directory entry). */
export async function filesFromDrop(dt: DataTransfer): Promise<{ folder: PathFile[] | null; file: File | null }> {
  const entries = [...dt.items]
    .map((i) => (i.kind === 'file' ? i.webkitGetAsEntry?.() : null))
    .filter(Boolean) as FileSystemEntry[];
  const dir = entries.find((e) => e.isDirectory) as FileSystemDirectoryEntry | undefined;
  if (!dir) return { folder: null, file: dt.files[0] ?? null };
  const out: PathFile[] = [];
  await walk(dir, out);
  return { folder: out, file: null };
}

async function walk(entry: FileSystemEntry, out: PathFile[]): Promise<void> {
  const path = entry.fullPath.replace(/^\//, '');
  if (SKIP.test(path)) return;
  if (entry.isFile) {
    const file = await new Promise<File>((res, rej) => (entry as FileSystemFileEntry).file(res, rej));
    out.push({ path, file });
    return;
  }
  const reader = (entry as FileSystemDirectoryEntry).createReader();
  // readEntries returns batches (~100) until empty
  for (;;) {
    const batch = await new Promise<FileSystemEntry[]>((res, rej) => reader.readEntries(res, rej));
    if (!batch.length) break;
    for (const child of batch) await walk(child, out);
  }
}

/** Zip a picked/dropped .xcarchive folder in the browser (skipping dSYMs). */
export async function zipFolder(files: PathFile[]): Promise<File> {
  const kept = files.filter((f) => !SKIP.test(f.path));
  if (!kept.length) throw new Error('Folder is empty');
  const root = kept[0]!.path.split('/')[0] || 'archive';
  if (!kept.some((f) => /\/Products\/Applications\/[^/]+\.app\//.test(f.path))) {
    throw new Error(`"${root}" has no Products/Applications/*.app — pick the .xcarchive folder itself`);
  }
  const tree: Zippable = {};
  for (const f of kept) tree[f.path] = new Uint8Array(await f.file.arrayBuffer());
  const bytes = await new Promise<Uint8Array>((res, rej) =>
    fflateZip(tree, { level: 1 }, (err, data) => (err ? rej(err) : res(data))),
  );
  return new File([bytes as BlobPart], `${root.replace(/\.xcarchive$/i, '')}.xcarchive.zip`, {
    type: 'application/zip',
  });
}

/** Upload straight to the private Vercel Blob store via a presigned URL; returns the blob pathname. */
export async function uploadToStorage(
  file: File,
  onProgress?: (pct: number) => void,
): Promise<string> {
  const safe = file.name.replace(/[^\w.-]+/g, '_').slice(-120);
  const pathname = `uploads/${new Date().toISOString().slice(0, 10)}/${crypto.randomUUID()}/${safe}`;
  const res = await uploadPresigned(pathname, file, {
    access: 'private',
    handleUploadUrl: '/api/blob-upload',
    contentType: 'application/octet-stream',
    multipart: file.size > 64 * 1024 * 1024,
    onUploadProgress: (e) => onProgress?.(e.percentage),
  });
  return res.pathname;
}
