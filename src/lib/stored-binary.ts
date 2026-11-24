import { randomUUID } from 'node:crypto';
import { get, put } from '@vercel/blob';
import { UPLOAD_PREFIX, isUploadPath } from './blob-server';
import { parseIpaBuffer } from './parse-ipa';
import type { BinaryFindings } from './types';

export async function readStoredBinary(blobPath: string): Promise<Buffer> {
  if (!isUploadPath(blobPath)) throw new Error('Bad upload path');
  const res = await get(blobPath, { access: 'private', useCache: false });
  if (!res || res.statusCode !== 200) throw new Error('Stored IPA not found');
  return Buffer.from(await new Response(res.stream).arrayBuffer());
}

export async function analyzeStored(blobPath: string): Promise<BinaryFindings> {
  return parseIpaBuffer(blobPath.split('/').pop() || 'upload.zip', await readStoredBinary(blobPath));
}

/** Small direct uploads (fixtures, < 4 MB) are kept in the same place as presigned ones. */
export async function storeDirectUpload(fileName: string, buf: Buffer): Promise<string> {
  const safe = fileName.replace(/[^\w.-]+/g, '_').slice(-120) || 'upload.ipa';
  const path = `${UPLOAD_PREFIX}${new Date().toISOString().slice(0, 10)}/${randomUUID()}/${/\.(ipa|zip)$/i.test(safe) ? safe : `${safe}.zip`}`;
  await put(path, buf, { access: 'private', contentType: 'application/octet-stream', addRandomSuffix: false });
  return path;
}
