import { NextResponse } from 'next/server';
import { handleUploadPresigned, type HandleUploadPresignedBody } from '@vercel/blob/client';
import { issueSignedToken } from '@vercel/blob';
import { MAX_UPLOAD_BYTES, isUploadPath } from '@/lib/blob-server';

export const runtime = 'nodejs';

/**
 * Mints a presigned URL so the browser uploads straight to the private Vercel Blob store
 * (bypasses the 4.5 MB function body limit). Auth: Vercel OIDC + BLOB_STORE_ID.
 */
export async function POST(request: Request) {
  const body = (await request.json()) as HandleUploadPresignedBody;
  try {
    const json = await handleUploadPresigned({
      body,
      request,
      getSignedToken: async (pathname) => {
        if (!isUploadPath(pathname)) throw new Error('Only .ipa or .zip uploads under uploads/');
        const token = await issueSignedToken({
          pathname,
          operations: ['put'],
          maximumSizeInBytes: MAX_UPLOAD_BYTES,
          validUntil: Date.now() + 15 * 60 * 1000,
        });
        return { token, urlOptions: { addRandomSuffix: false, allowOverwrite: false } };
      },
    });
    return NextResponse.json(json);
  } catch (e) {
    return NextResponse.json({ error: e instanceof Error ? e.message : 'Upload failed' }, { status: 400 });
  }
}
