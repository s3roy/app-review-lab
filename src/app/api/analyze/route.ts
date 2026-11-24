import { NextRequest, NextResponse } from 'next/server';
import { parseIpaBuffer } from '@/lib/parse-ipa';
import { runChecks } from '@/lib/run-checks';
import { del, get } from '@vercel/blob';
import { isUploadPath } from '@/lib/blob-server';
import { saveReport } from '@/lib/reports';
import type { AnalyzeResponse, BinaryFindings, SubmissionMeta } from '@/lib/types';

export const runtime = 'nodejs';
export const maxDuration = 60;

function bool(v: FormDataEntryValue | null): boolean {
  return v === 'true' || v === 'on' || v === '1';
}

export async function POST(req: NextRequest) {
  try {
    const form = await req.formData();
    const meta: SubmissionMeta = {
      appName: String(form.get('appName') || '').trim(),
      bundleId: String(form.get('bundleId') || '').trim() || undefined,
      category: String(form.get('category') || 'Utilities'),
      ageRating: String(form.get('ageRating') || '4+'),
      hasLogin: bool(form.get('hasLogin')),
      demoAccount: String(form.get('demoAccount') || '').trim() || undefined,
      demoPassword: String(form.get('demoPassword') || '').trim() || undefined,
      supportUrl: String(form.get('supportUrl') || '').trim() || undefined,
      hasUgc: bool(form.get('hasUgc')),
      kidsCategory: bool(form.get('kidsCategory')),
      hasIap: bool(form.get('hasIap')),
      hasExternalPayments: bool(form.get('hasExternalPayments')),
      hasThirdPartyLogin: bool(form.get('hasThirdPartyLogin')),
      hasSignInWithApple: bool(form.get('hasSignInWithApple')),
      medicalClaims: bool(form.get('medicalClaims')),
      cryptoFeatures: bool(form.get('cryptoFeatures')),
    };

    if (!meta.appName) {
      return NextResponse.json(
        { ok: false, error: 'App name is required' },
        { status: 400 },
      );
    }

    let binary: BinaryFindings | null = null;
    const blobPath = String(form.get('blobPath') || '').trim() || null;
    if (blobPath) {
      if (!isUploadPath(blobPath)) throw new Error('Bad upload path');
      try {
        const res = await get(blobPath, { access: 'private', useCache: false });
        if (!res || res.statusCode !== 200) throw new Error('Upload not found');
        const buf = Buffer.from(await new Response(res.stream).arrayBuffer());
        binary = parseIpaBuffer(blobPath.split('/').pop() || 'upload.zip', buf);
      } finally {
        // Binaries are only needed for this one analysis.
        await del(blobPath).catch((err) => console.error('blob delete failed', err));
      }
    } else {
      const file = form.get('ipa');
      if (file && typeof file !== 'string' && 'arrayBuffer' in file) {
        const buf = Buffer.from(await file.arrayBuffer());
        if (buf.length > 0) binary = parseIpaBuffer(file.name || 'upload.ipa', buf);
      }
    }

    const result: AnalyzeResponse = runChecks(meta, binary);
    result.reviewId = await saveReport(result);
    return NextResponse.json(result);
  } catch (e) {
    return NextResponse.json(
      {
        ok: false,
        error: e instanceof Error ? e.message : 'Analyze failed',
      },
      { status: 500 },
    );
  }
}
