import { NextRequest, NextResponse } from 'next/server';
import { parseIpaBuffer } from '@/lib/parse-ipa';
import { runChecks } from '@/lib/run-checks';
import { analyzeStored, storeDirectUpload } from '@/lib/stored-binary';
import { saveReport } from '@/lib/reports';
import { enrichBeforeChecks, saveFingerprintFor } from '@/lib/enrich';
import type { AnalyzeResponse, BinaryFindings, SubmissionMeta } from '@/lib/types';

export const runtime = 'nodejs';
export const maxDuration = 300;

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
      fetchRemoteConfig: bool(form.get('fetchRemoteConfig')),
    };

    if (!meta.appName) {
      return NextResponse.json(
        { ok: false, error: 'App name is required' },
        { status: 400 },
      );
    }

    let binary: BinaryFindings | null = null;
    let binaryPath: string | undefined;
    const blobPath = String(form.get('blobPath') || '').trim() || null;
    if (blobPath) {
      // Uploaded straight to Blob by the browser — kept for download / re-scan.
      binary = await analyzeStored(blobPath);
      binaryPath = blobPath;
    } else {
      const file = form.get('ipa');
      if (file && typeof file !== 'string' && 'arrayBuffer' in file) {
        const buf = Buffer.from(await file.arrayBuffer());
        if (buf.length > 0) {
          binary = parseIpaBuffer(file.name || 'upload.ipa', buf);
          binaryPath = await storeDirectUpload(file.name || 'upload.ipa', buf).catch((err) => {
            console.error('direct upload store failed', err);
            return undefined;
          });
        }
      }
    }

    await enrichBeforeChecks(meta, binary);
    const result: AnalyzeResponse = runChecks(meta, binary);
    result.binaryPath = binaryPath;
    result.reviewId = await saveReport(result);
    await saveFingerprintFor(meta, binary, result.reviewId, new Date().toISOString());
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
