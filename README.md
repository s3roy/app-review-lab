# App Review Lab

Pre-flight checker for **Apple App Store Review Guidelines** and App Store Connect upload validation.
Next.js 16 + Chakra UI · live at https://app-review-lab.vercel.app

```bash
npm install
vercel env pull .env.local   # Blob store OIDC credentials
npm run dev                  # http://localhost:5190
```

## What it does

1. Upload an `.ipa`, a zipped `.xcarchive`, or drop the `.xcarchive` folder (zipped in-browser, dSYMs skipped) + submission metadata
2. The browser uploads straight to a **private Vercel Blob** store via a presigned URL (no 4.5 MB function limit, up to 1 GB); the analyze function reads it; the binary is **kept** under `uploads/` for admin download + re-scan
3. Parses XML + binary plists, privacy manifests, `embedded.mobileprovision`, embedded frameworks, and scans every Mach-O for symbols
4. Scores Pass / Warn / Fail across Safety · Performance · Business · Design · Legal with a verdict (`ready` / `needs-attention` / `likely-reject`)
5. Saves the report (including demo account + password) to Blob → share link `/?r=<id>`, Markdown / JSON export, draft "Notes for Review"

### Checks that map to real rejections

ITMS-90683 missing purpose string · ITMS-91053 required-reason APIs · ITMS-91061/91065 listed SDK manifests + signatures ·
ITMS-90809 UIWebView · iOS 26 SDK requirement · ITMS-90060/90061 version format · ITMS-90713 icon · launch screen ·
ITMS-90474 iPad orientations · distribution signing / get-task-allow / expired profile · purpose-string quality (5.1.1) ·
export compliance · ATS · tracking consistency · 4.8 Sign in with Apple · 3.1.1 IAP vs external payments · secrets · size.

Rule data lives in `src/lib/apple-rules.ts`; binary checks in `src/lib/binary-checks.ts`.

## Reports & admin

- `GET /api/reports/:id` — one report (anyone with the 12-char id)
- `GET /api/reports` with header `x-admin-key: $REPORTS_ADMIN_KEY` — every review
- `GET /api/reports/:id/ipa` (admin) — download the stored IPA / archive
- `POST /api/reports/:id/rescan` (admin) — re-run current checks on the stored IPA, same id / link
- UI: `/?admin=<key>` lists all reviews; opening one shows **Download IPA** and **Re-scan**; "Your recent reviews" is per-browser

## Env (Vercel)

| Var | Purpose |
|-----|---------|
| `BLOB_STORE_ID`, `BLOB_WEBHOOK_PUBLIC_KEY` | Added by `vercel storage connect` (OIDC, no static token) |
| `REPORTS_ADMIN_KEY` | Admin list of all reports |

## Fixtures

`python3 scripts/make-fixtures.py` regenerates the 20 sample IPAs in `public/fixtures/`, one per check.

## Not Apple

Live device testing, taste/safety judgment, and legal licensing still need humans. This is a pre-flight gate.

Deploy: `vercel deploy --prod --yes`
