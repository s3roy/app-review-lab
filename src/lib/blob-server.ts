/** Upload pathnames are minted under this prefix; analyze only reads from here. */
export const UPLOAD_PREFIX = 'uploads/';
export const MAX_UPLOAD_BYTES = 1024 * 1024 * 1024; // 1 GB — analyze loads the archive into function memory
export const ALLOWED_UPLOAD = /\.(ipa|zip)$/i;

export function isUploadPath(pathname: string): boolean {
  return pathname.startsWith(UPLOAD_PREFIX) && !pathname.includes('..') && ALLOWED_UPLOAD.test(pathname);
}

export const REPORT_PREFIX = 'reports/';
export const REPORT_ID = /^[A-Za-z0-9_-]{12}$/;
export const reportPath = (id: string) => `${REPORT_PREFIX}${id}.json`;
