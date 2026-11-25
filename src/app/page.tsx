'use client';

import { useCallback, useEffect, useState } from 'react';
import { Box, Grid, useToast } from '@chakra-ui/react';
import { AppShell } from '@/components/AppShell';
import { ReviewForm } from '@/components/ReviewForm';
import { ResultsPanel } from '@/components/ResultsPanel';
import { FixturesPanel } from '@/components/FixturesPanel';
import { RecentPanel, type Row } from '@/components/RecentPanel';
import type { FixtureMeta } from '@/lib/fixtures';
import { loadRecent, pruneRecent, pushRecent } from '@/lib/report-export';
import type { AnalyzeResponse } from '@/lib/types';

type AdminRow = {
  id: string;
  createdAt: string;
  appName: string;
  bundleId?: string;
  fileName?: string;
  score: number;
  verdict?: string;
  fail: number;
  warn: number;
  hasBinary?: boolean;
};

function setQuery(key: string, value: string | null) {
  const url = new URL(window.location.href);
  if (value) url.searchParams.set(key, value);
  else url.searchParams.delete(key);
  window.history.replaceState(null, '', url);
}

export default function HomePage() {
  const toast = useToast();
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<AnalyzeResponse | null>(null);
  const [view, setView] = useState<'submit' | 'report'>('submit');
  const [pendingFixture, setPendingFixture] = useState<FixtureMeta | null>(null);
  const [activeFile, setActiveFile] = useState<string | null>(null);
  const [recent, setRecent] = useState<Row[]>([]);
  const [all, setAll] = useState<Row[]>([]);
  const [adminKey, setAdminKey] = useState<string | null>(null);

  const consumeFixture = useCallback(() => setPendingFixture(null), []);

  const openReport = useCallback(
    async (id: string) => {
      try {
        const res = await fetch(`/api/reports/${encodeURIComponent(id)}`);
        if (!res.ok) throw new Error('Report not found or expired');
        const r = (await res.json()) as AnalyzeResponse;
        setResult(r);
        setView('report');
        setQuery('r', id);
      } catch (e) {
        toast({ title: e instanceof Error ? e.message : 'Could not open report', status: 'error', position: 'bottom-right' });
        setQuery('r', null);
      }
    },
    [toast],
  );

  useEffect(() => {
    setRecent(loadRecent().map((r) => ({ ...r })));
    const params = new URLSearchParams(window.location.search);
    const r = params.get('r');
    if (r) void openReport(r);
    const admin = params.get('admin') ?? '';
    setAdminKey(admin || 'public');
    {
      fetch('/api/reports', { headers: admin ? { 'x-admin-key': admin } : {} })
        .then((res) => (res.ok ? res.json() : Promise.reject(new Error('Could not load reviews'))))
        .then((j: { reports: AdminRow[] }) => {
          // Drop reports deleted on the server from this browser's "recent" list
          setRecent(pruneRecent(new Set(j.reports.map((x) => x.id))));
          return setAll(
            j.reports.map((x) => ({
              id: x.id,
              appName: x.appName,
              score: x.score,
              verdict: x.verdict,
              at: x.createdAt,
              sub: [x.hasBinary ? 'IPA stored' : null, x.bundleId, x.fileName, `${x.fail}F ${x.warn}W`].filter(Boolean).join(' · '),
            })),
          );
        })
        .catch((e: Error) => toast({ title: e.message, status: 'error', position: 'bottom-right' }));
    }
  }, [openReport, toast]);

  return (
    <AppShell
      view={view}
      onView={(v) => {
        setView(v);
        if (v === 'submit') setQuery('r', null);
      }}
      hasReport={Boolean(result)}
    >
      <Box px={{ base: 3, md: 4 }} py={3}>
        {view === 'report' && result ? (
          <ResultsPanel
            result={result}
            adminKey={adminKey}
            onReplace={setResult}
            onNew={() => {
              setView('submit');
              setQuery('r', null);
            }}
          />
        ) : (
          <Grid templateColumns={{ base: '1fr', xl: '1fr 300px' }} gap={3} alignItems="start">
            <ReviewForm
              busy={busy}
              setBusy={setBusy}
              pendingFixture={pendingFixture}
              onFixtureConsumed={consumeFixture}
              onResult={(r) => {
                setResult(r);
                setView('report');
                pushRecent(r);
                setRecent(loadRecent());
                if (r.reviewId) setQuery('r', r.reviewId);
              }}
            />
            <Box position={{ xl: 'sticky' }} top={{ xl: 3 }}>
              <RecentPanel title="All reviews" blurb={`${all.length} most recent, every visitor`} rows={all} onOpen={openReport} />
              <RecentPanel title="Your recent reviews" blurb="Saved reports from this browser" rows={recent} onOpen={openReport} />
              <FixturesPanel
                activeFile={activeFile}
                onPick={(f) => {
                  setActiveFile(f.file);
                  setPendingFixture(f);
                }}
              />
            </Box>
          </Grid>
        )}
      </Box>
    </AppShell>
  );
}
