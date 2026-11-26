'use client';

import { useState } from 'react';
import {
  Box,
  Button,
  Flex,
  Grid,
  HStack,
  Table,
  Tbody,
  Td,
  Text,
  Th,
  Thead,
  Tr,
  VStack,
  useToast,
} from '@chakra-ui/react';
import { download, reviewNotes, toMarkdown, verdictLabel } from '@/lib/report-export';
import { SECTION_META } from '@/lib/guidelines';
import type { AnalyzeResponse, GuidelineSection } from '@/lib/types';
import { StatusBadge } from './StatusBadge';
import { RevealSecretsDrawer } from './RevealSecretsDrawer';

const ORDER: GuidelineSection[] = [
  'safety',
  'performance',
  'business',
  'design',
  'legal',
];

type Props = {
  result: AnalyzeResponse;
  onNew: () => void;
  /** Present only when the page was opened with ?admin=<key>. */
  adminKey?: string | null;
  onReplace?: (r: AnalyzeResponse) => void;
};

export function ResultsPanel({ result, onNew, adminKey, onReplace }: Props) {
  const { summary, checks, binary, meta } = result;
  const toast = useToast();
  const link = result.reviewId && typeof window !== 'undefined' ? `${window.location.origin}/?r=${result.reviewId}` : undefined;
  const slug = meta.appName.replace(/[^\w-]+/g, '-').toLowerCase() || 'report';
  const copy = async (text: string, what: string) => {
    try {
      await navigator.clipboard.writeText(text);
      toast({ title: `${what} copied`, status: 'success', duration: 1500, position: 'bottom-right' });
    } catch {
      toast({ title: 'Clipboard blocked', status: 'error', duration: 2000, position: 'bottom-right' });
    }
  };
  const verdictColor = summary.verdict === 'likely-reject' ? '#B91C1C' : summary.verdict === 'needs-attention' ? '#B45309' : '#047857';
  const i = binary?.info;
  const [rescanning, setRescanning] = useState(false);
  const [filter, setFilter] = useState<'all' | 'fail' | 'warn' | 'info' | 'pass'>('all');
  const fails = checks.filter((c) => c.status === 'fail');
  const scrollTo = (id: string) => {
    if (typeof document === 'undefined') return;
    document.getElementById(id)?.scrollIntoView({ behavior: 'smooth', block: 'start' });
  };
  const canAdmin = Boolean(adminKey && result.reviewId && result.binaryPath);
  const rescan = async () => {
    setRescanning(true);
    try {
      const res = await fetch(`/api/reports/${result.reviewId}/rescan`, {
        method: 'POST',
        headers: adminKey && adminKey !== 'public' ? { 'x-admin-key': adminKey } : {},
      });
      const j = (await res.json()) as AnalyzeResponse & { error?: string };
      if (!res.ok) throw new Error(j.error || 'Re-scan failed');
      onReplace?.(j);
      toast({ title: `Re-scanned · score ${j.summary.score}`, status: 'success', duration: 2000, position: 'bottom-right' });
    } catch (e) {
      toast({ title: e instanceof Error ? e.message : 'Re-scan failed', status: 'error', position: 'bottom-right' });
    } finally {
      setRescanning(false);
    }
  };

  return (
    <Box>
      <Flex
        align={{ base: 'stretch', sm: 'flex-start' }}
        justify="space-between"
        gap={3}
        mb={3}
        flexDir={{ base: 'column', sm: 'row' }}
      >
        <Box>
          <Text fontSize="15px" fontWeight="600" letterSpacing="-0.02em">
            {meta.appName}
          </Text>
          <Text mt="2px" fontSize="12px" color="#6B7280" fontFamily="mono">
            {meta.bundleId || 'No bundle ID'} · {meta.category} · {meta.ageRating}
          </Text>
          {meta.hasLogin && (
            <Text mt="2px" fontSize="12px" color="#6B7280" fontFamily="mono">
              Demo login: {meta.demoAccount || '—'} / {meta.demoPassword || '—'}
            </Text>
          )}
        </Box>
        <HStack spacing={2} flexWrap="wrap">
          {canAdmin && (
            <>
              <Button
                as="a"
                variant="outline"
                h="32px"
                href={`/api/reports/${result.reviewId}/ipa${adminKey && adminKey !== 'public' ? `?key=${encodeURIComponent(adminKey)}` : ''}`}
              >
                Download IPA
              </Button>
              <Button variant="outline" h="32px" isLoading={rescanning} onClick={rescan}>
                Re-scan
              </Button>
            </>
          )}
          {link && (
            <Button variant="outline" h="32px" onClick={() => copy(link, 'Share link')}>
              Copy link
            </Button>
          )}
          <Button variant="outline" h="32px" onClick={() => copy(reviewNotes(result), 'Review notes')}>
            Review notes
          </Button>
          <Button variant="outline" h="32px" onClick={() => download(`${slug}-app-review.md`, toMarkdown(result, link))}>
            .md
          </Button>
          <Button
            variant="outline"
            h="32px"
            onClick={() => download(`${slug}-app-review.json`, JSON.stringify(result, null, 2), 'application/json')}
          >
            .json
          </Button>
          <Button variant="outline" h="32px" onClick={onNew}>
            New submission
          </Button>
        </HStack>
      </Flex>

      <Grid
        templateColumns={{ base: '1fr 1fr', md: 'repeat(5, 1fr)' }}
        gap={0}
        border="1px solid"
        borderColor="#D1D5DB"
        borderRadius="8px"
        bg="white"
        mb={3}
        overflow="hidden"
      >
        <StatCell label="Score" value={`${summary.score}`} emphasis />
        <StatCell label="Pass" value={String(summary.pass)} tone="#047857" active={filter === 'pass'} onClick={() => setFilter(filter === 'pass' ? 'all' : 'pass')} />
        <StatCell label="Warn" value={String(summary.warn)} tone="#B45309" active={filter === 'warn'} onClick={() => setFilter(filter === 'warn' ? 'all' : 'warn')} />
        <StatCell label="Fail" value={String(summary.fail)} tone="#B91C1C" active={filter === 'fail'} onClick={() => setFilter(filter === 'fail' ? 'all' : 'fail')} />
        <StatCell label="Info" value={String(summary.info)} active={filter === 'info'} onClick={() => setFilter(filter === 'info' ? 'all' : 'info')} hideMobile />
      </Grid>

      <Text fontSize="13px" color="#525252" mb={5} lineHeight="1.5">
        <Text as="span" fontWeight="700" color={verdictColor}>
          {verdictLabel(summary.verdict)}.{' '}
        </Text>
        {summary.fail > 0
          ? 'Hard fails would stop App Store Connect processing. Address fails before submitting to Apple.'
          : summary.warn > 0
            ? 'No hard fails. Warnings often still need human or device confirmation.'
            : 'Automated gates look clear. Run live device QA before App Review.'}
      </Text>

      {fails.length > 0 && (
        <Box border="1px solid" borderColor="#FCA5A5" bg="#FEF2F2" borderRadius="8px" px={4} py={3} mb={4}>
          <Text fontSize="13px" fontWeight="700" color="#991B1B" mb={2}>
            {fails.length} blocker{fails.length > 1 ? 's' : ''} to fix before submitting
          </Text>
          <VStack align="stretch" spacing={1}>
            {fails.map((c) => (
              <Flex
                key={c.id}
                as="button"
                onClick={() => {
                  setFilter('all');
                  setTimeout(() => scrollTo(`chk-${c.id}`), 60);
                }}
                align="baseline"
                gap={2}
                textAlign="left"
                _hover={{ textDecoration: 'underline' }}
              >
                <Text fontSize="11px" fontFamily="mono" color="#B91C1C" flexShrink={0} minW="88px">
                  {c.guideline.split(' ')[0]}
                </Text>
                <Text fontSize="12px" color="#7F1D1D">
                  {c.title}
                </Text>
              </Flex>
            ))}
          </VStack>
        </Box>
      )}

      <Flex
        position="sticky"
        top={0}
        zIndex={5}
        bg="rgba(255,255,255,0.92)"
        backdropFilter="blur(8px)"
        borderBottom="1px solid"
        borderColor="#E5E7EB"
        py={2}
        mb={3}
        gap={2}
        align="center"
        overflowX="auto"
        sx={{ scrollbarWidth: 'none', '&::-webkit-scrollbar': { display: 'none' } }}
      >
        <Text fontSize="11px" color="#9CA3AF" fontWeight="600" flexShrink={0} pr={1}>
          Jump to
        </Text>
        {ORDER.map((section) => {
          const rows = checks.filter((c) => c.section === section);
          if (!rows.length) return null;
          const f = rows.filter((r) => r.status === 'fail').length;
          const w = rows.filter((r) => r.status === 'warn').length;
          return (
            <Button
              key={section}
              size="xs"
              variant="outline"
              flexShrink={0}
              borderColor="#E5E7EB"
              fontWeight="500"
              onClick={() => scrollTo(`sec-${section}`)}
            >
              {SECTION_META[section].label}
              {f > 0 && (
                <Box as="span" ml={1.5} px={1.5} borderRadius="full" bg="#FEE2E2" color="#B91C1C" fontSize="10px" fontWeight="700">
                  {f}
                </Box>
              )}
              {f === 0 && w > 0 && (
                <Box as="span" ml={1.5} px={1.5} borderRadius="full" bg="#FEF3C7" color="#B45309" fontSize="10px" fontWeight="700">
                  {w}
                </Box>
              )}
            </Button>
          );
        })}
        {filter !== 'all' && (
          <Button size="xs" variant="ghost" color="#6B7280" onClick={() => setFilter('all')} flexShrink={0} ml="auto">
            Showing {filter} · clear ✕
          </Button>
        )}
      </Flex>

      {binary?.obfuscation && binary.obfuscation.verdict !== 'none' && (
        <Box
          border="1px solid"
          borderColor={binary.obfuscation.verdict === 'possible' ? '#FCD34D' : '#FCA5A5'}
          bg={binary.obfuscation.verdict === 'possible' ? '#FFFBEB' : '#FEF2F2'}
          borderRadius="8px"
          px={4}
          py={3}
          mb={4}
        >
          <Text fontSize="13px" fontWeight="700" color={binary.obfuscation.verdict === 'possible' ? '#92400E' : '#991B1B'}>
            {binary.obfuscation.verdict === 'encrypted'
              ? 'Encrypted App Store download — most checks cannot see inside this binary'
              : binary.obfuscation.verdict === 'likely'
                ? 'Build looks obfuscated — string-based checks are blind, passes shown as unknown'
                : 'Build may be partly obfuscated — treat string-based passes with caution'}
          </Text>
          <Text fontSize="12px" color="#4B5563" mt={1} lineHeight="1.5">
            {binary.obfuscation.reasons.join(' ')}
          </Text>
        </Box>
      )}

      {binary?.obfuscation?.swiftConfidential?.present && (
        <RevealSecretsDrawer sc={binary.obfuscation.swiftConfidential} bundleId={meta.bundleId} />
      )}

      {summary.deductions && (
        <Text fontSize="12px" color="#6B7280" mt={-3} mb={5} lineHeight="1.6">
          Score = 100
          {summary.deductions.length
            ? summary.deductions.map((d) => ` − ${d.points} ${d.title}`).join('')
            : ' (no deductions)'}
          {' '}= <b>{summary.score}</b>. Upload blockers −20 · guideline fails −12 · warnings −3 / −1.
        </Text>
      )}

      {binary && (
        <Box
          border="1px solid"
          borderColor="#E5E5E5"
          borderRadius="8px"
          bg="white"
          mb={4}
          overflow="hidden"
        >
          <Box px={4} py={3} borderBottom="1px solid" borderColor="#E5E5E5">
            <Text fontSize="12px" fontWeight="600">
              Binary
            </Text>
          </Box>
          <Grid templateColumns={{ base: '1fr', sm: '1fr 1fr' }} gap={0}>
            <KeyVal k="File" v={`${binary.fileName} (${(binary.fileSizeBytes / (1024 * 1024)).toFixed(2)} MB)`} />
            <KeyVal k="Archive" v={binary.archiveKind === 'xcarchive' ? 'Xcode archive' : binary.archiveKind.toUpperCase()} />
            {i && (
              <>
                <KeyVal k="Bundle ID" v={i.bundleId ?? '—'} />
                <KeyVal k="Version" v={`${i.version ?? '?'} (${i.build ?? '?'}) · min iOS ${i.minOS ?? '?'}`} />
                <KeyVal k="Built with" v={`iOS ${i.sdkVersion ?? '?'} SDK${i.xcodeVersion ? ` · DTXcode ${i.xcodeVersion}` : ''}`} />
                <KeyVal k="Devices" v={i.deviceFamily.map((d) => (d === 1 ? 'iPhone' : d === 2 ? 'iPad' : `family ${d}`)).join(' + ')} />
              </>
            )}
            {binary.provisioning && (
              <KeyVal
                k="Signing"
                v={`${binary.provisioning.kind}${binary.provisioning.teamName ? ` · ${binary.provisioning.teamName}` : ''}`}
                danger={binary.archiveKind === 'ipa' && binary.provisioning.kind !== 'app-store'}
              />
            )}
            {binary.sdks.length > 0 && (
              <KeyVal
                k="Frameworks"
                v={`${binary.sdks.length} · ${binary.sdks
                  .slice(0, 8)
                  .map((s) => s.name)
                  .join(', ')}${binary.sdks.length > 8 ? '…' : ''}`}
              />
            )}
            <KeyVal
              k="Privacy manifests"
              v={`${binary.privacyManifests.length} bundle(s) · ${binary.scannedFiles} file(s) scanned`}
            />
            {binary.archiveInfo && (
              <KeyVal
                k="Archive bundle"
                v={[
                  binary.archiveInfo.bundleId,
                  binary.archiveInfo.version &&
                    `v${binary.archiveInfo.version}${binary.archiveInfo.build ? ` (${binary.archiveInfo.build})` : ''}`,
                ]
                  .filter(Boolean)
                  .join(' · ') || '—'}
              />
            )}
            <KeyVal
              k="Privacy manifest"
              v={binary.hasPrivacyManifest ? 'Present' : 'Missing'}
              danger={!binary.hasPrivacyManifest}
            />
            <KeyVal k="Info.plist" v={binary.hasInfoPlist ? 'Found' : 'Not found'} />
            <KeyVal
              k="Usage strings"
              v={
                binary.usageDescriptionKeys.length
                  ? binary.usageDescriptionKeys.join(', ')
                  : 'None detected'
              }
            />
          </Grid>
          {(binary.webDomains?.length ?? 0) > 0 && (
            <Box px={4} py={3} borderTop="1px solid" borderColor="#F5F5F5">
              <Text fontSize="12px" fontWeight="600" mb={1}>
                App&apos;s own web domains ({binary.webDomains!.length})
              </Text>
              <Text fontSize="11px" fontFamily="mono" color="#374151" wordBreak="break-all">
                {binary.webDomains!.join(' · ')}
              </Text>
              <Text fontSize="10px" color="#9CA3AF" mt={1}>
                Non-SDK hosts from URLs, ATS exceptions and Associated Domains — what the app can load in a WebView.
              </Text>
            </Box>
          )}
          {(binary.binaries?.length ?? 0) > 0 && (
            <Box as="details" px={4} py={3} borderTop="1px solid" borderColor="#F5F5F5">
              <Text as="summary" fontSize="12px" fontWeight="600" cursor="pointer">
                Binaries read from import tables ({binary.binaries!.length})
              </Text>
              <Box overflowX="auto" mt={2}>
                <Table size="sm" variant="simple">
                  <Thead>
                    <Tr>
                      <Th fontSize="10px" px={2}>Binary</Th>
                      <Th fontSize="10px" px={2}>Arch</Th>
                      <Th fontSize="10px" px={2} isNumeric>Imports</Th>
                      <Th fontSize="10px" px={2} isNumeric>Swift types</Th>
                      <Th fontSize="10px" px={2}>Notable frameworks</Th>
                    </Tr>
                  </Thead>
                  <Tbody>
                    {binary.binaries!.map((x) => (
                      <Tr key={x.path}>
                        <Td fontSize="11px" fontFamily="mono" px={2} maxW="260px" whiteSpace="normal" wordBreak="break-all">
                          {x.path.split('/').filter((p) => !p.endsWith('.app')).join('/') || x.path}
                          {x.module ? ` · ${x.module}` : ''}
                        </Td>
                        <Td fontSize="11px" px={2}>{x.arch}</Td>
                        <Td fontSize="11px" px={2} isNumeric>{x.imports}</Td>
                        <Td fontSize="11px" px={2} isNumeric>{x.swiftTypes}</Td>
                        <Td fontSize="11px" px={2} whiteSpace="normal" color={x.privateFrameworks.length ? '#B91C1C' : '#4B5563'}>
                          {[...x.privateFrameworks.map((p) => `PRIVATE ${p}`), ...x.notable].join(', ') || '—'}
                        </Td>
                      </Tr>
                    ))}
                  </Tbody>
                </Table>
              </Box>
            </Box>
          )}
          {(binary.linkedApis?.length ?? 0) > 0 && (
            <Box px={4} py={3} borderTop="1px solid" borderColor="#F5F5F5">
              <Text fontSize="12px" fontWeight="600" mb={1}>
                System capabilities linked
              </Text>
              <VStack align="stretch" spacing={0.5}>
                {binary.linkedApis!.map((l) => (
                  <Text key={l.framework} fontSize="11px" color="#374151">
                    <Text as="span" fontFamily="mono" fontWeight="600">{l.framework}</Text> — {l.api}
                    <Text as="span" color="#9CA3AF"> · {l.by.join(', ')}</Text>
                  </Text>
                ))}
              </VStack>
            </Box>
          )}
          {binary.loginProviders && (
            <Box px={4} py={3} borderTop="1px solid" borderColor="#F5F5F5">
              <Text fontSize="12px" fontWeight="600" mb={1}>
                Login methods in the code
              </Text>
              {binary.loginProviders.length ? (
                <VStack align="stretch" spacing={0.5}>
                  {binary.loginProviders.map((p) => (
                    <Text key={p.name} fontSize="11px" color="#374151">
                      <Text as="span" fontWeight="600">{p.name}</Text>
                      <Text as="span" color="#9CA3AF"> · {p.evidence.join(' · ')}</Text>
                    </Text>
                  ))}
                </VStack>
              ) : (
                <Text fontSize="11px" color="#6B7280">No login SDK or Sign in with Apple code found.</Text>
              )}
            </Box>
          )}
          {binary.renamedClasses && (
            <Box px={4} py={3} borderTop="1px solid" borderColor="#F5F5F5">
              <Text fontSize="12px" fontWeight="600" mb={1} color="#B45309">
                Class names renamed ({binary.renamedClasses.renamed} of {binary.renamedClasses.total})
              </Text>
              <Text fontSize="11px" color="#374151">
                App types were renamed to random word pairs by a renaming tool, so their names are not app names. Look-alike matching uses server keys, domains, SDKs, icon and Firebase project instead.
              </Text>
              <Text fontSize="11px" fontFamily="mono" color="#6B7280" mt={1} wordBreak="break-all">
                {binary.renamedClasses.examples.join(', ')}
              </Text>
            </Box>
          )}
          {binary.sinceLast && (
            <Box px={4} py={3} borderTop="1px solid" borderColor="#F5F5F5">
              <Text fontSize="12px" fontWeight="600" mb={1}>
                Since the previous upload ({binary.sinceLast.createdAt.slice(0, 16).replace('T', ' ')})
              </Text>
              <VStack align="stretch" spacing={0.5}>
                {binary.sinceLast.notes.map((n) => (
                  <Text key={n} fontSize="11px" color="#374151">{n}</Text>
                ))}
                {Object.entries(binary.sinceLast.added).map(([k, v]) => (
                  <Text key={`a-${k}`} fontSize="11px" color="#047857" wordBreak="break-all">
                    + {k}: <Text as="span" fontFamily="mono">{v.slice(0, 12).join(', ')}{v.length > 12 ? ` +${v.length - 12}` : ''}</Text>
                  </Text>
                ))}
                {Object.entries(binary.sinceLast.removed).map(([k, v]) => (
                  <Text key={`r-${k}`} fontSize="11px" color="#B91C1C" wordBreak="break-all">
                    − {k}: <Text as="span" fontFamily="mono">{v.slice(0, 12).join(', ')}{v.length > 12 ? ` +${v.length - 12}` : ''}</Text>
                  </Text>
                ))}
                {!binary.sinceLast.notes.length && !Object.keys(binary.sinceLast.added).length && !Object.keys(binary.sinceLast.removed).length && (
                  <Text fontSize="11px" color="#6B7280">No differences in the recorded data.</Text>
                )}
              </VStack>
            </Box>
          )}
          {binary.reachability && binary.reachability.screens.some((x) => x.reach !== 'code') && (
            <Box px={4} py={3} borderTop="1px solid" borderColor="#F5F5F5">
              <Text fontSize="12px" fontWeight="600" mb={1} color="#B45309">
                Screens not opened by code ({binary.reachability.screens.filter((x) => x.reach !== 'code').length} of {binary.reachability.screens.length})
              </Text>
              <VStack align="stretch" spacing={0.5}>
                {binary.reachability.screens
                  .filter((x) => x.reach !== 'code')
                  .map((x) => (
                    <Text key={x.name} fontSize="11px" color="#374151">
                      <Text as="span" fontFamily="mono" fontWeight="600">{x.name}</Text> —{' '}
                      {x.reach === 'by-name' ? `created by name ("${x.byName}")` : x.reach === 'storyboard' ? 'only from a storyboard / nib' : 'nothing opens it'}
                      <Text as="span" color="#9CA3AF"> · {x.kind}</Text>
                    </Text>
                  ))}
              </VStack>
            </Box>
          )}
          {(binary.remoteCode?.length ?? 0) > 0 && (
            <Box px={4} py={3} borderTop="1px solid" borderColor="#F5F5F5">
              <Text fontSize="12px" fontWeight="600" mb={1} color="#B91C1C">
                Downloaded / interpreted code
              </Text>
              <VStack align="stretch" spacing={0.5}>
                {binary.remoteCode!.map((x) => (
                  <Text key={x.name} fontSize="11px" color="#374151">
                    <Text as="span" fontWeight="600">{x.name}</Text> — {x.why}
                    <Text as="span" color="#9CA3AF"> · {x.evidence}</Text>
                  </Text>
                ))}
              </VStack>
            </Box>
          )}
          {(binary.reviewGates?.length ?? 0) > 0 && (
            <Box px={4} py={3} borderTop="1px solid" borderColor="#F5F5F5">
              <Text fontSize="12px" fontWeight="600" mb={1} color="#B91C1C">
                Reviewer / region detection
              </Text>
              <VStack align="stretch" spacing={0.5}>
                {binary.reviewGates!.map((g) => (
                  <Text key={`${g.kind}-${g.value}`} fontSize="11px" color="#374151" wordBreak="break-all">
                    <Text as="span" fontFamily="mono" fontWeight="600">{g.value}</Text> — {g.why}
                    <Text as="span" color="#9CA3AF"> · {g.strength} · {g.files.join(', ')}</Text>
                  </Text>
                ))}
              </VStack>
            </Box>
          )}
          {(binary.endpoints?.length ?? 0) > 0 && (
            <Box px={4} py={3} borderTop="1px solid" borderColor="#F5F5F5">
              <Text fontSize="12px" fontWeight="600" mb={1}>
                Backend endpoints ({binary.endpoints!.length})
              </Text>
              <VStack align="stretch" spacing={0.5} maxH="220px" overflowY="auto">
                {binary.endpoints!.slice(0, 120).map((e) => (
                  <Text key={e.path} fontSize="11px" color="#374151" wordBreak="break-all">
                    <Text as="span" fontFamily="mono">{e.path}</Text>
                    {e.tags.length > 0 && <Text as="span" color="#B45309"> · {e.tags.join(', ')}</Text>}
                  </Text>
                ))}
              </VStack>
            </Box>
          )}
          {binary.assetNames && (
            <Box px={4} py={3} borderTop="1px solid" borderColor="#F5F5F5">
              <Text fontSize="12px" fontWeight="600" mb={1}>
                Bundled assets ({binary.assetNames.total})
              </Text>
              <VStack align="stretch" spacing={0.5}>
                {binary.assetNames.paymentAppLogos.length > 0 && (
                  <Text fontSize="11px" color="#B91C1C">Payment-app logos: <Text as="span" fontFamily="mono">{binary.assetNames.paymentAppLogos.join(', ')}</Text></Text>
                )}
                {binary.assetNames.otherBrands.length > 0 && (
                  <Text fontSize="11px" color="#B91C1C">Other brands: <Text as="span" fontFamily="mono">{binary.assetNames.otherBrands.map((x) => `${x.brand} (${x.files.join(', ')})`).join(' · ')}</Text></Text>
                )}
                {binary.assetNames.gamblingArt.length > 0 && (
                  <Text fontSize="11px" color="#B45309">Gambling art: <Text as="span" fontFamily="mono">{binary.assetNames.gamblingArt.join(', ')}</Text></Text>
                )}
                {binary.assetNames.topUpArt.length > 0 && (
                  <Text fontSize="11px" color="#B45309">Top-up / currency art: <Text as="span" fontFamily="mono">{binary.assetNames.topUpArt.join(', ')}</Text></Text>
                )}
                {binary.assetNames.randomNames > 0 && (
                  <Text fontSize="11px" color="#6B7280">{binary.assetNames.randomNames} random-looking asset names</Text>
                )}
                <Text fontSize="11px" fontFamily="mono" color="#9CA3AF" wordBreak="break-all">{binary.assetNames.sample.slice(0, 40).join(', ')}</Text>
              </VStack>
            </Box>
          )}
          {(binary.uiScripts?.length ?? 0) > 0 && (
            <Box px={4} py={3} borderTop="1px solid" borderColor="#F5F5F5">
              <Text fontSize="12px" fontWeight="600" mb={1}>
                On-screen text languages {binary.localizations?.length ? `(localized: ${binary.localizations.join(', ')})` : '(hard-coded, no .lproj)'}
              </Text>
              <VStack align="stretch" spacing={0.5}>
                {binary.uiScripts!.map((s) => (
                  <Text key={s.script} fontSize="11px" color="#374151">
                    <Text as="span" fontWeight="600">{s.script}</Text>: {s.samples.slice(0, 4).join(' · ')}
                    {s.payWords.length > 0 && <Text as="span" color="#B91C1C"> · payment words: {s.payWords.join(', ')}</Text>}
                  </Text>
                ))}
              </VStack>
            </Box>
          )}
          {(binary.extensions?.length ?? 0) > 0 && (
            <Box px={4} py={3} borderTop="1px solid" borderColor="#F5F5F5">
              <Text fontSize="12px" fontWeight="600" mb={1}>
                App extensions
              </Text>
              <VStack align="stretch" spacing={0.5}>
                {binary.extensions!.map((x) => (
                  <Text key={x.name} fontSize="11px" color="#374151">
                    <Text as="span" fontFamily="mono" fontWeight="600">{x.name}</Text> — {x.label}
                    <Text as="span" color="#9CA3AF"> · {x.bundleId} {x.version}({x.build})</Text>
                    {x.problems.length > 0 && <Text as="span" color="#B91C1C"> · {x.problems.join('; ')}</Text>}
                  </Text>
                ))}
              </VStack>
            </Box>
          )}
          {(binary.similarApps?.length ?? 0) > 0 && (
            <Box px={4} py={3} borderTop="1px solid" borderColor="#F5F5F5">
              <Text fontSize="12px" fontWeight="600" mb={1} color="#B91C1C">
                Look-alike apps you uploaded ({binary.similarApps!.length})
              </Text>
              <VStack align="stretch" spacing={0.5}>
                {binary.similarApps!.map((x) => (
                  <Text key={x.id} fontSize="11px" color="#374151">
                    <Text as="a" href={`/?r=${x.id}`} fontWeight="600" textDecoration="underline">
                      {x.appName}
                    </Text>
                    {x.bundleId ? ` (${x.bundleId})` : ''} — {Math.round(x.score * 100)} % · {x.reasons.join(', ')}
                  </Text>
                ))}
              </VStack>
            </Box>
          )}
          {binary.remoteConfig && (
            <Box px={4} py={3} borderTop="1px solid" borderColor="#F5F5F5">
              <Text fontSize="12px" fontWeight="600" mb={1}>
                Live Remote Config · {binary.remoteConfig.project}
              </Text>
              {binary.remoteConfig.error ? (
                <Text fontSize="11px" color="#B45309">{binary.remoteConfig.error}</Text>
              ) : (
                <Box overflowX="auto" maxH="320px" overflowY="auto">
                  <Table size="sm" variant="simple">
                    <Thead>
                      <Tr>
                        <Th fontSize="10px" px={2}>Key</Th>
                        <Th fontSize="10px" px={2}>US reviewer</Th>
                        <Th fontSize="10px" px={2}>India user</Th>
                      </Tr>
                    </Thead>
                    <Tbody>
                      {[...new Set([...Object.keys(binary.remoteConfig.us ?? {}), ...Object.keys(binary.remoteConfig.in ?? {})])].sort().map((k) => {
                        const diff = binary.remoteConfig!.differs.includes(k);
                        return (
                          <Tr key={k} bg={diff ? '#FEF2F2' : undefined}>
                            <Td fontSize="11px" fontFamily="mono" px={2}>{k}</Td>
                            <Td fontSize="11px" fontFamily="mono" px={2} maxW="220px" whiteSpace="normal" wordBreak="break-all">{(binary.remoteConfig!.us ?? {})[k] ?? '—'}</Td>
                            <Td fontSize="11px" fontFamily="mono" px={2} maxW="220px" whiteSpace="normal" wordBreak="break-all" color={diff ? '#B91C1C' : undefined}>{(binary.remoteConfig!.in ?? {})[k] ?? '—'}</Td>
                          </Tr>
                        );
                      })}
                    </Tbody>
                  </Table>
                </Box>
              )}
            </Box>
          )}
          {(binary.secrets?.length ?? 0) > 0 && (
            <Box px={4} py={3} borderTop="1px solid" borderColor="#F5F5F5">
              <Text fontSize="12px" fontWeight="600" mb={1} color="#B91C1C">
                Hard-coded credentials (masked)
              </Text>
              <VStack align="stretch" spacing={0.5}>
                {binary.secrets!.map((x) => (
                  <Text key={`${x.kind}${x.sample}`} fontSize="11px" color="#374151">
                    <Text as="span" fontWeight="600">{x.kind}</Text> <Text as="span" fontFamily="mono">{x.sample}</Text>
                    <Text as="span" color="#9CA3AF"> · {x.why} · {x.files.join(', ')}</Text>
                  </Text>
                ))}
              </VStack>
            </Box>
          )}
          {(binary.signedEntitlements || (binary.debugTools?.length ?? 0) > 0 || binary.sdks.some((s) => s.version)) && (
            <Box as="details" px={4} py={3} borderTop="1px solid" borderColor="#F5F5F5">
              <Text as="summary" fontSize="12px" fontWeight="600" cursor="pointer">
                Signing, SDK versions &amp; debug tools
              </Text>
              <VStack align="stretch" spacing={1} mt={2}>
                {binary.signedEntitlements && (
                  <Text fontSize="11px" color="#374151" wordBreak="break-all">
                    <Text as="span" fontWeight="600">Signed entitlements:</Text> {binary.signedEntitlements.keys.join(', ')}
                    {binary.signedEntitlements.notInProfile.length ? <Text as="span" color="#B91C1C"> · not in profile: {binary.signedEntitlements.notInProfile.join(', ')}</Text> : null}
                  </Text>
                )}
                {binary.sdks.some((s) => s.version) && (
                  <Text fontSize="11px" color="#374151" wordBreak="break-all">
                    <Text as="span" fontWeight="600">SDK versions:</Text>{' '}
                    {binary.sdks.filter((s) => s.version).map((s) => `${s.name} ${s.version}`).join(', ')}
                  </Text>
                )}
                {(binary.debugTools?.length ?? 0) > 0 && (
                  <Text fontSize="11px" color="#B91C1C">
                    <Text as="span" fontWeight="600">Debug tools:</Text> {binary.debugTools!.map((t) => `${t.name} (${t.evidence})`).join(', ')}
                  </Text>
                )}
              </VStack>
            </Box>
          )}
          {(binary.screens?.length ?? 0) > 0 && (
            <Box as="details" px={4} py={3} borderTop="1px solid" borderColor="#F5F5F5">
              <Text as="summary" fontSize="12px" fontWeight="600" cursor="pointer">
                Screens in the app ({binary.screens!.length})
              </Text>
              <VStack align="stretch" spacing={1} mt={2}>
                {(['uikit', 'swiftui', 'nib'] as const).map((k) => {
                  const xs = binary.screens!.filter((sc) => sc.kind === k);
                  return xs.length ? (
                    <Text key={k} fontSize="11px" fontFamily="mono" color="#374151" wordBreak="break-all">
                      <Text as="span" fontWeight="700">{k === 'uikit' ? 'UIKit' : k === 'swiftui' ? 'SwiftUI' : 'Nib / storyboard'}:</Text>{' '}
                      {xs.map((sc) => sc.name).join(', ')}
                    </Text>
                  ) : null;
                })}
              </VStack>
            </Box>
          )}
          {(binary.hermes?.length ?? 0) > 0 && (
            <Box px={4} py={3} borderTop="1px solid" borderColor="#F5F5F5">
              <Text fontSize="11px" color="#374151">
                React Native Hermes bundle decoded:{' '}
                {binary.hermes!.map((h) => `${h.file} (bytecode v${h.version}, ${h.strings} strings, ${h.identifiers} identifiers)`).join(' · ')}
              </Text>
            </Box>
          )}
          {(binary.configFlags?.length ?? 0) > 0 && (
            <Box px={4} py={3} borderTop="1px solid" borderColor="#F5F5F5">
              <Text fontSize="12px" fontWeight="600" mb={1.5} color="#B91C1C">
                Server-controlled switches ({binary.configFlags!.length})
              </Text>
              <VStack align="stretch" spacing={1.5}>
                {[...new Set(binary.configFlags!.map((f) => f.category))].map((cat) => (
                  <Flex key={cat} gap={2} align="baseline">
                    <Text fontSize="9px" fontWeight="700" textTransform="uppercase" px={1.5} borderRadius="3px" flexShrink={0} bg="#FEE2E2" color="#991B1B" minW="84px" textAlign="center">
                      {cat}
                    </Text>
                    <Text fontSize="11px" fontFamily="mono" color="#111827" wordBreak="break-all">
                      {binary.configFlags!
                        .filter((f) => f.category === cat)
                        .map((f) => (f.strength === 'strong' ? `${f.name}*` : f.name))
                        .join(', ')}
                    </Text>
                  </Flex>
                ))}
              </VStack>
              {binary.configFlags!.some((f) => f.owner) && (
                <Text fontSize="11px" color="#374151" mt={1.5}>
                  Config types:{' '}
                  <Text as="span" fontFamily="mono">
                    {[...new Set(binary.configFlags!.map((f) => f.owner).filter(Boolean))].join(', ')}
                  </Text>
                </Text>
              )}
              <Text fontSize="10px" color="#9CA3AF" mt={1.5}>
                Flag / config names compiled into the app (* = strong). The server decides their values at runtime.
              </Text>
            </Box>
          )}
          {(binary.identityNames?.length ?? 0) > 1 && (
            <Box px={4} py={3} borderTop="1px solid" borderColor="#F5F5F5">
              <Text fontSize="12px" fontWeight="600" mb={1}>
                Names this build uses for itself
              </Text>
              <Text fontSize="11px" fontFamily="mono" color="#374151" wordBreak="break-all">
                {[...new Set(binary.identityNames!.map((n) => n.name))]
                  .map((nm) => `${nm} (${binary.identityNames!.filter((n) => n.name === nm).length}×)`)
                  .join(' · ')}
              </Text>
            </Box>
          )}
          {(binary.paymentSignals?.length ?? 0) > 0 && (
            <Box px={4} py={3} borderTop="1px solid" borderColor="#F5F5F5">
              <Text fontSize="12px" fontWeight="600" mb={1.5} color="#B91C1C">
                Payment &amp; review-switch signals ({binary.paymentSignals!.length})
              </Text>
              <VStack align="stretch" spacing={1} maxH="360px" overflowY="auto">
                {binary.paymentSignals!.map((x) => (
                  <Flex key={`${x.kind}|${x.value}`} gap={2} align="baseline">
                    <Text
                      fontSize="9px"
                      fontWeight="700"
                      textTransform="uppercase"
                      px={1.5}
                      borderRadius="3px"
                      flexShrink={0}
                      bg={x.strength === 'strong' ? '#FEE2E2' : '#FEF3C7'}
                      color={x.strength === 'strong' ? '#991B1B' : '#92400E'}
                    >
                      {x.kind}
                    </Text>
                    <Text fontSize="11px" fontFamily="mono" color="#111827" wordBreak="break-all">
                      {x.value}{' '}
                      <Text as="span" color="#6B7280">
                        · {x.why} · {x.files.join(', ')}
                      </Text>
                    </Text>
                  </Flex>
                ))}
              </VStack>
            </Box>
          )}
          {(binary.webUrls?.length ?? 0) > 0 && (
            <Box as="details" px={4} py={3} borderTop="1px solid" borderColor="#F5F5F5">
              <Text as="summary" fontSize="12px" fontWeight="600" cursor="pointer">
                All non-SDK URLs in the build ({binary.webUrls!.length})
              </Text>
              <VStack align="stretch" spacing={0.5} mt={2} maxH="260px" overflowY="auto">
                {binary.webUrls!.map((u) => (
                  <Text key={u.url} fontSize="11px" fontFamily="mono" color="#4B5563" wordBreak="break-all">
                    {u.url} <Text as="span" color="#9CA3AF">· {u.files.join(', ')}</Text>
                  </Text>
                ))}
              </VStack>
            </Box>
          )}
          {binary.parseNotes.length > 0 && (
            <Text px={4} py={3} fontSize="12px" color="#D97706" borderTop="1px solid" borderColor="#F5F5F5">
              {binary.parseNotes.join(' · ')}
            </Text>
          )}
        </Box>
      )}

      <VStack align="stretch" spacing={4}>
        {ORDER.map((section) => {
          const all = checks.filter((c) => c.section === section);
          const rows = filter === 'all' ? all : all.filter((c) => c.status === filter);
          if (!rows.length) return null;
          const fails = all.filter((r) => r.status === 'fail').length;
          const warns = all.filter((r) => r.status === 'warn').length;
          return (
            <Box
              key={section}
              id={`sec-${section}`}
              scrollMarginTop="56px"
              border="1px solid"
              borderColor="#E5E5E5"
              borderRadius="8px"
              bg="white"
              overflow="hidden"
            >
              <Flex
                px={4}
                py={3}
                borderBottom="1px solid"
                borderColor="#E5E5E5"
                justify="space-between"
                align="center"
                gap={3}
              >
                <Box>
                  <Text fontSize="13px" fontWeight="600" letterSpacing="-0.01em">
                    {SECTION_META[section].label}
                  </Text>
                  <Text fontSize="12px" color="#A3A3A3" mt="1px">
                    {SECTION_META[section].blurb}
                  </Text>
                </Box>
                <Text fontSize="12px" color="#737373" whiteSpace="nowrap">
                  {fails ? `${fails} fail` : warns ? `${warns} warn` : `${rows.length} checks`}
                </Text>
              </Flex>
              <Box overflowX="auto">
                <Table size="sm" variant="simple">
                  <Thead>
                    <Tr>
                      <Th
                        w="72px"
                        fontSize="11px"
                        textTransform="none"
                        letterSpacing="0"
                        color="#A3A3A3"
                        fontWeight="500"
                        borderColor="#F5F5F5"
                        py={2}
                      >
                        Status
                      </Th>
                      <Th
                        fontSize="11px"
                        textTransform="none"
                        letterSpacing="0"
                        color="#A3A3A3"
                        fontWeight="500"
                        borderColor="#F5F5F5"
                        py={2}
                      >
                        Check
                      </Th>
                      <Th
                        w="100px"
                        fontSize="11px"
                        textTransform="none"
                        letterSpacing="0"
                        color="#A3A3A3"
                        fontWeight="500"
                        borderColor="#F5F5F5"
                        py={2}
                        display={{ base: 'none', md: 'table-cell' }}
                      >
                        Guideline
                      </Th>
                    </Tr>
                  </Thead>
                  <Tbody>
                    {rows.map((c) => (
                      <Tr key={c.id} id={`chk-${c.id}`} _hover={{ bg: '#FAFAFA' }} sx={{ scrollMarginTop: '64px' }}>
                        <Td borderColor="#F5F5F5" py={3} verticalAlign="top">
                          <StatusBadge status={c.status} />
                        </Td>
                        <Td borderColor="#F5F5F5" py={3} verticalAlign="top">
                          <Text fontSize="13px" fontWeight="500" color="#171717">
                            {c.title}
                          </Text>
                          <Text fontSize="12px" color="#737373" mt={1} lineHeight="1.45">
                            {c.detail}
                          </Text>
                          <Text
                            fontSize="11px"
                            color="#A3A3A3"
                            mt={1}
                            fontFamily="mono"
                            display={{ base: 'block', md: 'none' }}
                          >
                            {c.guideline} · {c.automatable}
                          </Text>
                        </Td>
                        <Td
                          borderColor="#F5F5F5"
                          py={3}
                          verticalAlign="top"
                          display={{ base: 'none', md: 'table-cell' }}
                        >
                          <Text fontSize="11px" fontFamily="mono" color="#737373">
                            {c.guideline}
                          </Text>
                          <Text fontSize="11px" color="#A3A3A3" mt={0.5}>
                            {c.automatable}
                          </Text>
                        </Td>
                      </Tr>
                    ))}
                  </Tbody>
                </Table>
              </Box>
            </Box>
          );
        })}
      </VStack>
    </Box>
  );
}

function StatCell({
  label,
  value,
  emphasis,
  hideMobile,
  tone,
  active,
  onClick,
}: {
  label: string;
  value: string;
  emphasis?: boolean;
  hideMobile?: boolean;
  tone?: string;
  active?: boolean;
  onClick?: () => void;
}) {
  const clickable = Boolean(onClick) && value !== '0';
  return (
    <Box
      px={4}
      py={3.5}
      borderRight="1px solid"
      borderColor="#E5E5E5"
      display={hideMobile ? { base: 'none', md: 'block' } : 'block'}
      _last={{ borderRight: 'none' }}
      position="relative"
      cursor={clickable ? 'pointer' : 'default'}
      onClick={clickable ? onClick : undefined}
      bg={active ? '#F9FAFB' : 'transparent'}
      _hover={clickable ? { bg: '#F9FAFB' } : undefined}
      transition="background 0.12s"
      role={clickable ? 'button' : undefined}
      aria-pressed={clickable ? active : undefined}
    >
      {active && <Box position="absolute" top={0} left={0} right={0} h="2px" bg={tone ?? '#171717'} />}
      <Text fontSize="11px" color="#A3A3A3" mb={1}>
        {label}
      </Text>
      <Text
        fontSize={emphasis ? '22px' : '18px'}
        fontWeight="600"
        letterSpacing="-0.03em"
        lineHeight="1"
        color={tone && Number(value) > 0 ? tone : '#171717'}
      >
        {value}
      </Text>
    </Box>
  );
}

function KeyVal({
  k,
  v,
  danger,
}: {
  k: string;
  v: string;
  danger?: boolean;
}) {
  return (
    <Box px={4} py={3} borderBottom="1px solid" borderColor="#F5F5F5">
      <Text fontSize="11px" color="#A3A3A3" mb={0.5}>
        {k}
      </Text>
      <Text fontSize="13px" color={danger ? '#DC2626' : '#171717'} wordBreak="break-word">
        {v}
      </Text>
    </Box>
  );
}
