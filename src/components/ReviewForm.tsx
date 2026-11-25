'use client';

import { useEffect, useRef, useState } from 'react';
import {
  Box,
  Button,
  Checkbox,
  Collapse,
  Flex,
  FormControl,
  FormLabel,
  Grid,
  Input,
  Select,
  SimpleGrid,
  Text,
  VStack,
  useToast,
} from '@chakra-ui/react';
import { AGE_RATINGS, CATEGORIES } from '@/lib/guidelines';
import type { FixtureMeta } from '@/lib/fixtures';
import type { AnalyzeResponse } from '@/lib/types';
import { filesFromDrop, filesFromFolderInput, uploadToStorage, zipFolder } from '@/lib/client-upload';

type Props = {
  onResult: (r: AnalyzeResponse) => void;
  busy: boolean;
  setBusy: (v: boolean) => void;
  pendingFixture?: FixtureMeta | null;
  onFixtureConsumed?: () => void;
};

const FLAGS: { name: string; label: string; code: string }[] = [
  { name: 'hasUgc', label: 'User-generated content', code: '1.2' },
  { name: 'kidsCategory', label: 'Kids Category', code: '1.3' },
  { name: 'hasIap', label: 'In-App Purchase', code: '3.1.1' },
  { name: 'hasExternalPayments', label: 'External payments', code: '3.1.1' },
  { name: 'hasThirdPartyLogin', label: 'Third-party social login', code: '4.8' },
  { name: 'hasSignInWithApple', label: 'Sign in with Apple', code: '4.8' },
  { name: 'medicalClaims', label: 'Medical claims', code: '1.4' },
  { name: 'cryptoFeatures', label: 'Crypto features', code: '3.1.5' },
  { name: 'fetchRemoteConfig', label: 'Fetch live Remote Config (own app)', code: 'live' },
];

export function ReviewForm({
  onResult,
  busy,
  setBusy,
  pendingFixture,
  onFixtureConsumed,
}: Props) {
  const toast = useToast();
  const formRef = useRef<HTMLFormElement>(null);
  const fileRef = useRef<HTMLInputElement>(null);
  const folderRef = useRef<HTMLInputElement>(null);
  const [file, setFile] = useState<File | null>(null);
  const [fileName, setFileName] = useState<string | null>(null);
  const [phase, setPhase] = useState<string | null>(null);
  const [dragging, setDragging] = useState(false);

  function pickFile(f: File | null) {
    setFile(f);
    setFileName(f ? f.name : null);
  }

  async function pickFolder(files: Parameters<typeof zipFolder>[0]) {
    try {
      setPhase('Zipping .xcarchive…');
      const zipped = await zipFolder(files);
      pickFile(zipped);
    } catch (e) {
      toast({
        title: 'Not an .xcarchive',
        description: e instanceof Error ? e.message : 'Error',
        status: 'error',
        position: 'bottom-right',
      });
    } finally {
      setPhase(null);
    }
  }
  const [hasLogin, setHasLogin] = useState(false);
  const [flagState, setFlagState] = useState<Record<string, boolean>>({});
  const [appName, setAppName] = useState('');

  useEffect(() => {
    if (!pendingFixture) return;
    let cancelled = false;
    (async () => {
      try {
        const res = await fetch(`/fixtures/${pendingFixture.file}`);
        if (!res.ok) throw new Error('Fixture download failed');
        const blob = await res.blob();
        if (cancelled) return;
        const file = new File([blob], pendingFixture.file, {
          type: 'application/octet-stream',
        });
        pickFile(file);
        setAppName(pendingFixture.file.replace(/\.(ipa|zip)$/i, '').slice(0, 30));
        const next: Record<string, boolean> = {};
        for (const f of FLAGS) next[f.name] = Boolean(pendingFixture.flags?.[f.name as keyof typeof pendingFixture.flags]);
        // defaults from flags object
        if (pendingFixture.flags) {
          for (const [k, v] of Object.entries(pendingFixture.flags)) {
            if (k === 'hasLogin') setHasLogin(Boolean(v));
            else next[k] = Boolean(v);
          }
        }
        setFlagState(next);
        onFixtureConsumed?.();
        toast({
          title: 'Fixture loaded',
          description: pendingFixture.file,
          status: 'success',
          duration: 2000,
          position: 'bottom-right',
        });
      } catch (e) {
        toast({
          title: 'Could not load fixture',
          description: e instanceof Error ? e.message : 'Error',
          status: 'error',
          position: 'bottom-right',
        });
        onFixtureConsumed?.();
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [pendingFixture, onFixtureConsumed, toast]);

  async function onSubmit(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    setBusy(true);
    try {
      const fd = new FormData(e.currentTarget);
      if (file) {
        const mb = (file.size / (1024 * 1024)).toFixed(1);
        setPhase(`Uploading ${mb} MB…`);
        const blobPath = await uploadToStorage(file, (pct) => setPhase(`Uploading ${mb} MB · ${Math.round(pct)}%`));
        fd.set('blobPath', blobPath);
        setPhase('Analyzing…');
      }
      fd.set('hasLogin', hasLogin ? 'true' : 'false');
      for (const { name } of FLAGS) {
        fd.set(name, flagState[name] ? 'true' : 'false');
      }
      const res = await fetch('/api/analyze', { method: 'POST', body: fd });
      const json = (await res.json()) as AnalyzeResponse & { error?: string };
      if (!res.ok || !json.ok) throw new Error(json.error || 'Analyze failed');
      onResult(json);
    } catch (err) {
      toast({
        title: 'Analyze failed',
        description: err instanceof Error ? err.message : 'Unknown error',
        status: 'error',
        duration: 4000,
        position: 'bottom-right',
      });
    } finally {
      setBusy(false);
      setPhase(null);
    }
  }

  return (
    <Box as="form" ref={formRef} onSubmit={onSubmit}>
      <Flex align="center" justify="space-between" gap={3} mb={3}>
        <Box>
          <Text fontSize="15px" fontWeight="600" letterSpacing="-0.02em" color="#111827">
            New submission
          </Text>
          <Text fontSize="12px" color="#6B7280">
            Metadata + optional .ipa / .xcarchive · pick a sample on the right to test
          </Text>
        </Box>
        <Button type="submit" size="md" h="32px" isLoading={busy || !!phase} loadingText={phase ?? 'Running…'}>
          Run review
        </Button>
      </Flex>

      <VStack
        align="stretch"
        spacing={0}
        border="1px solid"
        borderColor="#D1D5DB"
        borderRadius="8px"
        bg="white"
        overflow="hidden"
      >
        <Section title="App">
          <SimpleGrid columns={{ base: 1, sm: 2 }} spacing={3}>
            <FormControl isRequired>
              <FormLabel>Name</FormLabel>
              <Input
                name="appName"
                value={appName}
                onChange={(e) => setAppName(e.target.value)}
                placeholder="App name"
                maxLength={40}
              />
            </FormControl>
            <FormControl>
              <FormLabel>Bundle ID</FormLabel>
              <Input name="bundleId" placeholder="com.company.app" fontFamily="mono" fontSize="12px" />
            </FormControl>
            <FormControl>
              <FormLabel>Support URL</FormLabel>
              <Input name="supportUrl" placeholder="https://" type="url" defaultValue="https://example.com/support" />
            </FormControl>
            <FormControl>
              <FormLabel>Category</FormLabel>
              <Select name="category" defaultValue="Utilities">
                {CATEGORIES.map((c) => (
                  <option key={c} value={c}>
                    {c}
                  </option>
                ))}
              </Select>
            </FormControl>
            <FormControl>
              <FormLabel>Age rating</FormLabel>
              <Select name="ageRating" defaultValue="4+">
                {AGE_RATINGS.map((a) => (
                  <option key={a} value={a}>
                    {a}
                  </option>
                ))}
              </Select>
            </FormControl>
          </SimpleGrid>
        </Section>

        <Section title="Binary">
          <Flex
            border="1px dashed"
            borderColor={dragging ? '#0E7490' : '#9CA3AF'}
            borderRadius="6px"
            px={3}
            py={2.5}
            cursor="pointer"
            bg={dragging ? '#ECFEFF' : '#F3F4F6'}
            align="center"
            justify="space-between"
            gap={3}
            onClick={() => fileRef.current?.click()}
            onDragOver={(ev) => {
              ev.preventDefault();
              setDragging(true);
            }}
            onDragLeave={() => setDragging(false)}
            onDrop={async (ev) => {
              ev.preventDefault();
              setDragging(false);
              const { folder, file: dropped } = await filesFromDrop(ev.dataTransfer);
              if (folder) await pickFolder(folder);
              else if (dropped) pickFile(dropped);
            }}
            _hover={{ borderColor: '#6B7280', bg: '#EEF2F7' }}
          >
            <input
              ref={fileRef}
              type="file"
              accept=".ipa,.zip"
              hidden
              onChange={(ev) => pickFile(ev.target.files?.[0] ?? null)}
            />
            <input
              ref={folderRef}
              type="file"
              hidden
              multiple
              {...({ webkitdirectory: '', directory: '' } as Record<string, string>)}
              onChange={(ev) => {
                if (ev.target.files?.length) void pickFolder(filesFromFolderInput(ev.target.files));
                ev.target.value = '';
              }}
            />
            <Box minW={0}>
              <Text fontSize="12px" fontWeight="500" color="#111827" noOfLines={1}>
                {phase ?? fileName ?? 'Drop .ipa, zipped .xcarchive, or .xcarchive folder'}
              </Text>
              <Text fontSize="11px" color="#6B7280">
                {file ? `${(file.size / (1024 * 1024)).toFixed(1)} MB · ` : ''}Privacy manifest · usage strings · SDK heuristics
              </Text>
            </Box>
            <Flex gap={3} flexShrink={0}>
              <Text
                fontSize="11px"
                color="#0E7490"
                fontWeight="600"
                onClick={(ev) => {
                  ev.stopPropagation();
                  folderRef.current?.click();
                }}
              >
                Folder
              </Text>
              <Text fontSize="11px" color="#0E7490" fontWeight="600">
                Browse
              </Text>
            </Flex>
          </Flex>
        </Section>

        <Section title="Access">
          <Checkbox isChecked={hasLogin} onChange={(e) => setHasLogin(e.target.checked)}>
            Requires login
          </Checkbox>
          <Collapse in={hasLogin} animateOpacity>
            <SimpleGrid columns={{ base: 1, sm: 2 }} spacing={3} mt={3}>
              <FormControl isRequired={hasLogin}>
                <FormLabel>Demo account</FormLabel>
                <Input name="demoAccount" placeholder="reviewer@example.com" />
              </FormControl>
              <FormControl isRequired={hasLogin}>
                <FormLabel>Demo password</FormLabel>
                <Input name="demoPassword" type="password" placeholder="Password" />
              </FormControl>
            </SimpleGrid>
          </Collapse>
        </Section>

        <Section title="Features" last>
          <Grid templateColumns={{ base: '1fr', sm: '1fr 1fr' }} gap={0} columnGap={4}>
            {FLAGS.map((f, i) => (
              <Flex
                key={f.name}
                as="label"
                align="center"
                justify="space-between"
                gap={2}
                py="6px"
                borderTop={i > 0 ? { base: '1px solid', sm: i > 1 ? '1px solid' : 'none' } : undefined}
                borderColor="#F3F4F6"
                cursor="pointer"
              >
                <Flex align="center" minW={0}>
                  <Checkbox
                    isChecked={Boolean(flagState[f.name])}
                    onChange={(e) =>
                      setFlagState((s) => ({ ...s, [f.name]: e.target.checked }))
                    }
                  />
                  <Text fontSize="12px" color="#374151" ml={1} noOfLines={1}>
                    {f.label}
                  </Text>
                </Flex>
                <Text fontFamily="mono" fontSize="10px" color="#9CA3AF">
                  {f.code}
                </Text>
              </Flex>
            ))}
          </Grid>
        </Section>
      </VStack>
    </Box>
  );
}

function Section({
  title,
  children,
  last,
}: {
  title: string;
  children: React.ReactNode;
  last?: boolean;
}) {
  return (
    <Box px={3.5} py={3} borderBottom={last ? 'none' : '1px solid'} borderColor="#E5E7EB">
      <Text fontSize="11px" fontWeight="600" color="#6B7280" mb={2.5} letterSpacing="0.04em" textTransform="uppercase">
        {title}
      </Text>
      {children}
    </Box>
  );
}
