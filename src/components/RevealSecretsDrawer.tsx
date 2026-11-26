'use client';

import {
  Badge,
  Box,
  Button,
  Drawer,
  DrawerBody,
  DrawerCloseButton,
  DrawerContent,
  DrawerHeader,
  DrawerOverlay,
  Flex,
  HStack,
  Tab,
  TabList,
  TabPanel,
  TabPanels,
  Tabs,
  Text,
  UnorderedList,
  ListItem,
  VStack,
  useDisclosure,
  useToast,
} from '@chakra-ui/react';
import { download } from '@/lib/report-export';
import { revealGuide, type RevealMethod, type SwiftConfidential } from '@/lib/swift-confidential';

const TECH_LABEL: Record<string, string> = {
  randomization: 'byte-shuffle',
  encryption: 'encrypt',
  compression: 'compress',
};

function CmdBlock({ cmd }: { cmd: string }) {
  const toast = useToast();
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(cmd);
      toast({ title: 'Copied', status: 'success', duration: 1200 });
    } catch {
      toast({ title: 'Copy failed', status: 'error', duration: 1500 });
    }
  };
  return (
    <Flex mt={1.5} align="stretch" gap={2} bg="#0F172A" borderRadius="6px" px={3} py={2}>
      <Box
        as="pre"
        flex="1"
        minW={0}
        color="#E2E8F0"
        fontSize="12px"
        fontFamily="ui-monospace, monospace"
        overflowX="auto"
        whiteSpace="pre"
        m={0}
      >
        {cmd}
      </Box>
      <Button
        size="xs"
        variant="outline"
        color="#E2E8F0"
        borderColor="#334155"
        _hover={{ bg: '#1E293B' }}
        onClick={copy}
        flexShrink={0}
        alignSelf="flex-start"
      >
        Copy
      </Button>
    </Flex>
  );
}

function MethodPanel({ m }: { m: RevealMethod }) {
  const toast = useToast();
  return (
    <VStack align="stretch" spacing={3} pt={1}>
      <Text fontSize="13px" color="#334155" lineHeight="1.6">
        {m.when}
      </Text>
      <Box>
        <Text fontSize="11px" fontWeight="700" color="#64748B" textTransform="uppercase" letterSpacing="0.03em">
          You need
        </Text>
        <Text fontSize="13px" color="#334155">
          {m.needs.join(' · ')}
        </Text>
      </Box>
      <Box as="ol" style={{ counterReset: 'step' }}>
        {m.steps.map((s, i) => (
          <Flex key={i} gap={3} mb={3} align="flex-start">
            <Flex
              flexShrink={0}
              w="22px"
              h="22px"
              mt="1px"
              borderRadius="full"
              bg="#1E3A8A"
              color="white"
              fontSize="12px"
              fontWeight="700"
              align="center"
              justify="center"
            >
              {i + 1}
            </Flex>
            <Box flex="1">
              <Text fontSize="13px" color="#1F2937" lineHeight="1.6">
                {s.text}
              </Text>
              {s.cmd && <CmdBlock cmd={s.cmd} />}
            </Box>
          </Flex>
        ))}
      </Box>
      {m.file && (
        <HStack>
          <Button
            size="sm"
            colorScheme="blue"
            onClick={() => {
              download(m.file!.name, m.file!.body, 'text/javascript');
              toast({ title: `Saved ${m.file!.name}`, status: 'success', duration: 1500 });
            }}
          >
            Download {m.file.name}
          </Button>
        </HStack>
      )}
    </VStack>
  );
}

export function RevealSecretsDrawer({ sc, bundleId }: { sc: SwiftConfidential; bundleId?: string }) {
  const { isOpen, onOpen, onClose } = useDisclosure();
  const methods = revealGuide(bundleId);
  const techniques = sc.techniques.map((t) => TECH_LABEL[t]).join(' + ');

  return (
    <>
      <Box border="1px solid" borderColor="#BFDBFE" bg="#EFF6FF" borderRadius="8px" px={4} py={3} mb={4}>
        <Flex justify="space-between" align="center" gap={3} wrap="wrap">
          <Box flex="1" minW="260px">
            <Text fontSize="13px" fontWeight="700" color="#1E3A8A">
              Hidden string literals (swift-confidential)
            </Text>
            <Text fontSize="12px" color="#334155" mt={1} lineHeight="1.6">
              Selected literals (API keys, hosts, maybe a payment URL) are stored obfuscated with{' '}
              <b>{techniques}</b>
              {sc.cryptoAlgorithms.length ? ` (${sc.cryptoAlgorithms.join(', ')})` : ''} and decoded at runtime. They
              can&apos;t be read from the file — but the app decodes them for you, so you can print the plain values.
            </Text>
          </Box>
          <Button colorScheme="blue" size="sm" onClick={onOpen} flexShrink={0}>
            How to reveal them →
          </Button>
        </Flex>
      </Box>

      <Drawer isOpen={isOpen} onClose={onClose} size="lg" placement="right">
        <DrawerOverlay />
        <DrawerContent>
          <DrawerCloseButton />
          <DrawerHeader borderBottomWidth="1px">
            <Text fontSize="16px">Reveal hidden strings</Text>
            <Text fontSize="12px" fontWeight="400" color="#64748B" mt={0.5}>
              {techniques}
              {sc.cryptoAlgorithms.length ? ` · ${sc.cryptoAlgorithms.join(', ')}` : ''}
            </Text>
          </DrawerHeader>
          <DrawerBody>
            <Text fontSize="13px" color="#475569" lineHeight="1.6" mb={3}>
              The app holds the key and decodes each secret the moment it uses it. Rather than guess the bytes, we let
              the app decode and read the result. Pick the method that fits what you have. Everything runs locally —
              nothing leaves your machine.
            </Text>
            <Tabs variant="soft-rounded" colorScheme="blue" size="sm">
              <TabList mb={3} gap={2}>
                {methods.map((m) => (
                  <Tab key={m.id} fontSize="13px">
                    {m.id === 'lldb' ? 'Own app' : 'Frida'}
                    {m.best && (
                      <Badge ml={2} colorScheme="green" fontSize="9px">
                        best
                      </Badge>
                    )}
                  </Tab>
                ))}
              </TabList>
              <TabPanels>
                {methods.map((m) => (
                  <TabPanel key={m.id} px={0}>
                    <MethodPanel m={m} />
                  </TabPanel>
                ))}
              </TabPanels>
            </Tabs>
            <Box mt={5} pt={4} borderTop="1px solid" borderColor="#E5E7EB">
              <Text fontSize="11px" color="#94A3B8" lineHeight="1.6">
                Why not auto-decode here? The step order and cipher are compiled into the app as code, and the enum /
                property names are stripped from the binary, so there is no record to decode against from the file
                alone. Running the app&apos;s own decoder is both simpler and exact.
              </Text>
            </Box>
          </DrawerBody>
        </DrawerContent>
      </Drawer>
    </>
  );
}
