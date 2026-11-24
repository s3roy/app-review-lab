'use client';

import { Box, Button, Flex, Link, Text, VStack } from '@chakra-ui/react';
import { FIXTURES, type FixtureMeta } from '@/lib/fixtures';

type Props = {
  onPick: (f: FixtureMeta) => void;
  activeFile?: string | null;
};

export function FixturesPanel({ onPick, activeFile }: Props) {
  return (
    <Box
      border="1px solid"
      borderColor="#D1D5DB"
      borderRadius="8px"
      bg="#F9FAFB"
      overflow="hidden"
      h="100%"
      display="flex"
      flexDirection="column"
    >
      <Box px={3} py={2.5} borderBottom="1px solid" borderColor="#E5E7EB" bg="#F3F4F6">
        <Text fontSize="12px" fontWeight="600" color="#111827">
          Sample builds
        </Text>
        <Text fontSize="11px" color="#6B7280" mt="2px" lineHeight="1.35">
          {FIXTURES.length} dummy IPAs — click to load into the form, or download.
        </Text>
      </Box>
      <VStack align="stretch" spacing={0} overflowY="auto" flex="1" maxH={{ base: '280px', xl: 'none' }}>
        {FIXTURES.map((f) => {
          const active = activeFile === f.file;
          return (
            <Flex
              key={f.file}
              px={3}
              py={2}
              gap={2}
              align="flex-start"
              borderBottom="1px solid"
              borderColor="#E5E7EB"
              bg={active ? '#ECFEFF' : 'transparent'}
              _hover={{ bg: active ? '#ECFEFF' : '#F3F4F6' }}
            >
              <Box flex="1" minW={0}>
                <Text fontSize="11px" fontFamily="mono" color="#0E7490" noOfLines={1}>
                  {f.file}
                </Text>
                <Text fontSize="11px" color="#4B5563" noOfLines={2} lineHeight="1.35" mt="1px">
                  {f.note}
                </Text>
                <Text fontSize="10px" color="#9CA3AF" mt="2px">
                  {f.expect}
                </Text>
              </Box>
              <VStack spacing="4px" flexShrink={0}>
                <Button size="xs" h="22px" fontSize="10px" onClick={() => onPick(f)}>
                  Use
                </Button>
                <Link
                  href={`/fixtures/${f.file}`}
                  download
                  fontSize="10px"
                  color="#6B7280"
                  _hover={{ color: '#111827' }}
                >
                  ↓
                </Link>
              </VStack>
            </Flex>
          );
        })}
      </VStack>
    </Box>
  );
}
