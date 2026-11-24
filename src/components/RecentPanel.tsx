'use client';

import { Box, Flex, Text, VStack } from '@chakra-ui/react';

export type Row = {
  id: string;
  appName: string;
  score: number;
  verdict?: string;
  at: string;
  sub?: string;
};

const DOT: Record<string, string> = { 'likely-reject': '#DC2626', 'needs-attention': '#D97706', ready: '#059669' };

export function RecentPanel({ title, blurb, rows, onOpen }: { title: string; blurb: string; rows: Row[]; onOpen: (id: string) => void }) {
  if (!rows.length) return null;
  return (
    <Box border="1px solid" borderColor="#D1D5DB" borderRadius="8px" bg="white" overflow="hidden" mb={3}>
      <Box px={3} py={2.5} borderBottom="1px solid" borderColor="#E5E7EB" bg="#F3F4F6">
        <Text fontSize="12px" fontWeight="600" color="#111827">
          {title}
        </Text>
        <Text fontSize="11px" color="#6B7280" mt="2px">
          {blurb}
        </Text>
      </Box>
      <VStack align="stretch" spacing={0} maxH="320px" overflowY="auto">
        {rows.map((r) => (
          <Flex
            key={r.id}
            as="button"
            px={3}
            py={2}
            gap={2}
            align="center"
            textAlign="left"
            borderTop="1px solid"
            borderColor="#F3F4F6"
            _hover={{ bg: '#F9FAFB' }}
            onClick={() => onOpen(r.id)}
          >
            <Box w="8px" h="8px" borderRadius="full" bg={DOT[r.verdict ?? ''] ?? '#9CA3AF'} flexShrink={0} />
            <Box minW={0} flex="1">
              <Text fontSize="12px" fontWeight="500" noOfLines={1}>
                {r.appName}
              </Text>
              <Text fontSize="10px" color="#6B7280" noOfLines={1}>
                {new Date(r.at).toLocaleString()}
                {r.sub ? ` · ${r.sub}` : ''}
              </Text>
            </Box>
            <Text fontSize="12px" fontFamily="mono" fontWeight="600" color="#374151">
              {r.score}
            </Text>
          </Flex>
        ))}
      </VStack>
    </Box>
  );
}
