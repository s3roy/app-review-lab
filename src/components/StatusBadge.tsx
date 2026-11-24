'use client';

import { Text } from '@chakra-ui/react';
import type { CheckStatus } from '@/lib/types';

const COLOR: Record<CheckStatus, string> = {
  pass: '#16A34A',
  warn: '#D97706',
  fail: '#DC2626',
  info: '#737373',
};

export function StatusBadge({ status }: { status: CheckStatus }) {
  return (
    <Text
      as="span"
      fontSize="12px"
      fontWeight="500"
      color={COLOR[status]}
      textTransform="capitalize"
    >
      {status}
    </Text>
  );
}
