'use client';

import { Box, Flex, Link, Text, VStack } from '@chakra-ui/react';

type Props = {
  children: React.ReactNode;
  view: 'submit' | 'report';
  onView: (v: 'submit' | 'report') => void;
  hasReport: boolean;
};

export function AppShell({ children, view, onView, hasReport }: Props) {
  return (
    <Flex minH="100vh" bg="#E8EAED">
      <Box
        as="aside"
        w="200px"
        flexShrink={0}
        bg="#111827"
        color="white"
        display={{ base: 'none', md: 'flex' }}
        flexDirection="column"
        py={3}
        px={2.5}
      >
        <Flex align="center" gap={2} px={2} mb={5} mt={1}>
          <Box
            w="18px"
            h="18px"
            borderRadius="4px"
            bg="#22D3EE"
            opacity={0.9}
          />
          <Box>
            <Text fontSize="12px" fontWeight="600" letterSpacing="-0.02em" lineHeight="1.15">
              App Review Lab
            </Text>
            <Text fontSize="10px" color="#9CA3AF" lineHeight="1.15" mt="1px">
              Preflight console
            </Text>
          </Box>
        </Flex>

        <Text
          px={2}
          mb={1}
          fontSize="10px"
          fontWeight="600"
          letterSpacing="0.08em"
          textTransform="uppercase"
          color="#6B7280"
        >
          Workspace
        </Text>
        <VStack align="stretch" spacing="2px">
          <NavItem active={view === 'submit'} onClick={() => onView('submit')}>
            New submission
          </NavItem>
          <NavItem
            active={view === 'report'}
            onClick={() => hasReport && onView('report')}
            disabled={!hasReport}
          >
            Latest report
          </NavItem>
        </VStack>

        <Box mt="auto" px={2} pt={3} borderTop="1px solid" borderColor="#1F2937">
          <Link
            href="https://developer.apple.com/app-store/review/guidelines/"
            isExternal
            fontSize="11px"
            color="#9CA3AF"
            _hover={{ color: 'white' }}
          >
            Apple guidelines ↗
          </Link>
        </Box>
      </Box>

      <Flex direction="column" flex="1" minW={0}>
        <Flex
          as="header"
          h="40px"
          align="center"
          justify="space-between"
          px={4}
          borderBottom="1px solid"
          borderColor="#D1D5DB"
          bg="#F3F4F6"
        >
          <Text fontSize="12px" color="#6B7280">
            {view === 'submit' ? 'Submission' : 'Report'}
            <Text as="span" color="#9CA3AF" mx={1.5}>
              /
            </Text>
            <Text as="span" color="#111827" fontWeight="500">
              {view === 'submit' ? 'Build metadata' : 'Guideline results'}
            </Text>
          </Text>
          <Text fontSize="11px" color="#9CA3AF" fontFamily="mono" display={{ base: 'none', sm: 'block' }}>
            Oct 2026
          </Text>
        </Flex>
        <Box
          flex="1"
          overflow="auto"
          bg="#E8EAED"
          backgroundImage="linear-gradient(180deg, #EEF0F3 0%, #E8EAED 120px)"
        >
          {children}
        </Box>
      </Flex>
    </Flex>
  );
}

function NavItem({
  children,
  active,
  onClick,
  disabled,
}: {
  children: React.ReactNode;
  active?: boolean;
  onClick?: () => void;
  disabled?: boolean;
}) {
  return (
    <Box
      as="button"
      type="button"
      onClick={disabled ? undefined : onClick}
      textAlign="left"
      px={2}
      py="6px"
      borderRadius="5px"
      fontSize="12px"
      fontWeight={active ? '500' : '400'}
      color={disabled ? '#4B5563' : active ? 'white' : '#D1D5DB'}
      bg={active ? '#1F2937' : 'transparent'}
      cursor={disabled ? 'not-allowed' : 'pointer'}
      _hover={disabled ? undefined : { bg: '#1F2937', color: 'white' }}
    >
      {children}
    </Box>
  );
}
