'use client';

import { ChakraProvider, extendTheme } from '@chakra-ui/react';

const theme = extendTheme({
  fonts: {
    heading: 'var(--font-geist-sans), ui-sans-serif, system-ui, sans-serif',
    body: 'var(--font-geist-sans), ui-sans-serif, system-ui, sans-serif',
    mono: 'var(--font-geist-mono), ui-monospace, monospace',
  },
  colors: {
    gray: {
      50: '#FAFAFA',
      100: '#F5F5F5',
      200: '#E5E5E5',
      300: '#D4D4D4',
      400: '#A3A3A3',
      500: '#737373',
      600: '#525252',
      700: '#404040',
      800: '#262626',
      900: '#171717',
      950: '#0A0A0A',
    },
  },
  styles: {
    global: {
      'html, body': {
        bg: '#FAFAFA',
        color: '#171717',
        WebkitFontSmoothing: 'antialiased',
      },
      '::selection': {
        bg: '#E5E5E5',
      },
    },
  },
  components: {
    Button: {
      baseStyle: {
        fontWeight: '500',
        borderRadius: '6px',
        fontSize: '13px',
      },
      sizes: {
        md: { h: '32px', px: '12px', fontSize: '13px' },
        lg: { h: '36px', px: '14px', fontSize: '13px' },
      },
      variants: {
        solid: {
          bg: '#171717',
          color: 'white',
          _hover: { bg: '#262626', _disabled: { bg: '#171717' } },
          _active: { bg: '#0A0A0A' },
        },
        outline: {
          border: '1px solid',
          borderColor: '#E5E5E5',
          bg: 'white',
          color: '#171717',
          _hover: { bg: '#FAFAFA', borderColor: '#D4D4D4' },
        },
        ghost: {
          color: '#525252',
          _hover: { bg: '#F5F5F5' },
        },
      },
    },
    Input: {
      sizes: {
        md: { field: { h: '36px', fontSize: '13px', px: '12px' } },
      },
      variants: {
        outline: {
          field: {
            bg: 'white',
            borderColor: '#E5E5E5',
            borderRadius: '6px',
            color: '#171717',
            _hover: { borderColor: '#D4D4D4' },
            _focus: {
              borderColor: '#171717',
              boxShadow: '0 0 0 1px #171717',
            },
            _placeholder: { color: '#A3A3A3' },
          },
        },
      },
      defaultProps: { variant: 'outline', size: 'md' },
    },
    Select: {
      sizes: {
        md: { field: { h: '36px', fontSize: '13px', px: '12px' } },
      },
      variants: {
        outline: {
          field: {
            bg: 'white',
            borderColor: '#E5E5E5',
            borderRadius: '6px',
            _hover: { borderColor: '#D4D4D4' },
            _focus: {
              borderColor: '#171717',
              boxShadow: '0 0 0 1px #171717',
            },
          },
        },
      },
      defaultProps: { variant: 'outline', size: 'md' },
    },
    FormLabel: {
      baseStyle: {
        fontSize: '12px',
        fontWeight: '500',
        color: '#525252',
        mb: '6px',
      },
    },
    Checkbox: {
      baseStyle: {
        control: {
          w: '14px',
          h: '14px',
          borderRadius: '3px',
          borderColor: '#D4D4D4',
          _checked: {
            bg: '#171717',
            borderColor: '#171717',
            _hover: { bg: '#262626', borderColor: '#262626' },
          },
        },
        label: { fontSize: '13px', color: '#404040', ml: '8px' },
      },
    },
  },
});

export function Providers({ children }: { children: React.ReactNode }) {
  return <ChakraProvider theme={theme}>{children}</ChakraProvider>;
}
