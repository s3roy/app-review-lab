import type { GuidelineSection } from './types';

export const SECTION_META: Record<
  GuidelineSection,
  { label: string; color: string; blurb: string }
> = {
  safety: {
    label: '1. Safety',
    color: 'red',
    blurb: 'Content, kids, physical harm, developer contact, data security.',
  },
  performance: {
    label: '2. Performance',
    color: 'orange',
    blurb: 'Completeness, metadata, hardware, software / API requirements.',
  },
  business: {
    label: '3. Business',
    color: 'purple',
    blurb: 'In-app purchase, subscriptions, other purchase methods, crypto.',
  },
  design: {
    label: '4. Design',
    color: 'teal',
    blurb: 'Copycats, minimum functionality, spam, login services, Apple Pay.',
  },
  legal: {
    label: '5. Legal',
    color: 'blue',
    blurb: 'Privacy manifests, permission strings, tracking, local law.',
  },
};

export const CATEGORIES = [
  'Utilities',
  'Productivity',
  'Lifestyle',
  'Finance',
  'Health & Fitness',
  'Medical',
  'Social Networking',
  'Entertainment',
  'Games',
  'Education',
  'Business',
  'Photo & Video',
  'News',
  'Reference',
] as const;

export const AGE_RATINGS = ['4+', '9+', '12+', '17+'] as const;
