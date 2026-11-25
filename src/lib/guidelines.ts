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

/** App Store age ratings since the 2025 update (13+ / 16+ / 18+ replace 12+ / 17+). */
export const AGE_RATINGS = ['4+', '9+', '13+', '16+', '18+'] as const;
/** Rank for comparisons; legacy 12+ / 17+ map onto 13+ / 18+. */
export const AGE_RANK: Record<string, number> = { '4+': 0, '9+': 1, '12+': 2, '13+': 2, '16+': 3, '17+': 4, '18+': 4 };
