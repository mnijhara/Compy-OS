import React from 'react';

interface BrandLogoProps {
  size?: 'sm' | 'md' | 'lg';
  showWordmark?: boolean;
  className?: string;
}

const ICON_SIZES = {
  sm: 'h-6 w-6',
  md: 'h-7 w-7',
  lg: 'h-8 w-8',
};

const TEXT_SIZES = {
  sm: 'text-[15px]',
  md: 'text-base',
  lg: 'text-lg',
};

export function BrandLogo({
  size = 'md',
  showWordmark = true,
  className = '',
}: BrandLogoProps) {
  const gradId = React.useId();
  return (
    <span className={`inline-flex items-center gap-2.5 whitespace-nowrap ${className}`}>
      <svg
        viewBox="0 0 36 36"
        fill="none"
        xmlns="http://www.w3.org/2000/svg"
        className={`${ICON_SIZES[size]} shrink-0`}
        aria-hidden="true"
      >
        <defs>
          <linearGradient id={gradId} x1="2" y1="2" x2="34" y2="34" gradientUnits="userSpaceOnUse">
            <stop offset="0%" stopColor="#1D4ED8" />
            <stop offset="65%" stopColor="#3730A3" />
            <stop offset="100%" stopColor="#0F766E" />
          </linearGradient>
        </defs>
        <rect x="1.5" y="1.5" width="33" height="33" rx="9" fill={`url(#${gradId})`} />
        <rect x="2.25" y="2.25" width="31.5" height="31.5" rx="8.25" stroke="white" strokeOpacity="0.24" strokeWidth="1" />
        {/* Architectural shield + OS frame with precision compliance check */}
        <path
          d="M18 7.5L26.5 10.9V17.4C26.5 22.85 22.88 26.85 18 28.6C13.12 26.85 9.5 22.85 9.5 17.4V10.9L18 7.5Z"
          stroke="white"
          strokeWidth="2"
          strokeLinejoin="round"
        />
        <path
          d="M14.1 18.05L16.75 20.7L22.25 14.9"
          stroke="#A7F3D0"
          strokeWidth="2.35"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
      </svg>
      {showWordmark && (
        <span
          className={`${TEXT_SIZES[size]} font-display font-bold tracking-tight leading-none text-[#0F172A]`}
        >
          Comply{' '}
          <span className="font-semibold text-[#1D4ED8] tracking-[0.02em]">OS</span>
        </span>
      )}
    </span>
  );
}
