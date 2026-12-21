import React from 'react';

/**
 * Bespoke geometric cfcat mark: twin angular cat ears framing a crisp signal node.
 */
export const BrandMark: React.FC<{ size?: number }> = ({ size = 24 }) => (
  <svg
    width={size}
    height={size}
    viewBox="0 0 24 24"
    fill="none"
    aria-hidden="true"
    style={{ display: 'block', flexShrink: 0 }}
  >
    <path
      d="M3.5 19.5V5.5L8.75 10.25H15.25L20.5 5.5V19.5H3.5Z"
      stroke="#0F172A"
      strokeWidth="1.75"
      strokeLinejoin="miter"
    />
    <rect x="8.25" y="13.25" width="2.25" height="2.25" fill="#0047AB" />
    <rect x="13.5" y="13.25" width="2.25" height="2.25" fill="#0047AB" />
  </svg>
);
