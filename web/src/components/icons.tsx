import type { ReactNode } from 'react';

function icon(paths: ReactNode) {
  return function Icon({ size = 16 }: { size?: number }) {
    return (
      <svg
        className="icon"
        width={size}
        height={size}
        viewBox="0 0 16 16"
        fill="none"
        stroke="currentColor"
        strokeWidth="1.5"
        strokeLinecap="round"
        strokeLinejoin="round"
        aria-hidden="true"
        focusable="false"
      >
        {paths}
      </svg>
    );
  };
}

export const IconBell = icon(<path d="M3.500 11.500h9l-1.200-2V7a3.300 3.300 0 0 0-6.600 0v2.500zM6.800 14h2.400" />);

export const IconOverview = icon(
  <>
    <rect x="2" y="2" width="5" height="7" rx="1" />
    <rect x="9" y="2" width="5" height="4" rx="1" />
    <rect x="2" y="11.5" width="5" height="2.5" rx="1" />
    <rect x="9" y="8.5" width="5" height="5.5" rx="1" />
  </>,
);
export const IconWorkloads = icon(
  <>
    <path d="M8 1.75 14 4.75 8 7.75 2 4.75z" />
    <path d="M2 8l6 3 6-3" />
    <path d="M2 11.25l6 3 6-3" />
  </>,
);
export const IconFindings = icon(
  <>
    <path d="M3.5 14V2.5" />
    <path d="M3.5 3h8.5l-2 3 2 3H3.5" />
  </>,
);
export const IconHunt = icon(
  <>
    <circle cx="8" cy="8" r="5" />
    <path d="M8 1v3.5M8 11.5V15M1 8h3.5M11.5 8H15" />
  </>,
);
export const IconSearch = icon(
  <>
    <circle cx="7" cy="7" r="4.5" />
    <path d="M10.5 10.5 14 14" />
  </>,
);
export const IconSources = icon(
  <>
    <ellipse cx="8" cy="3.75" rx="5.5" ry="2" />
    <path d="M2.5 3.75v8.5c0 1.1 2.46 2 5.5 2s5.5-.9 5.5-2v-8.5" />
    <path d="M2.5 8c0 1.1 2.46 2 5.5 2s5.5-.9 5.5-2" />
  </>,
);
export const IconRules = icon(
  <>
    <path d="M9.5 1.75H4a1 1 0 0 0-1 1v10.5a1 1 0 0 0 1 1h8a1 1 0 0 0 1-1V5.25z" />
    <path d="M9.5 1.75v3.5H13" />
    <path d="M5.75 8.5h4.5M5.75 11h3" />
  </>,
);
export const IconShield = icon(
  <path d="M8 1.75 13.500 3.750v4c0 3.200-2.200 5.400-5.500 6.500-3.300-1.100-5.500-3.300-5.500-6.500v-4zM5.750 8 7.400 9.650 10.400 6.250" />,
);
export const IconSettings = icon(
  <>
    <path d="M2 4.5h6M12 4.5h2M2 11.5h2M8 11.5h6" />
    <circle cx="10" cy="4.5" r="2" />
    <circle cx="6" cy="11.5" r="2" />
  </>,
);
export const IconCheck = icon(
  <>
    <circle cx="8" cy="8" r="6" />
    <path d="M5.5 8.25 7.25 10l3.25-3.75" />
  </>,
);
export const IconWarning = icon(
  <>
    <path d="M8 2 14.5 13.5h-13z" />
    <path d="M8 6.5v3M8 11.5v.01" />
  </>,
);
export const IconInfected = icon(
  <>
    <path d="M5.5 2h5L14 5.5v5L10.5 14h-5L2 10.5v-5z" />
    <path d="M6 6l4 4M10 6l-4 4" />
  </>,
);
export const IconUnknown = icon(
  <>
    <circle cx="8" cy="8" r="6" strokeDasharray="2.5 2.2" />
    <path d="M5.5 8h5" />
  </>,
);
export const IconClock = icon(
  <>
    <circle cx="8" cy="8" r="6" />
    <path d="M8 4.5V8l2.25 1.5" />
  </>,
);
export const IconSkip = icon(<path d="M3.5 4v8l5-4zM12 4v8" />);
export const IconInfo = icon(
  <>
    <circle cx="8" cy="8" r="6" />
    <path d="M8 7.5v3.25M8 5.25v.01" />
  </>,
);
export const IconCopy = icon(
  <>
    <rect x="5.5" y="5.5" width="8" height="8.5" rx="1.25" />
    <path d="M10.5 5.5V3.25A1.25 1.25 0 0 0 9.25 2h-5.5A1.25 1.25 0 0 0 2.5 3.25v6A1.25 1.25 0 0 0 3.75 10.5H5.5" />
  </>,
);
export const IconTick = icon(<path d="M3 8.5 6.5 12 13 4.5" />);
export const IconClose = icon(<path d="M4 4l8 8M12 4l-8 8" />);
export const IconMenu = icon(<path d="M2 4h12M2 8h12M2 12h12" />);
export const IconPlus = icon(<path d="M8 3v10M3 8h10" />);
export const IconSync = icon(
  <>
    <path d="M13.5 7A5.6 5.6 0 0 0 3.25 5M2.5 9a5.6 5.6 0 0 0 10.25 2" />
    <path d="M3 2v3h3M13 14v-3h-3" />
  </>,
);
export const IconChevronLeft = icon(<path d="M10 3.5 5.5 8 10 12.5" />);
export const IconChevronRight = icon(<path d="M6 3.5 10.5 8 6 12.5" />);
export const IconSignOut = icon(
  <>
    <path d="M6.5 2.5h-3a1 1 0 0 0-1 1v9a1 1 0 0 0 1 1h3" />
    <path d="M10 5l3 3-3 3M13 8H6.5" />
  </>,
);
export const IconUser = icon(
  <>
    <circle cx="8" cy="5.25" r="2.75" />
    <path d="M2.75 14c.5-2.75 2.6-4 5.25-4s4.75 1.25 5.25 4" />
  </>,
);
