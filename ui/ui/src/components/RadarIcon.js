export default function RadarIcon() {
  return (
    <svg
      width="20"
      height="20"
      viewBox="0 0 100 100"
      fill="currentColor"
      xmlns="http://www.w3.org/2000/svg"
    >
      {/* Outer circle */}
      <circle cx="50" cy="50" r="48" fill="none" stroke="currentColor" strokeWidth="3" />
      {/* Middle circle */}
      <circle cx="50" cy="50" r="32" fill="none" stroke="currentColor" strokeWidth="2.5" />
      {/* Inner circle */}
      <circle cx="50" cy="50" r="16" fill="none" stroke="currentColor" strokeWidth="2" />
      {/* Center circle */}
      <circle cx="50" cy="50" r="4" fill="currentColor" />
      {/* Horizontal line */}
      <line x1="2" y1="50" x2="98" y2="50" stroke="currentColor" strokeWidth="2.5" />
      {/* Vertical line */}
      <line x1="50" y1="2" x2="50" y2="98" stroke="currentColor" strokeWidth="2.5" />
      {/* Radar sweep - filled sector */}
      <path d="M 50 50 L 50 10 A 40 40 0 0 1 75 25 Z" fill="currentColor" opacity="0.7" />
      {/* Dots on circles */}
      <circle cx="50" cy="10" r="3.5" fill="currentColor" />
      <circle cx="75" cy="25" r="3.5" fill="currentColor" />
      <circle cx="82" cy="50" r="3.5" fill="currentColor" />
      <circle cx="75" cy="75" r="3.5" fill="currentColor" />
      <circle cx="25" cy="50" r="3.5" fill="currentColor" />
    </svg>
  );
}
