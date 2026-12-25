export function Logo({ className }: { className?: string }) {
  return (
    <svg viewBox="0 0 64 64" className={className} aria-hidden>
      <rect width="64" height="64" rx="14" fill="#17483A" />
      <path d="M44.9 17.6A19 19 0 1 0 50.6 28.4" fill="none" stroke="#EDF1EE" strokeWidth="5" strokeLinecap="round" />
      <path d="M32 24.5v15M25.5 28.2 38.5 35.8M38.5 28.2 25.5 35.8" stroke="#EDF1EE" strokeWidth="4.5" strokeLinecap="round" />
      <circle cx="52.5" cy="15.5" r="4.6" fill="#F0B429" />
    </svg>
  )
}
