const outline = 'M60.9 31.8C60.5 36.1 59.0 41.3 57.4 44.9C55.8 48.5 53.9 51.2 51.4 53.5C48.8 55.9 45.7 57.5 41.9 58.9C38.1 60.2 32.2 62.0 28.4 61.6C24.7 61.2 22.6 58.5 19.3 56.7C16.0 54.9 11.0 54.0 8.7 50.7C6.4 47.4 6.8 41.4 5.8 36.9C4.8 32.5 2.0 27.7 2.5 23.9C3.0 20.2 6.2 16.9 8.8 14.5C11.3 12.1 14.4 11.1 17.8 9.6C21.2 8.0 25.7 6.1 29.3 5.4C32.9 4.7 36.1 4.8 39.5 5.5C42.9 6.3 46.5 7.5 49.8 9.8C53.1 12.2 57.5 15.9 59.4 19.6C61.2 23.3 61.2 27.6 60.9 31.8Z'

const crack = '45 -4 41 10 47 20 42 30 48 41 42 51 46 68'

function Impression() {
  return (
    <>
      <path d={outline} fill="#7A1A1F" />
      <circle cx="32" cy="33" r="20.5" fill="#651419" stroke="#A23A3B" strokeWidth="1.5" />
      <circle cx="32" cy="25" r="5.5" fill="none" stroke="#F6E6C8" strokeWidth="3.6" />
      <path d="M32 30.5V46M32 38.5h6M32 44.5h4.5" fill="none" stroke="#F6E6C8" strokeWidth="3.6" strokeLinecap="square" />
    </>
  )
}

export function Logo({ className }: { className?: string }) {
  return (
    <svg viewBox="0 0 64 64" className={className} aria-hidden>
      <Impression />
    </svg>
  )
}

export type SealState = 'intact' | 'broken' | 'unsealed'

export function WaxSeal({ state, className }: { state: SealState; className?: string }) {
  if (state === 'intact') return <Logo {...(className && { className })} />
  if (state === 'unsealed') {
    return (
      <svg viewBox="0 0 64 64" className={className} aria-hidden>
        <path d={outline} fill="var(--paper)" stroke="var(--seal)" strokeWidth="1.2" strokeDasharray="3 2.5" />
        <circle cx="32" cy="33" r="20.5" fill="none" stroke="var(--seal)" strokeWidth="1" strokeDasharray="2 2.5" />
      </svg>
    )
  }
  return (
    <svg viewBox="-6 -4 76 72" className={className} aria-hidden>
      <clipPath id="seal-left">
        <polygon points={`-8 -8 ${crack} -8 72`} />
      </clipPath>
      <clipPath id="seal-right">
        <polygon points={`72 -8 ${crack} 72 72`} />
      </clipPath>
      <g transform="translate(-2 0.5) rotate(-3 32 33)">
        <g clipPath="url(#seal-left)">
          <Impression />
        </g>
      </g>
      <g transform="translate(3.5 1.5) rotate(9 46 33)">
        <g clipPath="url(#seal-right)">
          <Impression />
        </g>
      </g>
    </svg>
  )
}
