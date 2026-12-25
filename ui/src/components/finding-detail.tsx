import type { ReactNode } from 'react'
import { formatDate, plural, type Checksum, type Finding, type Rule } from '../lib/report'
import { Redacted } from './redacted'
import { SeverityLabel } from './severity'
import { CopyButton } from './ui/copy-button'

const checksumText: Record<Checksum, string> = {
  valid: 'Valid',
  invalid: 'Does not match, so this may be a made-up token',
  none: 'This format has none, or none that is published',
}

function Fact({ name, children }: { name: string; children: ReactNode }) {
  return (
    <div className="grid grid-cols-[7.5rem_1fr] gap-3 py-2">
      <dt className="text-muted italic">{name}</dt>
      <dd className="min-w-0 break-words">{children}</dd>
    </div>
  )
}

function CommitFacts({ finding }: { finding: Finding }) {
  if (!finding.commit) return null
  const { hash, author, date, inHead } = finding.commit
  return (
    <>
      <Fact name="First commit">
        <span className="font-mono text-[0.9375rem]">{hash.slice(0, 10)}</span> by {author}, {formatDate(date)}
      </Fact>
      <Fact name="Now">{inHead ? 'Still in HEAD' : 'Gone from HEAD, still readable in history'}</Fact>
    </>
  )
}

export function FindingDetail({ finding, rule }: { finding: Finding; rule: Rule | undefined }) {
  const location = `${finding.path}:${finding.line}:${finding.column}`
  return (
    <article key={finding.fingerprint} className="animate-settle">
      <SeverityLabel severity={finding.severity} />
      <h2 className="mt-1 font-display text-[2rem] leading-tight">{rule?.name ?? finding.ruleId}</h2>
      <p className="mt-2 text-muted">{rule?.description}</p>
      <pre tabIndex={0} aria-label="Redacted line" className="mt-4 overflow-x-auto bg-shade p-3 font-mono text-base leading-relaxed">
        <span className="mr-3 text-muted select-none">{finding.line}</span>
        <Redacted text={finding.snippet} />
      </pre>
      <h3 className="mt-6 text-lg italic">What to do</h3>
      <p className="mt-1 max-w-[62ch]">{rule?.remediation}</p>
      <dl className="mt-5 divide-y divide-line border-y border-line text-[1.0625rem]">
        <Fact name="Location">
          <span className="font-mono text-[0.9375rem] break-all">{location}</span>
        </Fact>
        <Fact name="Seen">{finding.commit ? `In ${plural(finding.occurrences, 'version')} of this file` : plural(finding.occurrences, 'time')}</Fact>
        <CommitFacts finding={finding} />
        <Fact name="Confidence">
          <span className="block first-letter:uppercase">{finding.confidence}</span>
        </Fact>
        <Fact name="Checksum">{checksumText[finding.checksum]}</Fact>
        <Fact name="Entropy">{finding.entropy.toFixed(2)} bits per byte</Fact>
      </dl>
      <div className="mt-5 flex flex-wrap gap-2">
        <CopyButton text={location}>Copy location</CopyButton>
        <CopyButton text={`sigilscan:allow=${finding.ruleId}`}>Copy allow comment</CopyButton>
      </div>
    </article>
  )
}
