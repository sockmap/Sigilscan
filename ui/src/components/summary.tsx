import { cn } from '../lib/cn'
import { countBySeverity, formatBytes, formatDate, formatDuration, plural, severities, type Report, type Severity } from '../lib/report'
import { WaxSeal, type SealState } from './logo'
import { SeverityIcon } from './severity'

const modes: Record<string, string> = { dir: 'Folder', git: 'Git history', staged: 'Staged changes' }

function sealFor(report: Report): SealState {
  if (report.findings.length > 0) return 'broken'
  return report.scan.problems.length > 0 ? 'unsealed' : 'intact'
}

function headline(report: Report): string {
  const count = report.findings.length
  if (count === 0) return report.scan.problems.length > 0 ? 'No secrets found, but the scan is incomplete' : 'No secrets found'
  const files = new Set(report.findings.map((finding) => finding.path)).size
  return `${plural(count, 'secret')} in ${plural(files, 'file')}`
}

function detail(report: Report): string {
  const verified = report.findings.filter((finding) => finding.checksum === 'valid').length
  const historyOnly = report.findings.filter((finding) => finding.commit && !finding.commit.inHead).length
  const parts = [
    verified > 0 && `${plural(verified, 'token')} passed a checksum, which a made-up value rarely does.`,
    historyOnly > 0 && `${historyOnly} ${historyOnly === 1 ? 'is' : 'are'} gone from HEAD but still readable in history.`,
  ]
  return parts.filter(Boolean).join(' ')
}

export function Summary({ report }: { report: Report }) {
  const { scan } = report
  const scope = scan.mode === 'git' ? `${plural(scan.commitsScanned, 'commit')}, ${plural(scan.filesScanned, 'file version')}` : plural(scan.filesScanned, 'file')
  const facts: [string, string][] = [
    ['Source', modes[scan.mode] ?? scan.mode],
    ['Scanned', `${scope}, ${formatBytes(scan.bytesScanned)}`],
    ['Started', formatDate(scan.startedAt)],
    ['Took', formatDuration(scan.durationMs)],
  ]
  return (
    <section aria-labelledby="headline" className="text-center">
      <WaxSeal state={sealFor(report)} className="animate-press mx-auto -mt-[4.75rem] size-32 sm:-mt-[6.5rem] sm:size-40" />
      <p className="mt-2 font-mono text-base break-all text-muted">{scan.target}</p>
      <h1 id="headline" className="mt-1 font-display text-[2.625rem] leading-[1.05] text-balance sm:text-[4rem]">
        {headline(report)}
      </h1>
      <p className="mx-auto mt-3 max-w-[58ch] text-lg text-pretty text-muted italic empty:hidden">{detail(report)}</p>
      <dl className="mt-6 grid grid-cols-2 border-y-4 border-double border-line py-1.5 text-left sm:flex sm:justify-between sm:gap-6">
        {facts.map(([name, value]) => (
          <div key={name} className="py-1">
            <dt className="text-base text-muted italic">{name}</dt>
            <dd className="tabular-nums">{value}</dd>
          </div>
        ))}
      </dl>
    </section>
  )
}

interface FilterProps {
  report: Report
  selected: ReadonlySet<Severity>
  onToggle: (severity: Severity) => void
}

export function SeverityFilter({ report, selected, onToggle }: FilterProps) {
  const counts = countBySeverity(report.findings)
  return (
    <div role="group" aria-label="Filter by severity" className="grid grid-cols-2 gap-x-6 sm:grid-cols-4 sm:gap-x-0">
      {severities.map((severity) => (
        <button
          key={severity}
          type="button"
          aria-pressed={selected.has(severity)}
          disabled={counts[severity] === 0}
          onClick={() => onToggle(severity)}
          className={cn(
            'flex items-center gap-2 border-b-2 border-line px-1 py-2 text-left transition-colors enabled:hover:bg-shade disabled:text-muted sm:px-4',
            selected.has(severity) && 'border-seal bg-shade',
          )}
        >
          <SeverityIcon severity={severity} className="size-6" />
          <span className="first-letter:uppercase">{severity}</span>
          <span className="ml-auto font-display text-3xl leading-none tabular-nums">{counts[severity]}</span>
        </button>
      ))}
    </div>
  )
}
