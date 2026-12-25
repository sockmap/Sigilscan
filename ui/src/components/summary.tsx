import { cn } from '../lib/cn'
import { countBySeverity, formatBytes, formatDate, formatDuration, plural, severities, type Report, type Severity } from '../lib/report'
import { SeverityIcon } from './severity'

const modes: Record<string, string> = { dir: 'Folder', git: 'Git history', staged: 'Staged changes' }

const bars: Record<Severity, string> = { critical: 'bg-critical', high: 'bg-high', medium: 'bg-medium', low: 'bg-low' }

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
    <section aria-labelledby="headline">
      <p className="font-mono text-sm break-all text-muted">{scan.target}</p>
      <h1 id="headline" className="mt-1 max-w-[24ch] text-4xl leading-[1.08] font-bold tracking-[-0.025em] text-balance sm:text-5xl">
        {headline(report)}
      </h1>
      <p className="mt-3 max-w-[60ch] text-muted">{detail(report)}</p>
      <dl className="mt-5 flex flex-wrap gap-x-8 gap-y-3 text-sm">
        {facts.map(([name, value]) => (
          <div key={name}>
            <dt className="text-muted">{name}</dt>
            <dd className="font-medium tabular-nums">{value}</dd>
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
  const largest = Math.max(...Object.values(counts), 1)
  return (
    <div role="group" aria-label="Filter by severity" className="grid grid-cols-2 gap-2 sm:grid-cols-4">
      {severities.map((severity) => (
        <button
          key={severity}
          type="button"
          aria-pressed={selected.has(severity)}
          disabled={counts[severity] === 0}
          onClick={() => onToggle(severity)}
          className={cn(
            'rounded-xl border border-line bg-surface p-3 text-left transition-colors enabled:hover:bg-raised disabled:opacity-55',
            selected.has(severity) && 'border-seal bg-raised ring-1 ring-seal',
          )}
        >
          <span className="flex items-center gap-2 text-sm font-medium">
            <SeverityIcon severity={severity} />
            <span className="first-letter:uppercase">{severity}</span>
            <span className="ml-auto text-xl font-bold tabular-nums">{counts[severity]}</span>
          </span>
          <span className="mt-2.5 block h-1 rounded-full bg-line/70">
            <span className={cn('block h-full rounded-full', bars[severity])} style={{ width: `${(counts[severity] / largest) * 100}%` }} />
          </span>
        </button>
      ))}
    </div>
  )
}
