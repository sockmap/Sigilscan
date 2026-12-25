import { CaretDownIcon, WarningCircleIcon } from '@phosphor-icons/react'
import { plural, type Scan } from '../lib/report'

function hiddenCounts(scan: Scan): string[] {
  const { suppressed } = scan
  const entries: [number, string][] = [
    [suppressed.baseline, 'recorded in the baseline'],
    [suppressed.inline, 'allowed by a comment in the file'],
    [suppressed.config, 'allowed by the config file'],
    [suppressed.lowConfidence, 'below the confidence filter'],
    [suppressed.lowSeverity, 'below the severity filter'],
  ]
  return entries.filter(([count]) => count > 0).map(([count, label]) => `${count.toLocaleString('en')} ${count === 1 ? 'match' : 'matches'} ${label}`)
}

export function ScanNotes({ scan }: { scan: Scan }) {
  const notes = [
    ...scan.problems.map((problem) => `Not scanned: ${problem.path} (${problem.message})`),
    ...scan.skippedLarge.map((path) => `Skipped, larger than the size limit: ${path}`),
    ...scan.warnings.map((warning) => warning.charAt(0).toUpperCase() + warning.slice(1)),
    ...hiddenCounts(scan),
    ...(scan.skippedBinary > 0 ? [`${plural(scan.skippedBinary, 'binary file')} skipped`] : []),
  ]
  if (notes.length === 0) return null
  return (
    <details className="group -mt-5 border-b border-line" open={scan.problems.length > 0}>
      <summary className="flex cursor-pointer list-none items-center gap-2.5 py-3 italic [&::-webkit-details-marker]:hidden">
        <WarningCircleIcon weight="duotone" className="size-5 shrink-0 text-medium" aria-hidden />
        What this report leaves out
        <CaretDownIcon weight="duotone" className="ml-auto size-4 text-muted transition-transform group-open:rotate-180" aria-hidden />
      </summary>
      <ul className="max-h-64 list-disc space-y-1 overflow-y-auto pr-4 pb-4 pl-8 text-base break-words text-muted">
        {notes.map((note, index) => (
          <li key={index}>{note}</li>
        ))}
      </ul>
    </details>
  )
}
