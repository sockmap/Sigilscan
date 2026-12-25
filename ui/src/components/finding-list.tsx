import { FileTextIcon, SealCheckIcon } from '@phosphor-icons/react'
import { useMemo, useRef, useState, type KeyboardEvent } from 'react'
import { cn } from '../lib/cn'
import { groupByPath, type Finding, type Rule } from '../lib/report'
import { SeverityIcon } from './severity'
import { Button } from './ui/button'

const pageSize = 200

interface Props {
  findings: Finding[]
  rules: ReadonlyMap<string, Rule>
  selected: Finding | undefined
  onSelect: (finding: Finding) => void
}

function moveFocus(container: HTMLElement | null, event: KeyboardEvent) {
  const step = { ArrowDown: 1, ArrowUp: -1 }[event.key]
  if (!step || !container) return
  const rows = [...container.querySelectorAll<HTMLButtonElement>('[data-row]')]
  const current = rows.findIndex((row) => row === document.activeElement)
  if (current < 0) return
  event.preventDefault()
  rows[Math.min(rows.length - 1, Math.max(0, current + step))]?.focus()
}

export function FindingList({ findings, rules, selected, onSelect }: Props) {
  const [limit, setLimit] = useState(pageSize)
  const container = useRef<HTMLDivElement>(null)
  const groups = useMemo(() => groupByPath(findings.slice(0, limit)), [findings, limit])
  const remaining = findings.length - limit
  return (
    <div ref={container} onKeyDown={(event) => moveFocus(container.current, event)} className="space-y-4">
      {groups.map((group) => (
        <section key={group.path} aria-label={group.path} className="overflow-hidden rounded-xl border border-line bg-surface">
          <h2 className="flex items-center gap-2 border-b border-line bg-raised px-4 py-2.5 font-mono text-[0.8125rem] font-medium">
            <FileTextIcon weight="duotone" className="size-[1.125rem] shrink-0 text-muted" aria-hidden />
            <span className="min-w-0 break-all">{group.path}</span>
          </h2>
          <ul className="divide-y divide-line">
            {group.findings.map((finding) => (
              <li key={`${finding.fingerprint}:${finding.line}:${finding.column}`}>
                <Row finding={finding} name={rules.get(finding.ruleId)?.name ?? finding.ruleId} active={finding === selected} onSelect={onSelect} />
              </li>
            ))}
          </ul>
        </section>
      ))}
      {remaining > 0 && (
        <Button className="w-full" onClick={() => setLimit(limit + pageSize)}>
          Show {Math.min(pageSize, remaining)} more of {remaining.toLocaleString('en')}
        </Button>
      )}
    </div>
  )
}

function Row({ finding, name, active, onSelect }: { finding: Finding; name: string; active: boolean; onSelect: (finding: Finding) => void }) {
  return (
    <button
      type="button"
      data-row
      aria-current={active || undefined}
      onClick={() => onSelect(finding)}
      className={cn('flex w-full gap-3 px-4 py-3 text-left transition-colors -outline-offset-2! hover:bg-raised', active && 'bg-raised shadow-[inset_3px_0_0_var(--seal)]')}
    >
      <SeverityIcon severity={finding.severity} className="mt-0.5" />
      <span className="min-w-0 flex-1">
        <span className="flex flex-wrap items-center gap-x-2">
          <span className="font-semibold">{name}</span>
          <span className="sr-only">, {finding.severity} severity,</span>
          {finding.checksum === 'valid' && (
            <span className="inline-flex items-center gap-1 text-sm text-safe">
              <SealCheckIcon weight="duotone" className="size-4" aria-hidden />
              Checksum valid
            </span>
          )}
          <span className="ml-auto text-sm text-muted tabular-nums">line {finding.line}</span>
        </span>
        <span className="mt-1 block truncate font-mono text-[0.8125rem] text-muted">{finding.snippet}</span>
      </span>
    </button>
  )
}
