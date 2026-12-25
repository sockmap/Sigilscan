import { MagnifyingGlassIcon, ShieldCheckIcon } from '@phosphor-icons/react'
import { useDeferredValue, useMemo, useState } from 'react'
import { useMediaQuery } from '../lib/hooks'
import { filterFindings, plural, type Finding, type Report, type Severity } from '../lib/report'
import { FindingDetail } from './finding-detail'
import { FindingList } from './finding-list'
import { ScanNotes } from './scan-notes'
import { SeverityFilter, Summary } from './summary'
import { Button } from './ui/button'
import { Sheet } from './ui/sheet'

const fieldStyle = 'h-11 w-full rounded-lg border border-line bg-surface text-[0.9375rem] placeholder:text-muted'

export function ReportView({ report }: { report: Report }) {
  const [text, setText] = useState('')
  const [ruleId, setRuleId] = useState('')
  const [severities, setSeverities] = useState<ReadonlySet<Severity>>(new Set())
  const [chosen, setChosen] = useState<Finding>()
  const wide = useMediaQuery('(min-width: 64rem)')
  const deferredText = useDeferredValue(text)
  const rules = useMemo(() => new Map(report.rules.map((rule) => [rule.id, rule])), [report])
  const usedRules = useMemo(() => {
    const used = new Set(report.findings.map((finding) => finding.ruleId))
    return report.rules.filter((rule) => used.has(rule.id))
  }, [report])
  const visible = useMemo(() => filterFindings(report, { text: deferredText, severities, ruleId }), [report, deferredText, severities, ruleId])
  const selected = chosen && visible.includes(chosen) ? chosen : wide ? visible[0] : undefined
  const filtered = text !== '' || ruleId !== '' || severities.size > 0

  const toggleSeverity = (severity: Severity) => {
    const next = new Set(severities)
    if (!next.delete(severity)) next.add(severity)
    setSeverities(next)
  }
  const clear = () => {
    setText('')
    setRuleId('')
    setSeverities(new Set())
  }

  return (
    <main className="mx-auto max-w-[82rem] space-y-6 px-4 pt-4 pb-16 sm:px-6 sm:pt-8">
      <Summary report={report} />
      <ScanNotes scan={report.scan} />
      {report.findings.length === 0 ? (
        <Clean />
      ) : (
        <>
          <SeverityFilter report={report} selected={severities} onToggle={toggleSeverity} />
          <div className="flex flex-col gap-2 sm:flex-row">
            <label className="relative flex-1">
              <span className="sr-only">Search findings</span>
              <MagnifyingGlassIcon weight="duotone" className="pointer-events-none absolute top-3 left-3 size-5 text-muted" aria-hidden />
              <input type="search" value={text} onChange={(event) => setText(event.target.value)} placeholder="Search path, rule, commit or author" className={`${fieldStyle} pr-3 pl-10`} />
            </label>
            <label className="sm:w-64">
              <span className="sr-only">Rule</span>
              <select value={ruleId} onChange={(event) => setRuleId(event.target.value)} className={`${fieldStyle} px-3`}>
                <option value="">All rules</option>
                {usedRules.map((rule) => (
                  <option key={rule.id} value={rule.id}>
                    {rule.name}
                  </option>
                ))}
              </select>
            </label>
          </div>
          <p role="status" className={filtered ? 'text-sm text-muted' : 'sr-only'}>
            Showing {visible.length.toLocaleString('en')} of {plural(report.findings.length, 'secret')}
          </p>
          {visible.length === 0 ? (
            <div className="rounded-xl border border-line bg-surface p-8">
              <p className="font-semibold">Nothing matches these filters</p>
              <Button className="mt-4" onClick={clear}>
                Clear filters
              </Button>
            </div>
          ) : (
            <div className="grid grid-cols-1 items-start gap-6 lg:grid-cols-[minmax(0,1fr)_minmax(0,28rem)]">
              <FindingList findings={visible} rules={rules} selected={selected} onSelect={setChosen} />
              {wide && selected && (
                <aside aria-label="Selected finding" className="sticky top-6 max-h-[calc(100dvh-3rem)] overflow-y-auto rounded-xl border border-line bg-surface p-6">
                  <FindingDetail finding={selected} rule={rules.get(selected.ruleId)} />
                </aside>
              )}
            </div>
          )}
          {!wide && selected && (
            <Sheet label="Finding details" onClose={() => setChosen(undefined)}>
              <FindingDetail finding={selected} rule={rules.get(selected.ruleId)} />
            </Sheet>
          )}
        </>
      )}
      <footer className="border-t border-line pt-5 text-sm text-muted">Sigilscan {report.tool.version}. Secrets are redacted in this file, and it loads nothing from the network.</footer>
    </main>
  )
}

function Clean() {
  return (
    <div className="flex flex-col gap-4 rounded-2xl border border-line bg-surface p-6 sm:flex-row sm:items-center sm:p-10">
      <ShieldCheckIcon weight="duotone" className="size-14 shrink-0 text-safe" aria-hidden />
      <p className="max-w-[58ch]">
        No rule matched in what was scanned. That is not proof: a password written in prose, a secret split over two strings, or a format without a rule would not show up here.
      </p>
    </div>
  )
}
