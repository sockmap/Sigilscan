import { CircleNotchIcon, FileArrowUpIcon, WarningOctagonIcon } from '@phosphor-icons/react'
import { useRef, useState, type DragEvent } from 'react'
import { cn } from '../lib/cn'
import { parseReport, type Report } from '../lib/report'
import { Button } from './ui/button'

interface Props {
  initialError?: string | undefined
  onOpen: (report: Report) => void
}

const messageOf = (error: unknown) => (error instanceof Error ? error.message : 'The file could not be read.')

export function OpenReport({ initialError, onOpen }: Props) {
  const [error, setError] = useState(initialError)
  const [loading, setLoading] = useState(false)
  const [over, setOver] = useState(false)
  const input = useRef<HTMLInputElement>(null)

  const read = async (file: File | undefined) => {
    if (!file) return
    setLoading(true)
    setError(undefined)
    try {
      onOpen(parseReport(await file.text()))
    } catch (failure) {
      setError(messageOf(failure))
      setLoading(false)
    }
  }

  const drop = (event: DragEvent) => {
    event.preventDefault()
    setOver(false)
    void read(event.dataTransfer.files[0])
  }

  const Icon = loading ? CircleNotchIcon : FileArrowUpIcon
  return (
    <main className="mx-auto max-w-2xl px-4 py-10 sm:py-20">
      <h1 className="text-4xl leading-[1.08] font-bold tracking-[-0.025em] text-balance sm:text-5xl">Open a scan report</h1>
      <p className="mt-3 max-w-[56ch] text-muted">
        Choose a JSON file made with <code className="font-mono text-[0.875em] text-ink">sigilscan dir --report json=scan.json</code>. It is read in this page and never leaves it.
      </p>
      <div
        onDragOver={(event) => {
          event.preventDefault()
          setOver(true)
        }}
        onDragLeave={() => setOver(false)}
        onDrop={drop}
        aria-busy={loading}
        className={cn('mt-8 flex flex-col items-start gap-4 rounded-2xl border-2 border-dashed border-line bg-surface p-6 transition-colors sm:p-10', over && 'border-seal bg-raised')}
      >
        <Icon weight="duotone" className={cn('size-10 text-seal', loading && 'animate-spin')} aria-hidden />
        <p>{loading ? 'Reading the report' : 'Drop the file here, or pick it from a folder.'}</p>
        <input ref={input} type="file" accept=".json,application/json" className="sr-only" tabIndex={-1} aria-label="Report file" onChange={(event) => void read(event.target.files?.[0])} />
        <Button variant="solid" disabled={loading} onClick={() => input.current?.click()}>
          Choose a file
        </Button>
      </div>
      {error && (
        <p role="alert" className="animate-settle mt-4 flex gap-2.5 rounded-xl border border-critical/40 bg-surface p-4">
          <WarningOctagonIcon weight="duotone" className="mt-0.5 size-5 shrink-0 text-critical" aria-hidden />
          {error}
        </p>
      )}
    </main>
  )
}
