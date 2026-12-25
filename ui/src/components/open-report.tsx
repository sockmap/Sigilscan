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
    <main className="leaf mx-auto max-w-3xl px-7 py-12 max-sm:min-h-[80dvh] sm:mt-10 sm:px-16 sm:py-16">
      <h1 className="font-display text-[2.5rem] leading-[1.05] text-balance sm:text-[3.25rem]">Open a scan report</h1>
      <p className="mt-4 max-w-[56ch] text-muted">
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
        className={cn('mt-8 flex flex-col items-start gap-4 border-y border-line py-8 transition-colors', over && 'border-seal bg-shade')}
      >
        <Icon weight="duotone" className={cn('size-10 text-seal', loading && 'animate-spin')} aria-hidden />
        <p>{loading ? 'Reading the report' : 'Drop the file here, or pick it from a folder.'}</p>
        <input ref={input} type="file" accept=".json,application/json" className="sr-only" tabIndex={-1} aria-label="Report file" onChange={(event) => void read(event.target.files?.[0])} />
        <Button variant="solid" disabled={loading} onClick={() => input.current?.click()}>
          Choose a file
        </Button>
      </div>
      {error && (
        <p role="alert" className="animate-settle mt-6 flex gap-2.5 font-semibold text-critical">
          <WarningOctagonIcon weight="duotone" className="mt-0.5 size-6 shrink-0" aria-hidden />
          {error}
        </p>
      )}
    </main>
  )
}
