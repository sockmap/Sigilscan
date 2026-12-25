import { CheckIcon, CopyIcon, WarningIcon } from '@phosphor-icons/react'
import { useEffect, useState } from 'react'
import { Button } from './button'

type State = 'idle' | 'copied' | 'failed'

const labels = { copied: 'Copied', failed: 'Copy failed' }
const icons = { idle: CopyIcon, copied: CheckIcon, failed: WarningIcon }

export function CopyButton({ text, children }: { text: string; children: string }) {
  const [state, setState] = useState<State>('idle')
  useEffect(() => {
    if (state === 'idle') return
    const timer = setTimeout(() => setState('idle'), 1800)
    return () => clearTimeout(timer)
  }, [state])
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(text)
      setState('copied')
    } catch {
      setState('failed')
    }
  }
  const Icon = icons[state]
  return (
    <Button onClick={copy} aria-live="polite">
      <Icon weight="duotone" className="size-[1.125rem]" aria-hidden />
      {state === 'idle' ? children : labels[state]}
    </Button>
  )
}
