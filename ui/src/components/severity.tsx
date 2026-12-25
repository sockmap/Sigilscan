import { FireIcon, InfoIcon, WarningDiamondIcon, WarningIcon } from '@phosphor-icons/react'
import { cn } from '../lib/cn'
import type { Severity } from '../lib/report'

const icons = { critical: FireIcon, high: WarningDiamondIcon, medium: WarningIcon, low: InfoIcon }

const colors: Record<Severity, string> = {
  critical: 'text-critical',
  high: 'text-high',
  medium: 'text-medium',
  low: 'text-low',
}

export function SeverityIcon({ severity, className }: { severity: Severity; className?: string }) {
  const Icon = icons[severity]
  return <Icon weight="duotone" className={cn('size-5 shrink-0', colors[severity], className)} aria-hidden />
}

export function SeverityLabel({ severity }: { severity: Severity }) {
  return (
    <span className={cn('inline-flex items-center gap-1.5 text-sm font-semibold', colors[severity])}>
      <SeverityIcon severity={severity} className="size-[1.125rem]" />
      <span className="first-letter:uppercase">{severity}</span>
    </span>
  )
}
