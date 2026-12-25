import { FolderOpenIcon, MoonIcon, SunIcon } from '@phosphor-icons/react'
import type { Theme } from '../lib/hooks'
import { Button } from './ui/button'

interface Props {
  theme: Theme
  onToggleTheme: () => void
  onOpenAnother?: (() => void) | undefined
}

export function TopBar({ theme, onToggleTheme, onOpenAnother }: Props) {
  const Icon = theme === 'dark' ? SunIcon : MoonIcon
  return (
    <header className="mx-auto flex max-w-[84rem] items-center px-4 py-3 text-desk-ink sm:px-8">
      <span className="font-display text-2xl">Sigilscan</span>
      <div className="ml-auto flex gap-1">
        {onOpenAnother && (
          <Button variant="desk" onClick={onOpenAnother} className="max-sm:size-11 max-sm:px-0" aria-label="Open another report">
            <FolderOpenIcon weight="duotone" className="size-5" aria-hidden />
            <span className="max-sm:hidden">Open another</span>
          </Button>
        )}
        <Button variant="desk" size="icon" onClick={onToggleTheme} aria-label={theme === 'dark' ? 'Use the light theme' : 'Use the dark theme'}>
          <Icon weight="duotone" className="size-5" aria-hidden />
        </Button>
      </div>
    </header>
  )
}
