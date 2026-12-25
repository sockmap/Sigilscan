import { FolderOpenIcon, MoonIcon, SunIcon } from '@phosphor-icons/react'
import type { Theme } from '../lib/hooks'
import { Logo } from './logo'
import { Button } from './ui/button'

interface Props {
  theme: Theme
  onToggleTheme: () => void
  onOpenAnother?: (() => void) | undefined
}

export function TopBar({ theme, onToggleTheme, onOpenAnother }: Props) {
  const Icon = theme === 'dark' ? SunIcon : MoonIcon
  return (
    <header className="mx-auto flex max-w-[82rem] items-center gap-3 px-4 py-4 sm:px-6">
      <Logo className="size-9" />
      <span className="text-xl font-bold tracking-tight">Sigilscan</span>
      <div className="ml-auto flex gap-1">
        {onOpenAnother && (
          <Button variant="ghost" onClick={onOpenAnother} className="max-sm:size-10 max-sm:px-0" aria-label="Open another report">
            <FolderOpenIcon weight="duotone" className="size-5" aria-hidden />
            <span className="max-sm:hidden">Open another</span>
          </Button>
        )}
        <Button variant="ghost" size="icon" onClick={onToggleTheme} aria-label={theme === 'dark' ? 'Use the light theme' : 'Use the dark theme'}>
          <Icon weight="duotone" className="size-5" aria-hidden />
        </Button>
      </div>
    </header>
  )
}
