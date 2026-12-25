import { XIcon } from '@phosphor-icons/react'
import { useLayoutEffect, useRef, type ReactNode } from 'react'
import { Button } from './button'

export function Sheet({ label, onClose, children }: { label: string; onClose: () => void; children: ReactNode }) {
  const dialog = useRef<HTMLDialogElement>(null)
  useLayoutEffect(() => {
    const element = dialog.current
    element?.showModal()
    document.documentElement.style.overflow = 'hidden'
    return () => {
      element?.close()
      document.documentElement.style.overflow = ''
    }
  }, [])
  return (
    <dialog
      ref={dialog}
      aria-label={label}
      onCancel={(event) => {
        event.preventDefault()
        onClose()
      }}
      onClick={(event) => event.target === event.currentTarget && onClose()}
      className="animate-rise fixed inset-x-0 top-auto bottom-0 m-0 max-h-[88dvh] w-full max-w-none overflow-y-auto overscroll-contain border-t-4 border-double border-line bg-paper text-ink"
    >
      <div className="sticky top-0 z-10 flex justify-end bg-paper px-3 pt-3">
        <Button variant="ghost" size="icon" aria-label="Close details" onClick={onClose}>
          <XIcon weight="duotone" className="size-5" aria-hidden />
        </Button>
      </div>
      <div className="px-5 pb-8">{children}</div>
    </dialog>
  )
}
