import { cva, type VariantProps } from 'class-variance-authority'
import type { ComponentProps } from 'react'
import { cn } from '../../lib/cn'

const styles = cva('inline-flex items-center justify-center gap-2 rounded-lg font-medium whitespace-nowrap transition-colors active:translate-y-px disabled:opacity-50', {
  variants: {
    variant: {
      solid: 'bg-seal text-seal-ink hover:bg-seal/88',
      outline: 'border border-line bg-surface text-ink hover:bg-raised',
      ghost: 'text-muted hover:bg-raised hover:text-ink',
    },
    size: { medium: 'h-10 px-4 text-[0.9375rem]', icon: 'size-10' },
  },
  defaultVariants: { variant: 'outline', size: 'medium' },
})

export function Button({ className, variant, size, ...props }: ComponentProps<'button'> & VariantProps<typeof styles>) {
  return <button type="button" className={cn(styles({ variant, size }), className)} {...props} />
}
