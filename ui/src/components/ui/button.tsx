import { cva, type VariantProps } from 'class-variance-authority'
import type { ComponentProps } from 'react'
import { cn } from '../../lib/cn'

const styles = cva('inline-flex items-center justify-center gap-2 whitespace-nowrap transition-colors disabled:opacity-60', {
  variants: {
    variant: {
      solid: 'bg-seal text-seal-ink hover:bg-ink hover:text-paper',
      outline: 'border border-ink text-ink hover:bg-ink hover:text-paper',
      ghost: 'text-ink hover:bg-shade',
      desk: 'text-desk-ink underline-offset-4 hover:underline',
    },
    size: { medium: 'h-11 px-5', icon: 'size-11' },
  },
  defaultVariants: { variant: 'outline', size: 'medium' },
})

export function Button({ className, variant, size, ...props }: ComponentProps<'button'> & VariantProps<typeof styles>) {
  return <button type="button" className={cn(styles({ variant, size }), className)} {...props} />
}
