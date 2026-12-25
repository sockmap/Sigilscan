import { render } from '@testing-library/react'
import { expect, it } from 'vitest'
import { Redacted } from './redacted'

it('covers each mask with a bar and keeps the rest readable', () => {
  const { container } = render(<Redacted text={'a="ghp_••••••••" b="••••••••" •'} />)
  expect([...container.querySelectorAll('span')].map((bar) => bar.textContent)).toEqual(['••••••••', '••••••••'])
  expect(container.textContent).toBe('a="ghp_••••••••" b="••••••••" •')
})
