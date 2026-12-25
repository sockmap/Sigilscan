import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { App } from './App'
import { makeReport } from './lib/sample'

beforeEach(() => {
  vi.stubGlobal('matchMedia', (query: string) => ({ matches: query.includes('min-width'), addEventListener: vi.fn(), removeEventListener: vi.fn() }))
})

afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
})

const show = (change = {}) => render(<App embedded={JSON.stringify(makeReport(change))} />)

it('shows the first finding and follows the selection', () => {
  show()
  expect(screen.getByRole('heading', { level: 1 }).textContent).toBe('3 secrets in 2 files')
  expect(screen.getByRole('complementary').textContent).toContain('Revoke it.')
  fireEvent.click(screen.getByText('line 8'))
  expect(screen.getByRole('complementary').textContent).toContain('Change it.')
})

it('filters, reports an empty result and recovers', async () => {
  show()
  fireEvent.click(screen.getByRole('button', { name: /low/i, pressed: false }))
  expect(screen.getByRole('status').textContent).toBe('Showing 1 of 3 secrets')
  fireEvent.change(screen.getByRole('searchbox'), { target: { value: 'nowhere' } })
  fireEvent.click(await screen.findByRole('button', { name: 'Clear filters' }))
  await waitFor(() => expect(screen.getByRole('status').textContent).toBe('Showing 3 of 3 secrets'))
})

it('does not call an incomplete scan clean', () => {
  const { scan } = makeReport()
  show({ findings: [], scan: { ...scan, problems: [{ path: 'locked.txt', message: 'denied' }] } })
  expect(screen.getByRole('heading', { level: 1 }).textContent).toContain('incomplete')
  expect(screen.getByText('Not scanned: locked.txt (denied)')).toBeTruthy()
})

it('explains a damaged report and opens a good one', async () => {
  render(<App embedded="{" />)
  expect(screen.getByRole('alert').textContent).toContain('not valid JSON')
  const file = new File([JSON.stringify(makeReport())], 'scan.json')
  fireEvent.change(screen.getByLabelText('Report file'), { target: { files: [file] } })
  expect(await screen.findByText('3 secrets in 2 files')).toBeTruthy()
})

it('starts with the open screen when nothing is embedded', () => {
  render(<App embedded="" />)
  expect(screen.getByRole('button', { name: 'Choose a file' })).toBeTruthy()
  expect(screen.queryByRole('alert')).toBeNull()
})
