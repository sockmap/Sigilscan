import assert from 'node:assert/strict'
import { mkdir } from 'node:fs/promises'
import { join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { chromium } from 'playwright-core'

const [findingsPage, cleanPage, scanJson] = process.argv.slice(2)
assert(findingsPage && cleanPage && scanJson, 'usage: npm run e2e -- <findings.html> <clean.html> <scan.json>')

const shots = resolve(import.meta.dirname, '..', 'shots')
await mkdir(shots, { recursive: true })
const browser = await chromium.launch({ channel: 'msedge', headless: true })
const problems = []

async function open(path, options) {
  const context = await browser.newContext(options)
  const page = await context.newPage()
  page.on('console', (message) => ['error', 'warning'].includes(message.type()) && problems.push(message.text()))
  page.on('pageerror', (error) => problems.push(error.message))
  page.on('request', (request) => /^(https?|wss?):/.test(request.url()) && problems.push(`network request: ${request.url()}`))
  await page.goto(pathToFileURL(resolve(path)).href)
  await page.evaluate(() => document.fonts.ready)
  return page
}

async function capture(page, name) {
  await page.evaluate(() => Promise.all(document.getAnimations().map((animation) => animation.finished.catch(() => undefined))))
  await page.screenshot({ path: join(shots, `${name}.png`) })
}

async function assertNoSidewaysScroll(page) {
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)
  assert.equal(overflow, 0, 'the page scrolls sideways')
}

async function desktop() {
  const page = await open(findingsPage, { viewport: { width: 1360, height: 900 }, colorScheme: 'light' })
  await capture(page, 'desktop-light')
  const rows = page.locator('[data-row]')
  await rows.nth(0).focus()
  await page.keyboard.press('ArrowDown')
  await page.keyboard.press('Enter')
  assert.equal(await rows.nth(1).getAttribute('aria-current'), 'true')
  await page.getByRole('searchbox').fill('nothing has this text')
  await page.getByText('Nothing matches these filters').waitFor()
  await capture(page, 'desktop-no-match')
  await page.getByRole('button', { name: 'Clear filters' }).click()
  await page.getByRole('button', { name: 'Use the dark theme' }).click()
  await capture(page, 'desktop-dark')
  await assertNoSidewaysScroll(page)
}

async function mobile() {
  const page = await open(findingsPage, { viewport: { width: 390, height: 844 }, hasTouch: true, isMobile: true, reducedMotion: 'reduce' })
  await assertNoSidewaysScroll(page)
  await capture(page, 'mobile')
  const row = page.locator('[data-row]').first()
  await row.click()
  const sheet = page.getByRole('dialog', { name: 'Finding details' })
  await sheet.waitFor()
  await capture(page, 'mobile-detail')
  await page.keyboard.press('Escape')
  await sheet.waitFor({ state: 'detached' })
  assert(await row.evaluate((element) => element === document.activeElement), 'focus returns to the row')
}

async function clean() {
  const page = await open(cleanPage, { viewport: { width: 1360, height: 900 } })
  await page.getByRole('heading', { name: 'No secrets found' }).waitFor()
  await capture(page, 'clean')
  await page.getByRole('button', { name: 'Open another report' }).click()
  await page.getByLabel('Report file').setInputFiles({ name: 'bad.json', mimeType: 'application/json', buffer: Buffer.from('{') })
  await page.getByRole('alert').waitFor()
  await capture(page, 'open-error')
  await page.getByLabel('Report file').setInputFiles(scanJson)
  await page.locator('[data-row]').first().waitFor()
}

try {
  await desktop()
  await mobile()
  await clean()
  assert.deepEqual(problems, [])
  process.stdout.write('report: desktop, mobile, clean and open-file checks passed with no console errors or requests\n')
} finally {
  await browser.close()
}
