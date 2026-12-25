import { describe, expect, it } from 'vitest'
import { countBySeverity, filterFindings, formatBytes, formatDate, groupByPath, parseReport, plural, type Finding } from './report'
import { makeFinding, makeReport } from './sample'

const filters = (change = {}) => ({ text: '', severities: new Set<Finding['severity']>(), ruleId: '', ...change })

describe('parseReport', () => {
  it('accepts a report', () => {
    expect(parseReport(JSON.stringify(makeReport())).findings).toHaveLength(3)
  })

  it.each([
    ['{', 'not valid JSON'],
    ['[]', 'not written by Sigilscan'],
    ['null', 'not written by Sigilscan'],
    [JSON.stringify({ ...makeReport(), schemaVersion: 2 }), 'format 2'],
    [JSON.stringify({ ...makeReport(), scan: {} }), 'damaged'],
    [JSON.stringify({ ...makeReport(), findings: [{}] }), 'damaged'],
    [JSON.stringify({ ...makeReport(), findings: [{ ...makeFinding(), severity: 'huge' }] }), 'damaged'],
    [JSON.stringify({ ...makeReport(), findings: [{ ...makeFinding(), commit: null }] }), 'damaged'],
  ])('rejects %s', (text, message) => {
    expect(() => parseReport(text)).toThrow(message)
  })
})

describe('filterFindings', () => {
  const report = makeReport()

  it('needs every word to match, in any field', () => {
    expect(filterFindings(report, filters({ text: 'GITHUB src' })).map((item) => item.fingerprint)).toEqual(['a'])
    expect(filterFindings(report, filters({ text: 'github nowhere' }))).toEqual([])
  })

  it('combines severity and rule', () => {
    expect(filterFindings(report, filters({ severities: new Set(['low']) }))).toHaveLength(1)
    expect(filterFindings(report, filters({ severities: new Set(['low']), ruleId: 'github-token' }))).toHaveLength(0)
  })
})

it('groups by path in order and counts severities', () => {
  const { findings } = makeReport()
  expect(groupByPath(findings).map((group) => [group.path, group.findings.length])).toEqual([['src/a.ts', 2], ['b.env', 1]])
  expect(countBySeverity(findings)).toEqual({ critical: 1, high: 1, medium: 0, low: 1 })
})

it('formats values', () => {
  expect([plural(1, 'file'), plural(1200, 'file')]).toEqual(['1 file', '1,200 files'])
  expect([formatBytes(12), formatBytes(2048), formatBytes(3 << 20)]).toEqual(['12 B', '2.0 KiB', '3.0 MiB'])
  expect(formatDate('not a date')).toBe('not a date')
})
