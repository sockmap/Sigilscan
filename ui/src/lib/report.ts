export const severities = ['critical', 'high', 'medium', 'low'] as const
export type Severity = (typeof severities)[number]
export type Confidence = 'high' | 'medium' | 'low'
export type Checksum = 'none' | 'valid' | 'invalid'

export interface Commit {
  hash: string
  author: string
  date: string
  inHead: boolean
}

export interface Finding {
  fingerprint: string
  ruleId: string
  severity: Severity
  confidence: Confidence
  path: string
  line: number
  column: number
  redacted: string
  snippet: string
  entropy: number
  checksum: Checksum
  occurrences: number
  commit?: Commit
}

export interface Rule {
  id: string
  name: string
  severity: Severity
  description: string
  remediation: string
  checksum?: string
}

export interface Scan {
  mode: string
  target: string
  startedAt: string
  durationMs: number
  filesScanned: number
  bytesScanned: number
  commitsScanned: number
  skippedBinary: number
  skippedLarge: string[]
  problems: { path: string; message: string }[]
  warnings: string[]
  suppressed: { baseline: number; inline: number; config: number; lowConfidence: number; lowSeverity: number }
}

export interface Report {
  schemaVersion: 1
  tool: { name: string; version: string }
  scan: Scan
  rules: Rule[]
  findings: Finding[]
}

export interface Filters {
  text: string
  severities: ReadonlySet<Severity>
  ruleId: string
}

export interface Group {
  path: string
  findings: Finding[]
}

const isRecord = (value: unknown): value is Record<string, unknown> => typeof value === 'object' && value !== null && !Array.isArray(value)

const hasStrings = (value: Record<string, unknown>, ...names: string[]) => names.every((name) => typeof value[name] === 'string')

const hasNumbers = (value: Record<string, unknown>, ...names: string[]) => names.every((name) => Number.isFinite(value[name]))

const isSeverity = (value: unknown) => severities.some((severity) => severity === value)

const isCommit = (value: unknown) => isRecord(value) && hasStrings(value, 'hash', 'author', 'date') && typeof value.inHead === 'boolean'

const isFinding = (value: unknown): value is Finding =>
  isRecord(value) &&
  hasStrings(value, 'fingerprint', 'ruleId', 'path', 'redacted', 'snippet', 'confidence', 'checksum') &&
  hasNumbers(value, 'line', 'column', 'occurrences', 'entropy') &&
  isSeverity(value.severity) &&
  (value.commit === undefined || isCommit(value.commit))

const isRule = (value: unknown): value is Rule =>
  isRecord(value) && hasStrings(value, 'id', 'name', 'description', 'remediation') && isSeverity(value.severity)

const isScan = (value: unknown): value is Scan =>
  isRecord(value) &&
  hasStrings(value, 'mode', 'target', 'startedAt') &&
  hasNumbers(value, 'durationMs', 'filesScanned', 'bytesScanned', 'commitsScanned', 'skippedBinary') &&
  Array.isArray(value.skippedLarge) &&
  value.skippedLarge.every((path) => typeof path === 'string') &&
  Array.isArray(value.problems) &&
  value.problems.every((problem) => isRecord(problem) && hasStrings(problem, 'path', 'message')) &&
  Array.isArray(value.warnings) &&
  value.warnings.every((warning) => typeof warning === 'string') &&
  isRecord(value.suppressed) &&
  hasNumbers(value.suppressed, 'baseline', 'inline', 'config', 'lowConfidence', 'lowSeverity')

export function parseReport(text: string): Report {
  let value: unknown
  try {
    value = JSON.parse(text)
  } catch {
    throw new Error('This file is not valid JSON.')
  }
  if (!isRecord(value) || !isRecord(value.tool) || value.tool.name !== 'sigilscan' || typeof value.tool.version !== 'string') {
    throw new Error('This file was not written by Sigilscan.')
  }
  if (value.schemaVersion !== 1) {
    throw new Error(`This report uses format ${String(value.schemaVersion)}, and this page reads format 1.`)
  }
  if (!isScan(value.scan) || !Array.isArray(value.rules) || !value.rules.every(isRule) || !Array.isArray(value.findings) || !value.findings.every(isFinding)) {
    throw new Error('The report is damaged or incomplete.')
  }
  return value as unknown as Report
}

export function filterFindings(report: Report, filters: Filters): Finding[] {
  const names = new Map(report.rules.map((rule) => [rule.id, rule.name]))
  const words = filters.text.toLowerCase().split(/\s+/).filter(Boolean)
  return report.findings.filter((finding) => {
    if (filters.severities.size > 0 && !filters.severities.has(finding.severity)) return false
    if (filters.ruleId && finding.ruleId !== filters.ruleId) return false
    const haystack = [finding.path, finding.ruleId, names.get(finding.ruleId), finding.snippet, finding.commit?.hash, finding.commit?.author].join(' ').toLowerCase()
    return words.every((word) => haystack.includes(word))
  })
}

export function groupByPath(findings: Finding[]): Group[] {
  const groups = new Map<string, Finding[]>()
  for (const finding of findings) {
    const existing = groups.get(finding.path)
    if (existing) existing.push(finding)
    else groups.set(finding.path, [finding])
  }
  return [...groups].map(([path, items]) => ({ path, findings: items }))
}

export function countBySeverity(findings: Finding[]): Record<Severity, number> {
  const counts = { critical: 0, high: 0, medium: 0, low: 0 }
  for (const finding of findings) counts[finding.severity]++
  return counts
}

export const plural = (count: number, noun: string) => `${count.toLocaleString('en')} ${noun}${count === 1 ? '' : 's'}`

export function formatBytes(bytes: number): string {
  if (bytes >= 1 << 20) return `${(bytes / (1 << 20)).toFixed(1)} MiB`
  if (bytes >= 1 << 10) return `${(bytes / (1 << 10)).toFixed(1)} KiB`
  return `${bytes} B`
}

export function formatDuration(milliseconds: number): string {
  return milliseconds < 1000 ? `${milliseconds} ms` : `${(milliseconds / 1000).toFixed(1)} s`
}

export function formatDate(text: string): string {
  const date = new Date(text)
  return Number.isNaN(date.getTime()) ? text : date.toLocaleString('en', { dateStyle: 'medium', timeStyle: 'short' })
}
