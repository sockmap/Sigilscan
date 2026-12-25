import type { Finding, Report } from './report'

export const makeFinding = (change: Partial<Finding> = {}): Finding => ({
  fingerprint: 'a',
  ruleId: 'github-token',
  severity: 'critical',
  confidence: 'high',
  path: 'src/a.ts',
  line: 3,
  column: 9,
  redacted: 'ghp_••••••••',
  snippet: 'const a = "ghp_••••••••"',
  entropy: 4.8,
  checksum: 'valid',
  occurrences: 1,
  ...change,
})

export const makeReport = (change: Partial<Report> = {}): Report => ({
  schemaVersion: 1,
  tool: { name: 'sigilscan', version: '1.0.0' },
  scan: {
    mode: 'dir',
    target: 'project',
    startedAt: '2026-01-01T10:00:00Z',
    durationMs: 12,
    filesScanned: 4,
    bytesScanned: 2048,
    commitsScanned: 0,
    skippedBinary: 0,
    skippedLarge: [],
    problems: [],
    warnings: [],
    suppressed: { baseline: 0, inline: 0, config: 0, lowConfidence: 0, lowSeverity: 0 },
  },
  rules: [
    { id: 'github-token', name: 'GitHub token', severity: 'critical', description: 'A token.', remediation: 'Revoke it.' },
    { id: 'generic-password', name: 'Hard-coded password', severity: 'high', description: 'A password.', remediation: 'Change it.' },
  ],
  findings: [
    makeFinding(),
    makeFinding({ fingerprint: 'b', ruleId: 'generic-password', severity: 'high', line: 8, checksum: 'none' }),
    makeFinding({ fingerprint: 'c', ruleId: 'generic-password', severity: 'low', path: 'b.env', checksum: 'none' }),
  ],
  ...change,
})
