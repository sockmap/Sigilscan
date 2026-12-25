import { useState } from 'react'
import { OpenReport } from './components/open-report'
import { ReportView } from './components/report-view'
import { TopBar } from './components/top-bar'
import { useTheme } from './lib/hooks'
import { parseReport, type Report } from './lib/report'

interface Loaded {
  report?: Report
  error?: string
}

function loadEmbedded(text: string): Loaded {
  if (!text.trim()) return {}
  try {
    return { report: parseReport(text) }
  } catch (failure) {
    return { error: failure instanceof Error ? failure.message : 'The embedded report could not be read.' }
  }
}

export function App({ embedded }: { embedded: string }) {
  const [theme, toggleTheme] = useTheme()
  const [loaded, setLoaded] = useState(() => loadEmbedded(embedded))
  const { report, error } = loaded
  return (
    <>
      <TopBar theme={theme} onToggleTheme={toggleTheme} onOpenAnother={report && (() => setLoaded({}))} />
      {report ? <ReportView report={report} /> : <OpenReport initialError={error} onOpen={(opened) => setLoaded({ report: opened })} />}
    </>
  )
}
