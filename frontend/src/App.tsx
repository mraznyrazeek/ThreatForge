
import { lazy, Suspense, useState } from 'react'

import { AppLayout } from './components/layout/AppLayout'
import { OverviewPage } from './features/overview/OverviewPage'
import { IndicatorsPage } from './features/indicators/IndicatorsPage'

import type { AppPage } from './types/navigation'

const AnalyticsPage = lazy(async () => {
  const module = await import(
    './features/analytics/AnalyticsPage'
  )

  return {
    default: module.AnalyticsPage,
  }
})

const IngestionHealthPage = lazy(async () => {
  const module = await import(
    './features/ingestion/IngestionHealthPage'
  )

  return {
    default: module.IngestionHealthPage,
  }
})

function PageLoading({ label }: { label: string }) {
  return (
    <div
      role="status"
      className="flex min-h-[280px] items-center justify-center gap-3 rounded-lg border border-[#305147] bg-[#101A1D]"
    >
      <span
        aria-hidden="true"
        className="h-5 w-5 animate-spin rounded-full border-2 border-[#31594C] border-t-[#51E9B5]"
      />

      <span className="font-mono text-xs text-[#9EDAC1]">
        {label}
      </span>
    </div>
  )
}

function App() {
  const [activePage, setActivePage] =
    useState<AppPage>('overview')

  return (
    <AppLayout
      activePage={activePage}
      onNavigate={setActivePage}
    >
      {activePage === 'overview' && (
        <OverviewPage />
      )}

      {activePage === 'indicators' && (
        <IndicatorsPage />
      )}

      {activePage === 'analytics' && (
        <Suspense
          fallback={
            <PageLoading label="Loading threat analytics..." />
          }
        >
          <AnalyticsPage />
        </Suspense>
      )}

      {activePage === 'ingestion' && (
        <Suspense
          fallback={
            <PageLoading label="Loading ingestion health..." />
          }
        >
          <IngestionHealthPage />
        </Suspense>
      )}
    </AppLayout>
  )
}

export default App
