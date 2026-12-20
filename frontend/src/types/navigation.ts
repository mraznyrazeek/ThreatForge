
export type AppPage =
  | 'overview'
  | 'indicators'
  | 'analytics'
  | 'ingestion'

export const PAGE_TITLES: Record<AppPage, string> = {
  overview: 'Overview',
  indicators: 'Threat Indicators',
  analytics: 'Threat Analytics',
  ingestion: 'Ingestion Health',
}
