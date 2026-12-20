
import {
  apiGet,
  type AccessTokenProvider,
} from './apiClient'

import type {
  IngestionHealthSnapshot,
} from '../types/ingestionHealth'

/**
 * Retrieves the read only SOC ingestion health snapshot.
 *
 * Authentication is handled by the existing Keycloak
 * access-token provider and shared API client.
 */
export async function getIngestionHealth(
  getAccessToken: AccessTokenProvider,
  signal?: AbortSignal,
): Promise<IngestionHealthSnapshot> {
  return apiGet<IngestionHealthSnapshot>(
    '/api/v1/ingestion/health',
    getAccessToken,
    signal,
  )
}
