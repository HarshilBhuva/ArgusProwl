import { useQuery } from '@tanstack/react-query';
import { api } from '../lib/api';
import type { AlertSearchParams } from '../types/api';

export const queryKeys = {
  health: ['health'] as const,
  metrics: ['metrics'] as const,
  alerts: (params: AlertSearchParams = {}) => ['alerts', params] as const,
  alertDetail: (alertId: string) => ['alerts', alertId] as const,
};

export function useHealth() {
  return useQuery({
    queryKey: queryKeys.health,
    queryFn: () => api.health(),
    retry: 1,
    staleTime: 30_000,
  });
}

export function useMetrics() {
  return useQuery({
    queryKey: queryKeys.metrics,
    queryFn: () => api.metrics(),
    retry: 1,
    staleTime: 30_000,
  });
}

export function useAlerts(params: AlertSearchParams = {}) {
  return useQuery({
    queryKey: queryKeys.alerts(params),
    queryFn: () => api.alerts(params),
    retry: 1,
    staleTime: 15_000,
  });
}

export function useAlertDetail(alertId: string | null) {
  return useQuery({
    queryKey: queryKeys.alertDetail(alertId ?? ''),
    queryFn: () => api.alertDetail(alertId ?? ''),
    enabled: !!alertId,
    retry: 1,
    staleTime: 15_000,
  });
}