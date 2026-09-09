import { describe, it, expect, vi } from 'vitest';
import { render, screen } from '@testing-library/react';
import '@testing-library/jest-dom/vitest';

vi.mock('./lib/api', () => ({
  api: {
    health: vi.fn(),
    metrics: vi.fn(),
    alerts: vi.fn(),
  },
  ApiClientError: class ApiClientError extends Error {
    statusCode: number;
    userMessage: string;
    constructor(statusCode: number, userMessage: string) {
      super(userMessage);
      this.name = 'ApiClientError';
      this.statusCode = statusCode;
      this.userMessage = userMessage;
    }
  },
}));

vi.mock('./hooks/useQueries', () => ({
  useHealth: vi.fn(),
  useMetrics: vi.fn(),
  useAlerts: vi.fn(),
}));

import { useHealth, useMetrics, useAlerts } from './hooks/useQueries';
import App from './App';

const mockUseHealth = useHealth as ReturnType<typeof vi.fn>;
const mockUseMetrics = useMetrics as ReturnType<typeof vi.fn>;
const mockUseAlerts = useAlerts as ReturnType<typeof vi.fn>;

describe('Threat Hunter Frontend', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('renders the application shell', () => {
    mockUseHealth.mockReturnValue({ data: null, isLoading: false, error: null });
    mockUseMetrics.mockReturnValue({ data: null, isLoading: false, error: null });
    mockUseAlerts.mockReturnValue({ data: null, isLoading: false, error: null });

    render(<App />);

    expect(screen.getByRole('heading', { name: /Operations Dashboard/i })).toBeInTheDocument();
  });

  it('shows health status when available', async () => {
    mockUseHealth.mockReturnValue({
      data: { status: 'healthy', version: '0.1.0', uptime_seconds: 3600, checked_at: new Date().toISOString(), components: [] },
      isLoading: false,
      error: null,
    });
    mockUseMetrics.mockReturnValue({ data: null, isLoading: false, error: null });
    mockUseAlerts.mockReturnValue({ data: null, isLoading: false, error: null });

    render(<App />);

    expect(await screen.findByRole('heading', { name: /System Health/i })).toBeInTheDocument();
  });

  it('shows loading state while fetching', () => {
    mockUseHealth.mockReturnValue({ data: null, isLoading: true, error: null });
    mockUseMetrics.mockReturnValue({ data: null, isLoading: true, error: null });
    mockUseAlerts.mockReturnValue({ data: null, isLoading: true, error: null });

    render(<App />);

    expect(screen.getByRole('heading', { name: /System Health/i })).toBeInTheDocument();
  });

  it('shows error state when API is unavailable', () => {
    mockUseHealth.mockReturnValue({ data: null, isLoading: false, error: new Error('API unavailable') });
    mockUseMetrics.mockReturnValue({ data: null, isLoading: false, error: null });
    mockUseAlerts.mockReturnValue({ data: null, isLoading: false, error: null });

    render(<App />);

    expect(screen.getByText(/Backend status unavailable/i)).toBeInTheDocument();
  });
});