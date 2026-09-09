import { Link, useParams } from 'react-router-dom';
import { Card } from '../components/ui';
import { AlertsPage } from './AlertsPage';

export function AlertDetailPage({ alertId }: { alertId?: string }) {
  const params = useParams<{ id: string }>();
  const id = alertId || params.id || 'unknown';

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight text-foreground">Alert detail</h1>
        <p className="mt-1 text-sm text-muted-foreground">Future investigation area</p>
      </div>
      <Card title="Not implemented in Phase 7.1-B">
        <p className="text-sm text-muted-foreground">
          Alert investigation for <span className="font-mono text-foreground">{id}</span> is reserved for a later
          phase. No findings, annotations, or timeline reconstruction are available here.
        </p>
        <Link
          to="/alerts"
          className="mt-4 inline-block text-sm font-medium text-primary hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
        >
          Back to alerts
        </Link>
      </Card>
    </div>
  );
}

export function AlertsListPage() {
  return <AlertsPage />;
}