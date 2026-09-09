import { Link } from 'react-router-dom';
import { Badge, Card } from '../components/ui';
import { EmptyState, ErrorState, LoadingSkeleton } from '../components/StateIndicators';
import { useAlerts } from '../hooks/useQueries';
import { ApiClientError } from '../lib/api';
import {
  formatRelativeTime,
  formatTimestamp,
  getLifecycleBadgeClass,
  getPriorityBadgeClass,
  getSeverityBadgeClass,
} from '../lib/utils';

export function AlertsPage() {
  const alertsQuery = useAlerts({ limit: 20 });

  let body;
  if (alertsQuery.isLoading) {
    body = <LoadingSkeleton lines={6} />;
  } else if (alertsQuery.error) {
    const message =
      alertsQuery.error instanceof ApiClientError
        ? alertsQuery.error.userMessage
        : 'Unable to load alerts from the backend.';
    body = (
      <ErrorState
        message={message}
        onRetry={() => {
          void alertsQuery.refetch();
        }}
      />
    );
  } else if (!alertsQuery.data || alertsQuery.data.alerts.length === 0) {
    body = <EmptyState message="No alerts are currently available. This is not an error." />;
  } else {
    body = (
      <ul className="divide-y divide-border">
        {alertsQuery.data.alerts.map((alert) => (
          <li key={alert.alert_id} className="py-4 first:pt-0 last:pb-0">
            <div className="flex flex-wrap items-center gap-2">
              <Badge className={getSeverityBadgeClass(alert.severity)}>Severity {alert.severity}</Badge>
              {alert.priority && (
                <Badge className={getPriorityBadgeClass(alert.priority)}>Priority {alert.priority}</Badge>
              )}
              <Badge className={getLifecycleBadgeClass(alert.lifecycle_state)}>{alert.lifecycle_state}</Badge>
            </div>
            <h2 className="mt-2 text-sm font-medium text-foreground">{alert.title}</h2>
            <p className="mt-1 text-sm text-muted-foreground">{alert.description}</p>
            <p className="mt-2 text-xs text-muted-foreground">
              Source {alert.source} · {formatTimestamp(alert.created_at)} · {formatRelativeTime(alert.created_at)}
            </p>
            <Link
              to={`/alerts/${alert.alert_id}`}
              className="mt-2 inline-block text-xs font-medium text-primary hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
            >
              Open placeholder detail
            </Link>
          </li>
        ))}
      </ul>
    );
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight text-foreground">Alerts</h1>
        <p className="mt-1 text-sm text-muted-foreground">
          Read-only alert list from the existing API. Investigation workflows are not implemented in this checkpoint.
        </p>
      </div>
      <Card title="Alert summary" description="Backend-provided fields only">
        {body}
      </Card>
    </div>
  );
}