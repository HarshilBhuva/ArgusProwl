import { Link, useParams } from 'react-router-dom';
import { Card } from '../components/ui';

export function IncidentsPage() {
  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight text-foreground">Incidents</h1>
        <p className="mt-1 text-sm text-muted-foreground">Future investigation area</p>
      </div>
      <Card title="Not implemented in Phase 7.1-B">
        <p className="text-sm text-muted-foreground">
          Incident workspace functionality is intentionally deferred. This page exists only to reserve navigation.
        </p>
      </Card>
    </div>
  );
}

export function IncidentDetailPage({ incidentId }: { incidentId?: string }) {
  const params = useParams<{ id: string }>();
  const id = incidentId || params.id || 'unknown';

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight text-foreground">Incident detail</h1>
        <p className="mt-1 text-sm text-muted-foreground">Future investigation area</p>
      </div>
      <Card title="Not implemented in Phase 7.1-B">
        <p className="text-sm text-muted-foreground">
          Incident investigation for <span className="font-mono text-foreground">{id}</span> is not implemented in this
          checkpoint.
        </p>
        <Link
          to="/incidents"
          className="mt-4 inline-block text-sm font-medium text-primary hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
        >
          Back to incidents
        </Link>
      </Card>
    </div>
  );
}