import { Link, useParams } from 'react-router-dom';
import { Card } from '../components/ui';

export function IncidentsPage() {
  return (
    <div className="space-y-4">
      <div>
        <h1 className="text-lg font-bold text-foreground uppercase tracking-tight">Incidents</h1>
        <p className="mt-0.5 text-[11px] font-mono text-muted-foreground">Investigation workspace — deferred to Phase 7.2</p>
      </div>
      <Card title="Workspace Pending" description="Phase 7.2 feature placeholder">
        <p className="text-xs text-muted-foreground font-mono">
          Incident correlation and investigation workflows are not yet implemented. This module is reserved.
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