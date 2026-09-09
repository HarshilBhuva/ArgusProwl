import { Link, useParams } from 'react-router-dom';
import { Card } from '../components/ui';

export function EntitiesPage() {
  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight text-foreground">Entities</h1>
        <p className="mt-1 text-sm text-muted-foreground">Future investigation area</p>
      </div>
      <Card title="Not implemented in Phase 7.1-B">
        <p className="text-sm text-muted-foreground">
          Entity investigation is reserved for a later phase. No entity findings are generated in the frontend.
        </p>
      </Card>
    </div>
  );
}

export function EntityDetailPage(props: { type?: string; id?: string }) {
  const params = useParams<{ type: string; id: string }>();
  const entityType = props.type || params.type || 'unknown';
  const entityId = props.id || params.id || 'unknown';

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight text-foreground">Entity detail</h1>
        <p className="mt-1 text-sm text-muted-foreground">Future investigation area</p>
      </div>
      <Card title="Not implemented in Phase 7.1-B">
        <p className="text-sm text-muted-foreground">
          Entity investigation for{' '}
          <span className="font-mono text-foreground">
            {entityType}:{entityId}
          </span>{' '}
          is not implemented in this checkpoint.
        </p>
        <Link
          to="/"
          className="mt-4 inline-block text-sm font-medium text-primary hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
        >
          Back to dashboard
        </Link>
      </Card>
    </div>
  );
}