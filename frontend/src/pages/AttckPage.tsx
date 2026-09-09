import { Card } from '../components/ui';

export function AttckPage() {
  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight text-foreground">ATT&CK</h1>
        <p className="mt-1 text-sm text-muted-foreground">Future investigation area</p>
      </div>
      <Card title="Not implemented in Phase 7.1-B">
        <p className="text-sm text-muted-foreground">
          ATT&CK investigation visualization is intentionally out of scope. Backend-provided ATT&CK observations are not
          reinterpreted in the frontend.
        </p>
      </Card>
    </div>
  );
}