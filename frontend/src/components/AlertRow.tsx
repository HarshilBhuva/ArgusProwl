export interface AlertRowProps {
  alert: {
    alert_id: string;
    title: string;
    description: string;
    severity: string;
    priority: string | null;
    lifecycle_state: string;
    source: string;
    created_at: string;
  };
  onClick?: (alertId: string) => void;
}