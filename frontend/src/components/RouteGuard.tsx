import { useEffect } from 'react';
import { useNavigate } from 'react-router-dom';

export function RouteGuard({ children }: { children: React.ReactNode }) {
  const navigate = useNavigate();

  useEffect(() => {
    // Add any global route guards here in the future
  }, [navigate]);

  return <>{children}</>;
}