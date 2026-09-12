import { NavLink } from 'react-router-dom';
import { cn } from '../lib/utils';

const NAV_ITEMS = [
  { to: '/', label: 'Dashboard', end: true },
  { to: '/alerts', label: 'Alerts', end: false },
  { to: '/incidents', label: 'Incidents', end: false },
  { to: '/entities', label: 'Entities', end: false },
  { to: '/rules', label: 'Rules', end: false },
  { to: '/attck', label: 'ATT&CK', end: false },
];

function NavItems({ className }: { className?: string }) {
  return (
    <nav aria-label="Primary" className={className}>
      {NAV_ITEMS.map((item) => (
        <NavLink
          key={item.to}
          to={item.to}
          end={item.end}
          className={({ isActive }) =>
            cn(
              'rounded-md px-3 py-2 text-sm font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary',
              isActive
                ? 'bg-primary/10 text-primary'
                : 'text-muted-foreground hover:bg-muted hover:text-foreground',
            )
          }
        >
          {item.label}
        </NavLink>
      ))}
    </nav>
  );
}

export function Sidebar() {
  return (
    <aside className="hidden w-60 shrink-0 border-r border-border bg-popover p-4 md:block">
      <div className="px-2">
        <h1 className="text-lg font-semibold tracking-tight text-foreground">ArgusProwl — Threat Hunter</h1>
        <p className="mt-1 text-xs text-muted-foreground">Security operations console</p>
      </div>
      <NavItems className="mt-8 flex flex-col gap-1" />
      <p className="mt-8 px-2 text-xs text-muted-foreground">Phase 7.1-B foundation</p>
    </aside>
  );
}

export function Header() {
  return (
    <header className="border-b border-border bg-popover px-4 py-3 sm:px-6">
      <div className="flex items-center justify-between gap-4">
        <div>
          <p className="text-sm font-semibold text-foreground">ArgusProwl — Threat Hunter</p>
          <p className="text-xs text-muted-foreground">Operations dashboard</p>
        </div>
        <p className="hidden text-xs text-muted-foreground sm:block">Read-only API view</p>
      </div>
    </header>
  );
}

export function MobileNav() {
  return (
    <div className="border-t border-border bg-popover px-2 py-2 md:hidden">
      <NavItems className="flex items-center justify-around" />
    </div>
  );
}