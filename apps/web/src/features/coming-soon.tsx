import { useRouterState } from '@tanstack/react-router';
import { Compass, FileBarChart, Library, Telescope } from 'lucide-react';
import { EmptyState } from '@/components/ui/feedback';
import { PageHeader } from '@/components/panel';

const COPY: Record<string, { title: string; icon: typeof Compass; text: string }> = {
  '/hunting': { title: 'Threat hunting', icon: Compass, text: 'Search builder, saved hunts, query history and evidence export are planned after Phase 1.' },
  '/intelligence': { title: 'Intelligence', icon: Library, text: 'IOC search, source metadata, vulnerability list and ATT&CK mapping are planned after Phase 1. Threat-intel matches already appear on alert evidence.' },
  '/reports': { title: 'Reports', icon: FileBarChart, text: 'SOC metrics, customer service reports and scheduled exports are planned after Phase 1. Case evidence bundles can already be exported.' },
};

export function ComingSoonPage() {
  const path = useRouterState({ select: (s) => s.location.pathname });
  const c = COPY[path] ?? { title: 'Coming soon', icon: Telescope, text: 'This area is not part of Phase 1.' };
  return (
    <>
      <PageHeader eyebrow="Roadmap" title={c.title} />
      <div className="glass"><EmptyState icon={c.icon} title="Coming soon">{c.text}</EmptyState></div>
    </>
  );
}
