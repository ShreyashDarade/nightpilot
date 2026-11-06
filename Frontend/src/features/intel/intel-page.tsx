import { useNavigate, useSearch } from '@tanstack/react-router';
import { Bug, Grid3x3, Search, Server, ShieldAlert } from 'lucide-react';
import { PageHeader } from '@/components/panel';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/overlay';
import { AssetDrawer, AssetsTab, VulnerabilitiesTab } from './intel-assets';
import { AttackTab } from './intel-attack';
import { IocLookupTab, TenantIocsTab } from './intel-lookup';

export type IntelTab = 'lookup' | 'iocs' | 'techniques' | 'assets' | 'vulnerabilities';
export interface IntelSearch {
  tab?: IntelTab;
  ioc?: string;
  technique?: string;
  asset?: string;
}
export const INTEL_TABS: IntelTab[] = ['lookup', 'iocs', 'techniques', 'assets', 'vulnerabilities'];

export function IntelPage() {
  const search = useSearch({ strict: false }) as IntelSearch;
  const navigate = useNavigate();
  const tab = search.tab ?? 'lookup';
  const go = (patch: IntelSearch, replace = false) => void navigate({ to: '/intel', search: { ...search, ...patch }, replace } as never);

  return (
    <>
      <PageHeader
        eyebrow="Intelligence"
        title="Threat intelligence"
        subtitle="Indicator lookups, ATT&CK coverage, asset context and vulnerabilities for this tenant. Intel verdicts are a display aid, not proof."
      />
      <Tabs value={tab} onValueChange={(v) => go({ tab: v as IntelTab }, true)}>
        <TabsList aria-label="Intelligence views" className="overflow-x-auto">
          <TabsTrigger value="lookup"><Search className="h-4 w-4" aria-hidden /> IOC lookup</TabsTrigger>
          <TabsTrigger value="iocs"><ShieldAlert className="h-4 w-4" aria-hidden /> Seen in this tenant</TabsTrigger>
          <TabsTrigger value="techniques"><Grid3x3 className="h-4 w-4" aria-hidden /> ATT&amp;CK</TabsTrigger>
          <TabsTrigger value="assets"><Server className="h-4 w-4" aria-hidden /> Assets</TabsTrigger>
          <TabsTrigger value="vulnerabilities"><Bug className="h-4 w-4" aria-hidden /> Vulnerabilities</TabsTrigger>
        </TabsList>
        <TabsContent value="lookup" className="pt-5 outline-none">
          <IocLookupTab initial={search.ioc} onSubmit={(ioc) => go({ ioc }, true)} />
        </TabsContent>
        <TabsContent value="iocs" className="pt-5 outline-none">
          <TenantIocsTab onOpen={(ioc) => go({ tab: 'lookup', ioc })} />
        </TabsContent>
        <TabsContent value="techniques" className="pt-5 outline-none">
          <AttackTab selected={search.technique} onSelect={(technique) => go({ technique })} />
        </TabsContent>
        <TabsContent value="assets" className="pt-5 outline-none">
          <AssetsTab onAsset={(asset) => go({ asset })} />
        </TabsContent>
        <TabsContent value="vulnerabilities" className="pt-5 outline-none">
          <VulnerabilitiesTab onAsset={(asset) => go({ asset })} />
        </TabsContent>
      </Tabs>
      {search.asset && <AssetDrawer id={search.asset} onClose={() => go({ asset: undefined })} />}
    </>
  );
}
