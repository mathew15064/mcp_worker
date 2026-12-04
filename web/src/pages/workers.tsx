import { useCallback, useEffect, useRef, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { Activity, Ban, CircleCheck, Copy, KeyRound, Pencil, Plus, RefreshCw, ScanSearch, Server, ShieldCheck, ShieldX, Trash2 } from 'lucide-react';
import { toast } from 'sonner';
import { WorkerInstallGuide } from '@/components/worker-install-guide';
import { DevWorkerInstall } from '@/components/dev-worker-install';
import { RowActions } from '@/components/row-actions';
import { useIsMobile } from '@/hooks/use-mobile';
import type { Worker } from '@/types';
import { useApp } from '@/app-context';
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import {
  EmptyState,
  EnrollmentDialog,
  Field,
  FormDialog,
  PageHeading,
  SecurityNote,
  Section,
  StatusBadge,
} from '@/components/common';

function EnrollmentTokenForm({
  action,
  returnTo,
}: {
  action: string;
  returnTo?: string;
}) {
  return (
    <FormDialog
      title="Generate one-time Worker enrollment"
      description="Create a short-lived token and copy it when it appears. It will not be shown again."
      action={action}
      trigger={
        <Button size="sm">
          {returnTo ? <KeyRound className="size-4" /> : <Plus className="size-4" />}
          {returnTo ? 'Get enrollment token' : 'Enroll Worker'}
        </Button>
      }
      submitLabel="Generate token"
    >
      {returnTo && <input type="hidden" name="return_to" value={returnTo} />}
      <Field label="Lifetime (seconds)">
        <Input name="ttl_seconds" type="number" min={60} max={3600} defaultValue={600} />
      </Field>
      <SecurityNote>
        Token can be used once. It is not an approval to publish unsigned Worker binaries.
      </SecurityNote>
    </FormDialog>
  );
}

export function WorkersPage({ personal = false }: { personal?: boolean }) {
  const { state, refresh, busy } = useApp();
  const [working, setWorking] = useState<string | null>(null);
  const [checkingUpdate, setCheckingUpdate] = useState<string | null>(null);
  const [updateChecks, setUpdateChecks] = useState<Record<string, string>>({});
  const [searchParams, setSearchParams] = useSearchParams();
  const tab = searchParams.get('tab');
  const activeTab = tab === 'install' ? 'install' : 'workers';
  const selectedTabRef = useRef(activeTab);
  selectedTabRef.current = activeTab;
  const mobile = useIsMobile();
  const [filter, setFilter] = useState('');
  const [statusFilter, setStatusFilter] = useState('all');
  const [presence, setPresence] = useState<Record<string, Pick<Worker, 'enabled' | 'connected' | 'last_seen_at'>>>({});
  const [lastRefresh, setLastRefresh] = useState<Date | null>(null);
  const [presenceError, setPresenceError] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const [refreshingAll, setRefreshingAll] = useState(false);
  const presenceRequest = useRef<AbortController | null>(null);
  const workers = (state?.data.workers || []).map(worker => {
    const current = presence[worker.id];
    return { ...worker, ...current, runtime_report:
      current && current.connected !== worker.connected ? null : worker.runtime_report };
  });
  const online = workers.filter(worker => worker.connected).length;
  const offline = workers.filter(worker => !worker.connected).length;
  const visible = workers.filter(worker =>
    worker.name.toLowerCase().includes(filter.trim().toLowerCase()) &&
    (statusFilter === 'all' || (statusFilter === 'online' && worker.connected) ||
      (statusFilter === 'offline' && worker.enabled && !worker.connected) ||
      (statusFilter === 'disabled' && !worker.enabled))
  );
  if (mobile) visible.sort((a, b) => Number(a.connected) - Number(b.connected));
  const base = personal ? '/account' : '/admin';
  const releaseApproved = state?.data.release?.productionDistributionApproved === true;
  const canEnroll = !personal || (state?.data.personalEnrollmentEnabled ?? false);

  // Presence polling uses the existing read-only status endpoint, not UI state:
  // refreshing the latter would consume one-time enrollment tokens and flash data.
  const refreshPresence = useCallback(async (check?: string) => {
    if (presenceRequest.current && !check) return;
    presenceRequest.current?.abort();
    const controller = new AbortController();
    presenceRequest.current = controller;
    setRefreshing(true);
    try {
      const response = await fetch(base + '/workers/connection-status' + (check ? '?check=' + encodeURIComponent(check) : ''), {
        credentials: 'same-origin', cache: 'no-store', signal: controller.signal,
        headers: { Accept: 'application/json' },
      });
      if (!response.ok || !response.headers.get('content-type')?.includes('application/json'))
        throw new Error('Worker status unavailable');
      const data = await response.json() as {
        workers: Array<Pick<Worker, 'id' | 'enabled' | 'connected' | 'last_seen_at'>>;
        probe?: { ok: boolean; latency_ms?: number } | null;
      };
      if (controller.signal.aborted || (!check && document.querySelector('[role="dialog"],[role="alertdialog"],[role="menu"]'))) return;
      setPresence(Object.fromEntries(data.workers.map(({ id, ...value }) => [id, value])));
      setLastRefresh(new Date());
      setPresenceError(false);
      return data;
    } catch (error) {
      if (!controller.signal.aborted) {
        setPresenceError(true);
        if (check) throw error;
      }
    } finally {
      if (presenceRequest.current === controller) {
        presenceRequest.current = null;
        setRefreshing(false);
      }
    }
  }, [base]);

  useEffect(() => {
    if (activeTab !== 'workers') return;
    const poll = () => {
      if (document.visibilityState === 'visible' && !busy && !working &&
          !checkingUpdate && !refreshingAll && !document.querySelector('[role="dialog"],[role="alertdialog"],[role="menu"]'))
        void refreshPresence();
    };
    const timer = window.setInterval(poll, 15_000);
    document.addEventListener('visibilitychange', poll);
    return () => {
      window.clearInterval(timer);
      document.removeEventListener('visibilitychange', poll);
    };
  }, [activeTab, busy, working, checkingUpdate, refreshingAll, refreshPresence]);

  useEffect(() => () => presenceRequest.current?.abort(), []);
  useEffect(() => { setPresence({}); }, [state?.data.workers]);

  async function refreshWorkers() {
    if (refreshingAll || document.querySelector('[role="dialog"],[role="alertdialog"],[role="menu"]')) return;
    presenceRequest.current?.abort();
    setRefreshingAll(true);
    try {
      const refreshed = await refresh(true);
      setPresenceError(!refreshed);
      if (refreshed) setLastRefresh(new Date());
    } finally {
      setRefreshingAll(false);
    }
  }

  function selectTab(value: string) {
    if (value !== 'workers' && value !== 'install') return;
    // Radix pointer + focus events can both request the same tab before navigation renders.
    if (selectedTabRef.current === value) return;
    selectedTabRef.current = value;
    const params = new URLSearchParams(searchParams);
    params.set('tab', value);
    setSearchParams(params, { preventScrollReset: true });
  }

  async function probe(id: string) {
    setWorking(id);
    try {
      const data = await refreshPresence(id);
      if (!data) throw new Error('Connection probe unavailable.');
      const connected = data.workers.find((w) => w.id === id)?.connected;
      if (connected && data.probe?.ok)
        toast.success('Worker online · ' + (data.probe.latency_ms ?? '—') + ' ms');
      else if (connected) toast.success('Worker reports online');
      else toast.error('Worker is offline');
    } catch (reason) {
      toast.error(reason instanceof Error ? reason.message : 'Probe failed.');
    } finally {
      setWorking(null);
    }
  }

  async function checkUpdate(id: string) {
    if (personal || !state?.csrfToken || checkingUpdate) return;
    setCheckingUpdate(id);
    try {
      const response = await fetch('/admin/workers/' + encodeURIComponent(id) + '/update-check', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { Accept: 'application/json', 'X-CSRF-Token': state.csrfToken },
        cache: 'no-store',
      });
      if (!response.ok) throw new Error('Update check failed (HTTP ' + response.status + ').');
      const data = (await response.json()) as { code?: string; localCheck?: string };
      const messages: Record<string, string> = {
        LEGACY_WORKER: 'Legacy Worker — migration required',
        SIGNED_INSTALL_PRESENT: 'Signed install records present; no approved update',
        MIGRATION_REQUIRED: 'Verified installer migration required',
        NATIVE_INSTALLER_REQUIRED: 'Native service installer required',
        INVALID_ORIGIN: 'Trusted HTTPS origin required',
        UNKNOWN: 'Local readiness not verified',
      };
      const label = data.code === 'LEGACY_WORKER'
        ? messages.LEGACY_WORKER
        : messages[data.localCheck || 'UNKNOWN'] || messages.UNKNOWN;
      setUpdateChecks(previous => ({ ...previous, [id]: label }));
      // This read-only check has no mutation to reload. Global refresh unmounts
      // this page and would discard the result; Refresh status remains explicit.
      toast.info(label);
    } catch (error) {
      toast.error(error instanceof Error ? error.message : 'Update check failed.');
      setUpdateChecks(previous => ({ ...previous, [id]: 'Check failed; no update sent' }));
    } finally {
      setCheckingUpdate(null);
    }
  }

  return (
    <div>
      <PageHeading
        title={personal ? 'My Workers' : 'Workers'}
        description="Manage connected execution Workers and verify their status."
        action={
          <Button variant="outline" disabled={busy || refreshing || refreshingAll} onClick={() => void refreshWorkers()}>
            <RefreshCw className="size-4" />
            {refreshing || refreshingAll ? 'Refreshing…' : 'Refresh status'}
          </Button>
        }
      />
      <Tabs value={activeTab} onValueChange={selectTab} className="min-w-0 gap-5">
        <TabsList aria-label="Worker sections" className="grid h-12 w-full max-w-md grid-cols-2 gap-1 rounded-xl border border-border/80 bg-muted/80 p-1 shadow-sm">
          <TabsTrigger value="workers" className="h-full min-w-0 rounded-lg px-3 text-xs font-semibold data-active:border-border/70 data-active:bg-background data-active:shadow-sm sm:text-sm">
            <Server className="size-4" />
            Workers
          </TabsTrigger>
          <TabsTrigger value="install" className="h-full min-w-0 rounded-lg px-3 text-xs font-semibold data-active:border-border/70 data-active:bg-background data-active:shadow-sm sm:text-sm">
            <Plus className="size-4" />
            Install Worker
          </TabsTrigger>
        </TabsList>
        <TabsContent value="workers" className="min-w-0 space-y-5">
          <div className="grid grid-cols-3 gap-2 md:hidden">
            {[['Total', workers.length], ['Online', online], ['Offline', offline]].map(([label, count]) => (
              <div key={label} className="min-w-0 rounded-xl border bg-card p-3 text-center">
                <p className="text-xs text-muted-foreground">{label}</p>
                <p className="text-xl font-semibold tabular-nums">{count}</p>
              </div>
            ))}
          </div>
          <div className="hidden gap-4 md:grid md:grid-cols-2">
            <Section title="Enrolled Workers"><p className="text-2xl font-semibold">{workers.length}</p><p className="mt-1 text-xs text-muted-foreground">Total known execution agents</p></Section>
            <Section title="Connected"><p className="text-2xl font-semibold">{online}</p><p className="mt-1 text-xs text-muted-foreground">Authenticated outbound WSS</p></Section>
          </div>
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-muted-foreground">
            <span role="status">{presenceError ? 'Status refresh failed — showing last known state' : lastRefresh ? 'Updated ' + lastRefresh.toLocaleTimeString() : 'Live status · refreshes every 15s while visible'}</span>
            <span>Runtime snapshot · Refresh status for latest</span>
          </div>
          <Section
            title={'Workers (' + visible.length + '/' + workers.length + ')'}
            description="Live connection status is verified with the Worker broker."
            action={
              !personal ? <EnrollmentTokenForm action="/admin/workers/enrollment" /> : null
            }
          >
            <div className="mb-3 flex flex-col gap-2 sm:flex-row">
              <Input aria-label="Search workers" placeholder="Search by hostname…" value={filter} onChange={event => setFilter(event.target.value)} />
              <select aria-label="Filter worker status" className="min-h-11 rounded-lg border bg-background px-3 text-sm sm:min-h-8"
                value={statusFilter} onChange={event => setStatusFilter(event.target.value)}>
                <option value="all">All statuses</option><option value="online">Online</option><option value="offline">Offline</option><option value="disabled">Disabled</option>
              </select>
            </div>
            {visible.length ? (
              <div className="overflow-x-auto">
                <Table className="mobile-card-table">
                  <TableHeader>
                    <TableRow>
                      <TableHead>Worker</TableHead>
                      <TableHead>Status</TableHead>
                      <TableHead>Version / build</TableHead>
                      {!personal && <TableHead>Update</TableHead>}
                      <TableHead>Isolation</TableHead>
                      <TableHead>Last seen</TableHead>
                      <TableHead className="text-end">Actions</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {visible.map((worker) => (
                      <TableRow key={worker.id}>
                        <TableCell>
                          <div className="flex items-center gap-2">
                            <div className="grid size-8 shrink-0 place-items-center rounded-md border">
                              <Server className="size-4 text-muted-foreground" />
                            </div>
                            <div className="min-w-0">
                              <p className="break-words text-sm font-medium">{worker.name}</p>
                              <button
                                type="button"
                                title={worker.id}
                                aria-label={'Copy Worker ID for ' + worker.name}
                                className="flex max-w-full md:max-w-52 items-center gap-1 text-left font-mono text-[11px] text-muted-foreground hover:text-foreground"
                                onClick={() => {
                                  void navigator.clipboard.writeText(worker.id)
                                    .then(() => toast.success('Worker ID copied'))
                                    .catch(() => toast.error('Copy failed'));
                                }}
                              >
                                <span className="min-w-0 truncate">{worker.id}</span>
                                <Copy className="size-3 shrink-0" />
                              </button>
                            </div>
                          </div>
                        </TableCell>
                        <TableCell data-label="Status">
                          <StatusBadge status={worker.connected ? 'online' : 'offline'} />
                          {!worker.enabled && (
                            <Badge variant="outline" className="ms-1">
                              Disabled
                            </Badge>
                          )}
                        </TableCell>
                        <TableCell data-label="Version / build" data-worker-runtime>
                          {worker.connected && worker.runtime_report ? (
                            <div className="min-w-28 space-y-1">
                              <p className="text-sm font-medium">{worker.runtime_report.version ? 'v' + worker.runtime_report.version : 'Unknown version'}</p>
                              <p className="text-xs text-muted-foreground">{worker.runtime_report.platform || 'Unknown platform'}</p>
                              <p className="font-mono text-[11px] text-muted-foreground" title={worker.runtime_report.commit || undefined}>
                                {worker.runtime_report.commit?.slice(0, 12) || 'Build not reported'}
                              </p>
                              {worker.runtime_report.uptime_seconds != null && (
                                <p className="text-[11px] text-muted-foreground">Uptime {Math.floor(worker.runtime_report.uptime_seconds / 60)} min</p>
                              )}
                              <p className="text-[11px] text-muted-foreground">Reported by Worker</p>
                            </div>
                          ) : <span className="text-xs text-muted-foreground">{worker.connected ? 'Awaiting runtime report' : 'Unknown (offline)'}</span>}
                        </TableCell>
                        {!personal && (
                          <TableCell data-label="Update" data-worker-update>
                            <div className="min-w-36 max-w-52 space-y-2 whitespace-normal">
                              <p className="text-xs text-muted-foreground">
                                {!worker.connected ? 'Offline' : !worker.runtime_report?.update_check_supported ? 'Legacy / check unsupported' : 'No approved update'}
                              </p>
                              <div className="flex flex-wrap gap-1">
                                <Button size="sm" variant="outline" disabled={!worker.enabled || !worker.connected || checkingUpdate !== null} onClick={() => void checkUpdate(worker.id)}>
                                  {checkingUpdate === worker.id ? 'Checking…' : 'Check update'}
                                </Button>
                                <Button size="sm" disabled title="Verified update package and native migration are not approved">Update</Button>
                              </div>
                              {updateChecks[worker.id] && <p className="text-[11px] text-muted-foreground">Last check: {updateChecks[worker.id]}</p>}
                            </div>
                          </TableCell>
                        )}
                        <TableCell data-label="Isolation">
                          <StatusBadge status={worker.hosted_isolated ? 'Isolated' : worker.execution_mode === 'personal' ? 'Personal' : 'Unattested'} />
                        </TableCell>
                        <TableCell data-label="Last seen" className="text-xs text-muted-foreground">
                          {worker.last_seen_at
                            ? new Date(worker.last_seen_at).toLocaleString()
                            : 'Never'}
                        </TableCell>
                        <TableCell>
                          <div className="grid grid-cols-2 gap-2 md:block">
                          <Button className="min-w-0 md:hidden" variant="outline" disabled={working !== null || !worker.enabled} onClick={() => void probe(worker.id)}>
                            <ScanSearch className="size-4" />{working === worker.id ? 'Checking…' : 'Check connection'}
                          </Button>
                          <RowActions
                            resource={worker.name}
                            actions={[
                              {
                                kind: 'callback',
                                label: working === worker.id ? 'Checking…' : 'Probe',
                                icon: ScanSearch,
                                disabled: working === worker.id,
                                onSelect: () => { void probe(worker.id); },
                              },
                              {
                                kind: 'form',
                                label: 'Rename',
                                icon: Pencil,
                                title: 'Rename Worker',
                                action: base + '/workers/' + encodeURIComponent(worker.id) + '/edit',
                                children: (
                                  <Field label="Worker name">
                                    <Input
                                      name="name"
                                      defaultValue={worker.name}
                                      required
                                      maxLength={100}
                                    />
                                  </Field>
                                ),
                              },
                              {
                                kind: 'confirm',
                                label: worker.enabled ? 'Disable' : 'Enable',
                                icon: worker.enabled ? Ban : CircleCheck,
                                action: base + '/workers/' + encodeURIComponent(worker.id) + '/' +
                                  (worker.enabled ? 'disable' : 'enable'),
                              },
                              {
                                kind: 'confirm',
                                label: 'Remove',
                                icon: Trash2,
                                action: base + '/workers/' + encodeURIComponent(worker.id) + '/remove',
                                title: 'Uninstall and remove Worker?',
                                description: 'The Worker must be online to safely uninstall itself.',
                                destructive: true,
                              },
                              {
                                kind: 'confirm',
                                label: 'Force remove',
                                icon: ShieldX,
                                action: base + '/workers/' + encodeURIComponent(worker.id) + '/force-remove',
                                title: 'Force delete Worker record?',
                                description: 'Remote files may remain on the Worker machine.',
                                destructive: true,
                              },
                            ]}
                          />
                          </div>
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </div>
            ) : (
              <EmptyState
                title={workers.length ? 'No matching Workers' : 'No Workers enrolled'}
                detail={
                  personal
                    ? 'A host operator can provision an isolated Worker for your approved account.'
                    : 'Enroll a trusted outbound Worker to make it available as an execution target.'
                }
              />
            )}
          </Section>
        </TabsContent>
        <TabsContent value="install" className="min-w-0 space-y-5">
          {!releaseApproved && (
            <Alert>
              <ShieldCheck className="size-4" />
              <AlertTitle>Public Worker distribution gated</AlertTitle>
              <AlertDescription>
                Public signed binary downloads remain disabled. The separate authenticated Dev channel does not change this gate.
                {' '}Existing Workers can log in directly to this server without a new release.
                {personal ? ' Personal Workers run on your own machine.' : ' Admin development enrollment remains separate.'}
              </AlertDescription>
            </Alert>
          )}
          <Section
            title="Get an enrollment token"
            description={
              personal && !canEnroll
                ? 'Personal Worker enrollment is disabled by the administrator.'
                : 'Generate a one-time token here before running the Worker login command.'
            }
            action={
              canEnroll ? (
                <EnrollmentTokenForm
                  action={base + '/workers/enrollment'}
                  returnTo={base + '/workers?tab=install'}
                />
              ) : (
                <Button size="sm" disabled aria-label="Get enrollment token unavailable">
                  <KeyRound className="size-4" />
                  Get enrollment token
                </Button>
              )
            }
          >
            {personal && !canEnroll ? (
              <p className="text-sm text-muted-foreground" role="status">
                Personal enrollment has been disabled by your administrator. Contact your host
                operator to request access or an isolated Hosted Worker.
              </p>
            ) : (
              <SecurityNote>
                Generate the token, copy it from the one-time dialog, and paste it at the hidden
                prompt when you run <code className="font-mono">mcp_worker login</code>. Never put
                the token directly in a command or share it with others. Keep the installed Worker and its identity; use a reviewed signed installer or the explicitly enabled Dev channel only for a new machine.
              </SecurityNote>
            )}
          </Section>
          <Section
            title="Connect or install Worker"
            description="Log in directly by server address. Existing Workers do not need a reinstall; new installations use an approved signed package or the explicitly enabled Dev channel for approved accounts from this server."
          >
            <div className="flex flex-col gap-4">
              <div className="order-2 md:order-1"><WorkerInstallGuide mcpEndpoint={state?.endpoint || ''} distributionApproved={releaseApproved} /></div>
              <div className="order-1 md:order-2"><DevWorkerInstall personal={personal} status={state?.data.devWorker} csrfToken={state?.csrfToken || ''} /></div>
            </div>
          </Section>
        </TabsContent>
      </Tabs>
      <div className="mt-5">
        <SecurityNote>
          <Activity className="inline size-4" /> Execution remains subject to authenticated OAuth
          scopes, Worker ownership and isolation policy. Tenant Workers cannot access the host
          Docker socket.
        </SecurityNote>
      </div>
      <EnrollmentDialog enrollment={state?.enrollment} mcpEndpoint={state?.endpoint || ''} />
    </div>
  );
}
