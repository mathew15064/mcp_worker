import { useCallback, useEffect, useRef, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { ArrowLeft, Ban, CircleCheck, Copy, KeyRound, Pencil, Plus, RefreshCw, ScanSearch, Server, ShieldCheck, ShieldX, Trash2 } from 'lucide-react';
import { toast } from 'sonner';
import { WorkerInstallGuide } from '@/components/worker-install-guide';
import { RowActions } from '@/components/row-actions';
import { useIsMobile } from '@/hooks/use-mobile';
import type { Worker } from '@/types';
import { useApp } from '@/app-context';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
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
        title={activeTab === 'install' ? 'Install Worker' : personal ? 'My Workers' : 'Workers'}
        action={activeTab === 'install' ? (
          <Button variant="ghost" onClick={() => selectTab('workers')}><ArrowLeft className="size-4" /> Back to Workers</Button>
        ) : (
          <>
            <Button variant="ghost" disabled={busy || refreshing || refreshingAll} onClick={() => void refreshWorkers()} aria-label="Refresh status">
              <RefreshCw className="size-4" /> {refreshing || refreshingAll ? 'Refreshing…' : 'Refresh'}
            </Button>
            <Button className="rounded-full" onClick={() => selectTab('install')}><Plus className="size-4" /> Install Worker</Button>
          </>
        )}
      />
      {activeTab === 'workers' ? (
        <div className="min-w-0 space-y-4">
          <div className="flex flex-wrap items-center gap-x-4 gap-y-2 text-sm">
            <span className="font-medium">{workers.length} Workers</span>
            <span className="text-success">{online} Online</span>
            <span className="text-muted-foreground">{offline} Offline</span>
            <span className="ml-auto text-sm text-muted-foreground" role="status">{presenceError ? 'Refresh failed — last known status' : lastRefresh ? 'Updated ' + lastRefresh.toLocaleTimeString() : ''}</span>
          </div>
          <Section
            title={filter || statusFilter !== 'all' ? visible.length + ' results' : undefined}
          >
            <div className="mb-3 flex flex-col gap-2 sm:flex-row sm:items-center">
              <Input className="sm:max-w-xs" aria-label="Search workers" placeholder="Search by hostname…" value={filter} onChange={event => setFilter(event.target.value)} />
              <select aria-label="Filter worker status" className="h-11 rounded-lg border bg-background px-3 text-sm sm:h-9"
                value={statusFilter} onChange={event => setStatusFilter(event.target.value)}>
                <option value="all">All statuses</option><option value="online">Online</option><option value="offline">Offline</option><option value="disabled">Disabled</option>
              </select>
            </div>
            {visible.length ? (
              <div className="overflow-x-auto">
                <Table className="mobile-card-table compact-list resource-list">
                  <TableHeader>
                    <TableRow>
                      <TableHead>Worker</TableHead>
                      <TableHead>Status</TableHead>
                      <TableHead>Version / build</TableHead><TableHead>Worker ID</TableHead>
                      {!personal && <TableHead>Update</TableHead>}
                      <TableHead>Isolation</TableHead>
                      <TableHead>Last seen</TableHead>
                      <TableHead className="text-end">Actions</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {visible.map((worker) => (
                      <TableRow key={worker.id} compactLabel={worker.name}>
                        <TableCell>
                          <div className="flex items-center gap-2">
                            <div className="grid size-10 shrink-0 place-items-center rounded-lg bg-muted">
                              <Server className="size-4 text-muted-foreground" />
                            </div>
                            <div className="min-w-0">
                              <p className="break-words text-base font-medium">{worker.name}</p>
                              <p className="text-sm text-muted-foreground">{worker.connected ? [worker.runtime_report?.platform, worker.runtime_report?.version && 'v' + worker.runtime_report.version].filter(Boolean).join(' · ') || 'Connected' : 'Disconnected'}</p>
                            </div>
                          </div>
                        </TableCell>
                        <TableCell data-label="Status" data-summary-status>
                          <StatusBadge status={worker.connected ? 'online' : 'offline'} />
                          {!worker.enabled && (
                            <Badge variant="outline" className="ms-1">
                              Disabled
                            </Badge>
                          )}
                        </TableCell>
                        <TableCell data-detail data-label="Version / build" data-worker-runtime>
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
                              <p className="sr-only">Reported by Worker</p>
                            </div>
                          ) : <span className="text-xs text-muted-foreground">{worker.connected ? 'Awaiting runtime report' : 'Unknown (offline)'}</span>}

                        </TableCell>
                        <TableCell data-detail data-label="Worker ID">
                              <button
                                type="button"
                                title={worker.id}
                                aria-label={'Copy Worker ID for ' + worker.name}
                                className="flex max-w-full md:max-w-52 items-center gap-1 text-left font-mono text-xs text-muted-foreground hover:text-foreground"
                                onClick={() => {
                                  void navigator.clipboard.writeText(worker.id)
                                    .then(() => toast.success('Worker ID copied'))
                                    .catch(() => toast.error('Copy failed'));
                                }}
                              >
                                <span className="min-w-0 truncate">{worker.id}</span>
                                <Copy className="size-3 shrink-0" />
                              </button>
                        </TableCell>
                        {!personal && (
                          <TableCell data-detail data-label="Update" data-worker-update>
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
                        <TableCell data-detail data-label="Isolation">
                          <StatusBadge status={worker.execution_mode === 'hosted' ? 'Retired' : worker.execution_mode === 'personal' ? 'Personal' : 'Legacy'} />
                        </TableCell>
                        <TableCell data-detail data-label="Last seen" className="text-xs text-muted-foreground">
                          {worker.last_seen_at
                            ? new Date(worker.last_seen_at).toLocaleString()
                            : 'Never'}
                        </TableCell>
                        <TableCell data-row-actions>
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
        </div>
      ) : (
        <div className="min-w-0 max-w-3xl space-y-4">
          <Section
            title="Enrollment token"
            description={
              personal && !canEnroll
                ? 'Personal Worker enrollment is disabled by the administrator.'
                : 'One-time token. Paste at the hidden terminal prompt.'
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
                operator to request access.
              </p>
            ) : (
              <p className="text-sm text-muted-foreground">Never put the token in a command or share it.</p>
            )}
          </Section>
          <Section
            title="Installation"
          >
            <WorkerInstallGuide mcpEndpoint={state?.endpoint || ''} distributionApproved={releaseApproved} personalDistribution={state?.data.personalDistribution} />
          </Section>
          {!releaseApproved && <p className="flex items-center gap-2 text-sm text-muted-foreground"><ShieldCheck className="size-4 shrink-0" /> Public Worker distribution gated</p>}
        </div>
      )}
      <EnrollmentDialog enrollment={state?.enrollment} mcpEndpoint={state?.endpoint || ''} />
    </div>
  );
}
