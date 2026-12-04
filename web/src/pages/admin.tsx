import { useRef, useState, type FormEvent } from 'react';
import { Link, useLocation } from 'react-router-dom';
import {
  ArrowRight,
  Ban,
  CheckCircle2,
  CircleCheck,
  CircleHelp,
  Database,
  Eye,
  EyeOff,
  KeyRound,
  Plus,
  RotateCcw,
  Server,
  ShieldCheck,
  UserCheck,
  UserPlus,
  Save,
  UserX,
} from 'lucide-react';
import { useApp } from '@/app-context';
import { RowActions } from '@/components/row-actions';
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { Switch } from '@/components/ui/switch';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import {
  ActionForm,
  CopyValue,
  DetailRow,
  EmptyState,
  FormDialog,
  FormInput,
  MetricCard,
  PageHeading,
  Section,
  SecurityNote,
  StatusBadge,
} from '@/components/common';
import { TelegramPanel } from '@/pages/telegram';
import { TurnstileWidget } from '@/components/turnstile-widget';
import {
  Dialog,
  DialogContent,
  DialogHeader,
  DialogTitle,
  DialogDescription,
  DialogFooter,
} from '@/components/ui/dialog';
import type { User, TurnstileSettings as TurnstileConfig } from '@/types';

export function AdminOverview() {
  const { state, refresh } = useApp();
  const [refreshing, setRefreshing] = useState(false);
  const clients = state?.data.clients || [];
  const workers = state?.data.workers || [];
  const active = clients.filter((c) => c.status === 'active').length;
  const online = workers.filter((w) => w.connected).length;
  const runtime = state?.runtime;
  return (
    <div>
      <PageHeading
        title="Overview"
        description="Monitor the MCP gateway and its connected resources."
        action={
          <>
            <Button className="md:hidden" variant="outline" disabled={refreshing} onClick={async () => {
              setRefreshing(true);
              try { await refresh(true); } finally { setRefreshing(false); }
            }}>{refreshing ? 'Refreshing…' : 'Refresh overview'}</Button>
            <Button asChild variant="outline" className="hidden md:inline-flex">
              <Link to="/admin/onboarding">Getting Started<ArrowRight className="size-4" /></Link>
            </Button>
          </>
        }
      />
      <div className="mb-3 flex items-center justify-between gap-2 rounded-xl border bg-card p-3 md:hidden">
        <StatusBadge status={state?.storage.state === 'READY' ? 'READY' : 'Check storage'} />
        <span className="text-xs text-muted-foreground">Server v{runtime?.version || '—'}</span>
      </div>
      <div className="mb-4 grid grid-cols-2 gap-2 md:gap-4 xl:grid-cols-4">
        <MetricCard
          label="Data Store"
          value={state?.storage.state === 'READY' ? 'SQLite' : 'Check'}
          note="Persistent local database"
          icon={<Database className="size-4" />}
        />
        <MetricCard
          label="MCP Tools"
          value={runtime?.toolCount || 0}
          note="Available primitives"
          icon={<ShieldCheck className="size-4" />}
        />
        <MetricCard
          label="OAuth Clients"
          value={clients.length}
          note={active + ' active'}
          icon={<KeyRound className="size-4" />}
        />
        <MetricCard
          label="Workers"
          value={workers.length}
          note={online + ' connected'}
          icon={<Server className="size-4" />}
        />
      </div>
      <Section className="mb-4 md:hidden" title="Workers" action={<Button asChild variant="outline"><Link to="/admin/workers">View all</Link></Button>}>
        {workers.length ? [...workers].sort((a, b) => Number(a.connected) - Number(b.connected)).slice(0, 4).map(worker => (
          <Link key={worker.id} to="/admin/workers" className="flex min-h-11 items-center justify-between gap-2 border-b py-2 last:border-0">
            <span className="min-w-0 break-words font-medium">{worker.name}</span>
            <StatusBadge status={!worker.enabled ? 'disabled' : worker.connected ? 'online' : 'offline'} />
          </Link>
        )) : <p className="text-sm text-muted-foreground">No Workers enrolled</p>}
      </Section>
      <div className="grid gap-5 lg:grid-cols-2">
        <Section
          title="Runtime Information"
          description="Identity of the currently deployed MCP service."
        >
          <DetailRow name="Application">
            <span>mcp_worker</span>
          </DetailRow>
          <DetailRow name="Version">
            <span>v{runtime?.version || '—'}</span>
          </DetailRow>
          <DetailRow name="Git SHA">
            <code className="break-all text-xs">{runtime?.gitSha || 'unknown'}</code>
          </DetailRow>
          <DetailRow name="Build time">{runtime?.buildTime || 'unknown'}</DetailRow>
          <DetailRow name="Started at">
            {runtime?.startedAt ? new Date(runtime.startedAt).toLocaleString() : 'unknown'}
          </DetailRow>
          <DetailRow name="Environment">{runtime?.nodeEnv || 'development'}</DetailRow>
        </Section>
        <Section
          title="System configuration"
          description="Status of the services used by the MCP gateway."
        >
          {[
            {
              label: 'Database',
              path: '/admin/settings/database',
              note: 'SQLite application store',
              ready: state?.storage.state === 'READY',
            },
            {
              label: 'OAuth clients',
              path: '/admin/clients',
              note: 'Authorization for remote MCP',
              ready: active > 0,
            },
            {
              label: 'Workers',
              path: '/admin/workers',
              note: 'Outbound authenticated WSS',
              ready: online > 0,
            },
            {
              label: 'Telegram',
              path: '/admin/settings/telegram',
              note: 'Optional notification channel',
              ready: Boolean(state?.data.telegram?.enabled && state.data.telegram?.hasToken),
            },
          ].map((item) => (
            <Link
              to={item.path}
              key={item.label}
              className="flex items-center justify-between gap-3 border-b border-border/60 py-3 last:border-0 hover:text-primary"
            >
              <span>
                <span className="block text-sm font-medium">{item.label}</span>
                <span className="mt-0.5 block text-xs text-muted-foreground">{item.note}</span>
              </span>
              <StatusBadge status={item.ready ? 'active' : 'Unconfigured'} />
            </Link>
          ))}
        </Section>
      </div>
      <Section
        className="mt-5"
        title="MCP endpoint"
        description="Canonical resource URL for ChatGPT and other authorized MCP clients."
      >
        <CopyValue value={state?.endpoint || '/mcp'} label="Copy URL" />
      </Section>
    </div>
  );
}

export function AdminUsers() {
  const { state, submit, busy } = useApp();
  const users = state?.data.users || [];
  const [filter, setFilter] = useState('');
  const [registration, setRegistration] = useState(state?.data.registrationEnabled || false);
  const [execution, setExecution] = useState(state?.data.hostedExecutionEnabled || false);
  const [personalEnrollment, setPersonalEnrollment] = useState(
    state?.data.personalEnrollmentEnabled ?? true,
  );
  const visible = users.filter((u) =>
    [u.username, u.display_name, u.email, u.status]
      .join(' ')
      .toLowerCase()
      .includes(filter.toLowerCase()),
  );
  return (
    <div>
      <PageHeading
        title="Users"
        description="Review registrations, approve accounts and revoke access."
        action={
          <FormDialog
            title="Create user"
            description="Create an active user account for the hosted platform."
            action="/admin/users"
            trigger={
              <Button>
                <Plus className="size-4" />
                Create user
              </Button>
            }
            submitLabel="Create active user"
          >
            <FormInput label="Username" name="username" minLength={3} maxLength={64} required />
            <FormInput label="Email" name="email" type="email" maxLength={254} />
            <FormInput label="Display name" name="display_name" maxLength={120} required />
            <FormInput
              label="Initial password"
              name="password"
              type="password"
              minLength={10}
              maxLength={256}
              required
            />
          </FormDialog>
        }
      />
      <div className="mobile-policy-grid mb-5 grid gap-5 lg:grid-cols-2 xl:grid-cols-3">
        <Section
          title="Public registration"
          icon={<UserPlus className="size-4"/>}
          description="New accounts still require administrator approval."
        >
          <div className="mobile-policy-row flex min-h-10 items-center justify-between gap-5">
            <div className="min-w-0"><span className="mobile-policy-label text-sm">Allow account requests</span>
              <span className="mobile-policy-state block md:hidden" data-enabled={registration}>{registration ? 'Enabled' : 'Disabled'}</span></div>
            <Switch
              aria-label="Allow account requests"
              checked={registration}
              onCheckedChange={setRegistration}
            />
          </div>
          <Button
            className="mobile-policy-save mt-5"
            variant="secondary"
            size="sm"
            disabled={busy}
            onClick={() => void submit('/admin/registration', { enabled: registration })}
          >
            <Save className="size-4 md:hidden" />
            Save registration policy
          </Button>
        </Section>
        <Section
          title="Personal Worker enrollment"
          icon={<Server className="size-4"/>}
          description="Allow approved accounts to install and enroll their own signed Workers."
        >
          <div className="mobile-policy-row flex min-h-10 items-center justify-between gap-5">
            <div className="min-w-0"><span className="mobile-policy-label text-sm">Allow personal enrollment</span>
              <span className="mobile-policy-state block md:hidden" data-enabled={personalEnrollment}>{personalEnrollment ? 'Enabled' : 'Disabled'}</span></div>
            <Switch
              aria-label="Allow personal enrollment"
              checked={personalEnrollment}
              onCheckedChange={setPersonalEnrollment}
            />
          </div>
          <Button
            className="mobile-policy-save mt-5"
            variant="secondary"
            size="sm"
            disabled={busy}
            onClick={() =>
              void submit('/admin/personal-enrollment', { enabled: personalEnrollment })
            }
          >
            <Save className="size-4 md:hidden" />
            Save personal enrollment policy
          </Button>
        </Section>
        <Section
          title="Hosted execution"
          icon={<ShieldCheck className="size-4"/>}
          description="Terminal use requires attested, isolated per-user Workers."
        >
          <div className="mobile-policy-row flex min-h-10 items-center justify-between gap-5">
            <div className="min-w-0"><span className="mobile-policy-label text-sm">Enable verified execution</span>
              <span className="mobile-policy-state block md:hidden" data-enabled={execution}>{execution ? 'Enabled' : 'Disabled'}</span></div>
            <Switch
              aria-label="Enable verified execution"
              checked={execution}
              onCheckedChange={setExecution}
            />
          </div>
          <Button
            className="mobile-policy-save mt-5"
            variant="secondary"
            size="sm"
            disabled={busy}
            onClick={() => void submit('/admin/hosted', { enabled: execution })}
          >
            <Save className="size-4 md:hidden" />
            Save execution policy
          </Button>
        </Section>
      </div>
      <Section
        title={'All users (' + users.length + ')'}
        action={
          <Input
            className="w-full sm:w-52"
            aria-label="Search users"
            placeholder="Search users…"
            value={filter}
            onChange={(e) => setFilter(e.target.value)}
          />
        }
      >
        {visible.length ? (
          <div className="overflow-x-auto">
            <Table className="mobile-card-table">
              <TableHeader>
                <TableRow>
                  <TableHead>User</TableHead>
                  <TableHead>Email</TableHead>
                  <TableHead>Status</TableHead>
                  <TableHead>Last login</TableHead>
                  <TableHead className="text-end">Actions</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {visible.map((user: User) => (
                  <TableRow key={user.id}>
                    <TableCell>
                      <span className="block text-sm font-medium">{user.username}</span>
                      <span className="text-xs text-muted-foreground">{user.display_name}</span>
                    </TableCell>
                    <TableCell data-label="Email" className="text-xs">{user.email || '—'}</TableCell>
                    <TableCell data-label="Status">
                      <StatusBadge status={user.status} />
                    </TableCell>
                    <TableCell data-label="Last login" className="whitespace-nowrap text-xs">
                      {user.last_login_at ? new Date(user.last_login_at).toLocaleString() : 'Never'}
                    </TableCell>
                    <TableCell>
                      <RowActions
                        resource={user.username}
                        actions={[
                          ...(user.status !== 'active'
                            ? [
                                {
                                  kind: 'confirm' as const,
                                  label: 'Approve',
                                  icon: UserCheck,
                                  action:
                                    '/admin/users/' + encodeURIComponent(user.id) + '/approve',
                                  description:
                                    'Allow this account to sign in and connect OAuth clients.',
                                },
                              ]
                            : []),
                          {
                            kind: 'confirm',
                            label: 'Reset enrollment rate limit',
                            icon: RotateCcw,
                            action:
                              '/admin/users/' +
                              encodeURIComponent(user.id) +
                              '/reset-enrollment-rate-limit',
                            description:
                              'Reset the five-per-hour Personal Worker enrollment counter for this user only. Existing Workers, tokens and enrollment policy are unchanged.',
                          },
                          {
                            kind: 'form',
                            label: 'Reset password',
                            icon: KeyRound,
                            title: 'Reset password · ' + user.username,
                            action:
                              '/admin/users/' + encodeURIComponent(user.id) + '/reset-password',
                            submitLabel: 'Reset password',
                            children: (
                              <>
                                <FormInput
                                  label="New password"
                                  name="password"
                                  type="password"
                                  minLength={10}
                                  maxLength={256}
                                  required
                                />
                                <SecurityNote>
                                  Existing sessions and OAuth grants are revoked after reset.
                                </SecurityNote>
                              </>
                            ),
                          },
                          {
                            kind: 'confirm',
                            label: user.status === 'disabled' ? 'Enable' : 'Disable',
                            icon: user.status === 'disabled' ? CircleCheck : Ban,
                            destructive: user.status !== 'disabled',
                            action:
                              '/admin/users/' +
                              encodeURIComponent(user.id) +
                              '/' +
                              (user.status === 'disabled' ? 'enable' : 'disable'),
                            description:
                              'Disabling a user revokes sessions, OAuth tokens and disconnects their Worker.',
                          },
                          ...(user.status === 'pending'
                            ? [
                                {
                                  kind: 'confirm' as const,
                                  label: 'Reject',
                                  icon: UserX,
                                  destructive: true,
                                  action: '/admin/users/' + encodeURIComponent(user.id) + '/reject',
                                },
                              ]
                            : []),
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
            title={users.length ? 'No matching users' : 'No users yet'}
            detail="New registrations will appear here for approval."
          />
        )}
      </Section>
    </div>
  );
}

export function AdminOnboarding() {
  const { state } = useApp();
  const clients = state?.data.clients || [];
  const workers = state?.data.workers || [];
  const profiles = state?.data.profiles || [];
  const ready = state?.storage.state === 'READY';
  const clientReady = clients.some(
    (c) => c.status === 'active' && c.allowed_scopes.includes('mcp_worker.read'),
  );
  const connected = workers.filter((w) => w.connected && w.enabled);
  const workerReady = profiles.some(
    (profile) => profile.enabled && connected.some((worker) => worker.id === profile.worker_id),
  );
  const steps = [
    {
      title: 'Initialize SQLite',
      text: 'Application storage is ready.',
      okay: ready,
      href: '/admin/settings/database',
    },
    {
      title: 'Configure MCP',
      text: 'Confirm the public endpoint and OAuth discovery.',
      okay: Boolean(state?.endpoint),
      href: '/admin/settings/mcp',
    },
    {
      title: 'Create OAuth client',
      text: 'Register an authorized MCP consumer.',
      okay: clientReady,
      href: '/admin/clients',
    },
    {
      title: 'Connect Worker',
      text: 'Enroll a trusted Worker over outbound WebSocket.',
      okay: workerReady,
      href: '/admin/workers',
    },
    {
      title: 'Make first MCP call',
      text: 'Verify runtime_info on an authorized client.',
      okay: Boolean(state?.data.firstCall),
      href: '/admin/audit',
    },
    {
      title: 'Verify ChatGPT externally',
      text: 'Connect using ChatGPT and confirm the complete OAuth flow.',
      okay: false,
      href: '/admin/clients',
    },
  ];
  return (
    <div>
      <PageHeading
        title="Getting Started"
        description="Six setup checks with explicit verification gates."
      />
      <Alert className="mb-5">
        <CircleHelp className="size-4" />
        <AlertTitle>External ChatGPT verification is manual</AlertTitle>
        <AlertDescription>
          OAuth discovery alone does not prove that ChatGPT can finish authorization. The final step
          remains unverified until tested in ChatGPT.
        </AlertDescription>
      </Alert>
      <div className="grid gap-3">
        {steps.map((step, i) => (
          <Card
            key={step.title}
            className="py-4"
            data-onboarding-step={i + 1}
            data-state={step.okay ? 'ready' : 'pending'}
          >
            <CardContent className="flex flex-wrap items-center gap-4">
              <div
                className={
                  'grid size-9 place-items-center rounded-full border text-sm font-semibold ' +
                  (step.okay
                    ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-500'
                    : 'bg-secondary text-muted-foreground')
                }
              >
                {step.okay ? <CheckCircle2 className="size-5" /> : i + 1}
              </div>
              <div className="min-w-0 flex-1">
                <p className="text-sm font-medium">{step.title}</p>
                <p className="mt-0.5 text-xs text-muted-foreground">{step.text}</p>
              </div>
              <Badge variant={step.okay ? 'secondary' : 'outline'}>
                {step.okay ? 'Ready' : 'Pending'}
              </Badge>
              <Button asChild variant="outline" size="sm">
                <Link to={step.href}>
                  Open
                  <ArrowRight className="size-3.5" />
                </Link>
              </Button>
            </CardContent>
          </Card>
        ))}
      </div>
      <Section className="mt-5" title="Canonical MCP resource">
        <CopyValue value={state?.endpoint || '/mcp'} label="Copy URL" />
      </Section>
      <p className="mt-4 text-xs text-muted-foreground" data-chatgpt-verification="unverified">
        ChatGPT status: unverified — use a real external client for final acceptance.
      </p>
    </div>
  );
}

export function AdminSettings() {
  const { state } = useApp();
  const pathname = useLocation().pathname;
  const section = pathname.split('/').pop() || 'database';
  const mcp = state?.data.mcp;
  const [mcpEnabled, setMcpEnabled] = useState(mcp?.enabled ?? true);
  const tabs = [
    { id: 'database', name: 'Database' },
    { id: 'mcp', name: 'MCP' },
    { id: 'telegram', name: 'Telegram' },
    { id: 'turnstile', name: 'Turnstile' },
    { id: 'runtime', name: 'Runtime' },
  ];
  return (
    <div>
      <PageHeading
        title="Settings"
        description="Manage runtime, MCP, database and operational configuration."
      />
      <div className="mb-4 grid grid-cols-2 gap-2 sm:flex sm:flex-wrap" role="tablist" aria-label="Settings sections">
        {tabs.map((tab) => (
          <Button
            asChild
            key={tab.id}
            size="sm"
            role="tab"
            aria-selected={tab.id === section}
            variant={section === tab.id ? 'secondary' : 'outline'}
          >
            <Link to={'/admin/settings/' + tab.id}>{tab.name}</Link>
          </Button>
        ))}
      </div>
      {section === 'database' && (
        <div className="grid gap-5 lg:grid-cols-2">
          <Section title="SQLite storage" description="Current database health and readiness.">
            <DetailRow name="State">
              <StatusBadge status={state?.storage.state} />
            </DetailRow>
            <DetailRow name="Engine">SQLite (better-sqlite3)</DetailRow>
            <DetailRow name="Mode">Local persistent volume</DetailRow>
            {state?.storage.lastError?.message && (
              <Alert variant="destructive" className="mt-4">
                <AlertTitle>Database error</AlertTitle>
                <AlertDescription>{state.storage.lastError.message}</AlertDescription>
              </Alert>
            )}
          </Section>
          <Section title="Data integrity">
            <SecurityNote>
              Database initialization and migration remain server-side operations. This UI never
              resets existing application data.
            </SecurityNote>
            <div className="mt-4">
              <Button asChild variant="outline">
                <Link to="/admin/onboarding">View readiness checks</Link>
              </Button>
            </div>
          </Section>
        </div>
      )}
      {section === 'mcp' && (
        <Section
          title="MCP service configuration"
          description="Settings are persisted on the Express backend."
        >
          <ActionForm
            action="/admin/settings/mcp"
            submitLabel="Save MCP settings"
            className="max-w-xl"
          >
            <label className="flex items-center justify-between gap-3 rounded-lg border p-3 text-sm">
              Enable MCP service <Switch checked={mcpEnabled} onCheckedChange={setMcpEnabled} />
            </label>
            <input type="hidden" name="enabled" value={mcpEnabled ? 'true' : 'false'} />
            <FormInput
              label="Public Base URL"
              name="public_base_url"
              type="url"
              defaultValue={mcp?.publicBaseUrl || ''}
              required
            />
            <div className="grid gap-4 sm:grid-cols-2">
              <FormInput
                label="Access token TTL (seconds)"
                name="access_token_ttl_seconds"
                type="number"
                min={60}
                max={86400}
                defaultValue={mcp?.accessTokenTtlSeconds || 900}
              />
              <FormInput
                label="Refresh token TTL (seconds)"
                name="refresh_token_ttl_seconds"
                type="number"
                min={3600}
                max={31536000}
                defaultValue={mcp?.refreshTokenTtlSeconds || 2592000}
              />
              <FormInput
                label="Auth code TTL (seconds)"
                name="auth_code_ttl_seconds"
                type="number"
                min={60}
                max={3600}
                defaultValue={mcp?.authCodeTtlSeconds || 300}
              />
              <FormInput
                label="Rate limit / minute"
                name="rate_limit_per_minute"
                type="number"
                min={1}
                max={10000}
                defaultValue={mcp?.rateLimitPerMinute || 120}
              />
            </div>
            <SecurityNote>
              OAuth scopes and token ownership are enforced server-side. Changing the public URL
              affects ChatGPT discovery.
            </SecurityNote>
          </ActionForm>
        </Section>
      )}
      {section === 'telegram' && <TelegramPanel config={state?.data.telegram} />}
      {section === 'turnstile' && <TurnstileSettings config={state?.data.turnstile} />}
      {section === 'runtime' && (
        <Section title="Runtime details" description="Version and build provenance.">
          <DetailRow name="Application">mcp_worker</DetailRow>
          <DetailRow name="Version">{state?.runtime.version}</DetailRow>
          <DetailRow name="Git SHA">
            <code className="break-all text-xs">{state?.runtime.gitSha || 'unknown'}</code>
          </DetailRow>
          <DetailRow name="Build time">{state?.runtime.buildTime || 'unknown'}</DetailRow>
          <DetailRow name="Environment">{state?.runtime.nodeEnv}</DetailRow>
          <DetailRow name="MCP Tools">{state?.runtime.toolCount}</DetailRow>
          <DetailRow name="Storage">
            <StatusBadge status={state?.storage.state} />
          </DetailRow>
        </Section>
      )}
      {!tabs.some((tab) => tab.id === section) && (
        <EmptyState title="Unknown settings section" detail="Select a valid section above." />
      )}
    </div>
  );
}

function TurnstileSettings({ config }: { config?: TurnstileConfig }) {
  const { submit, busy } = useApp();
  const [open, setOpen] = useState(false);
  const [siteKey, setSiteKey] = useState(config?.siteKey || '');
  const [secret, setSecret] = useState('');
  const [showSecret, setShowSecret] = useState(false);
  const [enabled, setEnabled] = useState(config?.enabled || false);
  const [challengeToken, setChallengeToken] = useState('');
  const [challengeAttempt, setChallengeAttempt] = useState(0);
  const form = useRef<HTMLFormElement>(null);

  async function send(action: 'save' | 'test') {
    if (!form.current) return;
    const data = new FormData(form.current);
    data.set('enabled', enabled ? 'true' : 'false');
    if (action === 'test') data.set('cf-turnstile-response', challengeToken);
    try {
      await submit(
        action === 'test' ? '/admin/settings/turnstile/test' : '/admin/settings/turnstile',
        data,
      );
      if (action === 'save') {
        setSecret('');
        setShowSecret(false);
        setOpen(false);
      }
    } finally {
      setChallengeToken('');
      setChallengeAttempt((value) => value + 1);
    }
  }
  const testable = /^[A-Za-z0-9_-]{12,128}$/.test(siteKey);
  return (
    <div className="space-y-5">
      <Section
        title="Cloudflare Turnstile"
        description="CAPTCHA protection for login and registration. OAuth, MCP and Worker connections remain unchanged."
        action={
          <Button variant="outline" onClick={() => setOpen(true)}>
            Cấu hình Turnstile
          </Button>
        }
      >
        <div className="grid gap-3 sm:grid-cols-2">
          <DetailRow name="Status">
            <StatusBadge status={config?.active ? 'enabled' : 'disabled'} />
          </DetailRow>
          <DetailRow name="Secret Key">
            {config?.hasSecret ? 'Đã cấu hình' : 'Chưa cấu hình'}
          </DetailRow>
          <DetailRow name="Site Key">
            <span className="break-all font-mono text-xs">
              {config?.siteKey || 'Chưa cấu hình'}
            </span>
          </DetailRow>
        </div>
      </Section>
      <Dialog
        open={open}
        onOpenChange={(next) => {
          if (!busy) setOpen(next);
        }}
      >
        <DialogContent
          className="max-h-[calc(100dvh-2rem)] overflow-y-auto sm:max-w-3xl"
          onInteractOutside={(event) => event.preventDefault()}
          onEscapeKeyDown={(event) => event.preventDefault()}
        >
          <DialogHeader>
            <DialogTitle>Cấu hình Cloudflare Turnstile</DialogTitle>
            <DialogDescription>
              Nhập Site Key và Secret Key từ Cloudflare. Để trống Secret Key nếu muốn giữ nguyên
              khóa.
            </DialogDescription>
          </DialogHeader>
          <form
            ref={form}
            className="space-y-5"
            onSubmit={(event: FormEvent) => {
              event.preventDefault();
              void send('save');
            }}
          >
            <div className="space-y-2">
              <label htmlFor="turnstile-site-key" className="text-sm font-medium">
                Site Key *
              </label>
              <Input
                id="turnstile-site-key"
                name="site_key"
                autoComplete="off"
                maxLength={128}
                value={siteKey}
                onChange={(event) => {
                  setSiteKey(event.target.value.trim());
                  setChallengeToken('');
                }}
                placeholder="0x4AAAAAA..."
              />
              <p className="text-xs text-muted-foreground">
                Public key được gửi đến trình duyệt để hiển thị CAPTCHA.
              </p>
            </div>
            <div className="space-y-2">
              <label htmlFor="turnstile-secret-key" className="text-sm font-medium">
                Secret Key
              </label>
              <div className="relative">
                <Input
                  id="turnstile-secret-key"
                  name="secret_key"
                  type={showSecret ? 'text' : 'password'}
                  autoComplete="new-password"
                  maxLength={512}
                  value={secret}
                  onChange={(event) => setSecret(event.target.value)}
                  placeholder={
                    config?.hasSecret ? 'Đã cấu hình — bỏ trống để giữ nguyên' : 'Nhập Secret Key'
                  }
                  className="pr-11"
                />
                <Button
                  type="button"
                  variant="ghost"
                  size="icon"
                  className="absolute right-1 top-1/2 size-8 -translate-y-1/2"
                  aria-label={showSecret ? 'Ẩn Secret Key' : 'Hiện Secret Key'}
                  onClick={() => setShowSecret((value) => !value)}
                >
                  {showSecret ? <EyeOff className="size-4" /> : <Eye className="size-4" />}
                </Button>
              </div>
              <p className="text-xs text-muted-foreground">
                Secret Key được mã hóa trên server và không bao giờ trả về trình duyệt.
              </p>
            </div>
            <label className="flex items-center justify-between gap-3 rounded-lg border p-3 text-sm">
              <span>Bật bảo vệ Turnstile cho Login và Register</span>
              <Switch checked={enabled} onCheckedChange={setEnabled} />
            </label>
            {testable && (
              <div className="space-y-2">
                <p className="text-xs text-muted-foreground">
                  Hoàn thành CAPTCHA để kiểm tra khóa với Cloudflare.
                </p>
                <TurnstileWidget
                  key={siteKey + challengeAttempt}
                  siteKey={siteKey}
                  action="config-test"
                  onToken={setChallengeToken}
                />
              </div>
            )}
            <DialogFooter>
              <Button
                variant="outline"
                type="button"
                onClick={() => setOpen(false)}
                disabled={busy}
              >
                Đóng
              </Button>
              <Button
                variant="outline"
                type="button"
                disabled={busy || !challengeToken}
                onClick={() => void send('test')}
              >
                Test cấu hình
              </Button>
              <Button
                type="submit"
                disabled={busy || (enabled && (!siteKey || (!secret && !config?.hasSecret)))}
              >
                Lưu
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>
      <Section
        title="Turnstile Monitoring"
        description="Aggregate verification results; challenge tokens and secrets are not stored in monitoring data."
      >
        <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
          <MetricCard label="Status" value={config?.active ? 'Enabled' : 'Disabled'} />
          <MetricCard label="Successful" value={config?.passed || 0} />
          <MetricCard label="Failed" value={config?.failed || 0} />
          <MetricCard label="Last result" value={config?.lastResult || '—'} />
        </div>
        <DetailRow name="Last check">{config?.lastCheckedAt || 'Not tested'}</DetailRow>
        <DetailRow name="Last error">{config?.lastError || 'None'}</DetailRow>
        <SecurityNote>
          Turnstile reduces automated submissions but does not replace account security or
          authorization.
        </SecurityNote>
      </Section>
    </div>
  );
}
