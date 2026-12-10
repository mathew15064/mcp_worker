import { useState, type ReactNode } from 'react';
import { Link, useLocation } from 'react-router-dom';
import { useTheme } from 'next-themes';
import {
  Activity,
  ChevronDown,
  CircleHelp,
  Database,
  Home,
  KeyRound,
  LayoutDashboard,
  LogOut,
  Menu,
  Moon,
  Plug,
  Server,
  Settings2,
  ShieldCheck,
  Sun,
  TerminalSquare,
  UserCircle,
  Users,
} from 'lucide-react';
import { useApp } from '@/app-context';
import { Avatar, AvatarFallback } from '@/components/ui/avatar';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu';
import { Sheet, SheetContent, SheetHeader, SheetTitle, SheetDescription } from '@/components/ui/sheet';
import { Separator } from '@/components/ui/separator';
import {
  Sidebar,
  SidebarContent,
  SidebarFooter,
  SidebarGroup,
  SidebarGroupContent,
  SidebarGroupLabel,
  SidebarHeader,
  SidebarInset,
  SidebarMenu,
  SidebarMenuButton,
  SidebarMenuItem,
  SidebarProvider,
  SidebarRail,
  SidebarTrigger,
  useSidebar,
} from '@/components/ui/sidebar';
import type { Role } from '@/types';

type IconType = typeof Home;
type NavItem = { label: string; href: string; icon: IconType };
type NavGroup = { title: string; items: NavItem[] };
const adminGroups: NavGroup[] = [
  {
    title: 'General',
    items: [
      { label: 'Overview', href: '/admin', icon: LayoutDashboard },
      { label: 'Users', href: '/admin/users', icon: Users },
      { label: 'Activity', href: '/admin/audit', icon: Activity },
    ],
  },
  {
    title: 'Configuration',
    items: [
      { label: 'OAuth Clients', href: '/admin/clients', icon: KeyRound },
      { label: 'Workers', href: '/admin/workers', icon: Server },
    ],
  },
  {
    title: 'System',
    items: [
      { label: 'Settings', href: '/admin/settings/database', icon: Settings2 },
      { label: 'Getting Started', href: '/admin/onboarding', icon: CircleHelp },
    ],
  },
];
const userGroups: NavGroup[] = [
  {
    title: 'Workspace',
    items: [
      { label: 'Home', href: '/account', icon: Home },
      { label: 'Connect ChatGPT', href: '/account/connect', icon: Plug },
      { label: 'My Tools', href: '/account/tools', icon: TerminalSquare },
      { label: 'Activity', href: '/account/activity', icon: Activity },
    ],
  },
  { title: 'Account', items: [{ label: 'Profile', href: '/account/profile', icon: UserCircle }] },
  {
    title: 'Advanced',
    items: [
      { label: 'OAuth Clients', href: '/account/clients', icon: KeyRound },
      { label: 'Workers', href: '/account/workers', icon: Server },
      { label: 'Telegram', href: '/account/telegram', icon: Settings2 },
    ],
  },
];

function isNavActive(item: NavItem, pathname: string) {
  return pathname === item.href ||
    (item.href.startsWith('/admin/settings/') && pathname.startsWith('/admin/settings/'));
}

function AppNavigation({ role }: { role: Exclude<Role, null> }) {
  const { setOpenMobile } = useSidebar();
  const currentPath = useLocation().pathname;
  const { state, submit, busy } = useApp();
  const groups = role === 'admin' ? adminGroups : userGroups;
  return (
    <Sidebar collapsible="icon" className="border-e border-border/70">
      <SidebarHeader className="px-3 py-4">
        <Link
          to={role === 'admin' ? '/admin' : '/account'}
          className="flex items-center gap-3 px-2 py-1"
        >
          <div className="flex size-9 items-center justify-center rounded-xl border border-border bg-secondary text-sm font-bold tracking-tight">
            MW
          </div>
          <div className="min-w-0 space-y-0.5 group-data-[collapsible=icon]:hidden">
            <p className="text-sm font-bold tracking-tight">mcp_worker</p>
            <p className="text-[11px] text-muted-foreground">
              {role === 'admin' ? 'Administration' : 'User Workspace'}
            </p>
          </div>
        </Link>
      </SidebarHeader>
      <Separator className="opacity-60" />
      <SidebarContent className="gap-2 px-2 py-3" role="navigation" aria-label="Primary navigation">
        {groups.map((group) => (
          <SidebarGroup key={group.title} className="px-1 py-2">
            <SidebarGroupLabel className="mb-1 text-[10px] uppercase tracking-widest">
              {group.title}
            </SidebarGroupLabel>
            <SidebarGroupContent>
              <SidebarMenu className="gap-1.5">
                {group.items.map((item) => (
                  <SidebarMenuItem key={item.href}>
                    <SidebarMenuButton
                      asChild
                      tooltip={item.label}
                      isActive={isNavActive(item, currentPath)}
                      className="min-h-11 md:min-h-0 h-9 rounded-md px-3 hover:bg-sidebar-accent/60 data-[active=true]:bg-sidebar-accent data-[active=true]:font-semibold data-[active=true]:hover:bg-sidebar-accent"
                    >
                      <Link
                        to={item.href}
                        aria-current={isNavActive(item, currentPath) ? 'page' : undefined}
                        onClick={() => setOpenMobile(false)}
                        className="flex items-center gap-2 rounded-lg"
                        aria-label={item.label}
                      >
                        <item.icon className="size-4" />
                        <span>{item.label}</span>
                      </Link>
                    </SidebarMenuButton>
                  </SidebarMenuItem>
                ))}
              </SidebarMenu>
            </SidebarGroupContent>
          </SidebarGroup>
        ))}
      </SidebarContent>
      <SidebarFooter className="space-y-2 p-3">
        <div className="flex items-center gap-2 rounded-lg border border-sidebar-border/80 bg-sidebar-accent/30 p-2 group-data-[collapsible=icon]:hidden">
          <span aria-hidden="true" className={state?.storage.state === 'READY' ? 'size-2 rounded-full bg-success' : 'size-2 rounded-full bg-warning'} />
          <span className="min-w-0 flex-1 truncate text-xs text-sidebar-foreground">
            MCP Service
          </span>
          <Badge variant="outline" className="text-[10px]">
            {state?.storage.state === 'READY' ? 'Ready' : 'Check'}
          </Badge>
        </div>
        <SidebarMenu>
          <SidebarMenuItem>
            <SidebarMenuButton
              tooltip="Sign out"
              disabled={busy}
              onClick={() => {
                void submit('/logout')
                  .then(() => {
                    window.location.assign('/login');
                  })
                  .catch(() => {});
              }}
            >
              <LogOut className="size-4" />
              <span>Sign out</span>
            </SidebarMenuButton>
          </SidebarMenuItem>
        </SidebarMenu>
      </SidebarFooter>
      <SidebarRail />
    </Sidebar>
  );
}

function MobileNavigation({ role }: { role: Exclude<Role, null> }) {
  const { pathname } = useLocation();
  const [open, setOpen] = useState(false);
  const groups = role === 'admin' ? adminGroups : userGroups;
  const primary = role === 'admin'
    ? [adminGroups[0].items[0], adminGroups[1].items[1], adminGroups[0].items[1], adminGroups[0].items[2]]
    : [userGroups[0].items[0], userGroups[2].items[1], userGroups[0].items[2], userGroups[0].items[3]];
  const secondary = groups.flatMap(group => group.items).filter(item => !primary.some(p => p.href === item.href));
  const active = (item: NavItem) => isNavActive(item, pathname);
  return (
    <nav aria-label="Mobile navigation" className="mobile-bottom-nav md:hidden">
      {primary.map(item => (
        <Link key={item.href} to={item.href} aria-current={active(item) ? 'page' : undefined}
          className="mobile-nav-item">
          <span className="mobile-nav-icon"><item.icon className="size-5" aria-hidden="true" /></span>
          <span>{item.label === 'Overview' ? 'Home' : item.label}</span>
        </Link>
      ))}
      <button type="button" className="mobile-nav-item" aria-expanded={open} aria-haspopup="dialog" data-active={secondary.some(active) || undefined}
        aria-label="More navigation" onClick={() => setOpen(true)}>
        <span className="mobile-nav-icon"><Menu className="size-5" aria-hidden="true" /></span><span>More</span>
      </button>
      <Sheet open={open} onOpenChange={setOpen}>
        <SheetContent side="bottom" className="mobile-action-sheet">
          <SheetHeader><SheetTitle>More</SheetTitle><SheetDescription>Workspace and account settings</SheetDescription></SheetHeader>
          <div className="grid gap-1 px-4 pb-4">
            {secondary.map(item => (
              <Link key={item.href} to={item.href} onClick={() => setOpen(false)}
                aria-current={active(item) ? 'page' : undefined}
                className="flex min-h-11 items-center gap-3 rounded-lg px-3 text-sm hover:bg-muted aria-[current=page]:bg-muted">
                <item.icon className="size-5" />{item.label}
              </Link>
            ))}
          </div>
        </SheetContent>
      </Sheet>
    </nav>
  );
}

function BreadcrumbTitle() {
  const location = useLocation();
  const { state } = useApp();
  const groups = state?.role === 'admin' ? adminGroups : userGroups;
  const active = groups
    .flatMap((group) => group.items)
    .find((item) => isNavActive(item, location.pathname));
  const section = location.pathname.startsWith('/admin/settings/')
    ? 'Settings'
    : active?.label || 'Workspace';
  return <span className="mobile-breadcrumb truncate text-sm font-medium">{section}</span>;
}

function ThemeToggle() {
  const { theme, setTheme } = useTheme();
  return (
    <Button
      variant="ghost"
      size="icon"
      aria-label="Switch theme"
      onClick={() => setTheme(theme === 'dark' ? 'light' : 'dark')}
    >
      {theme === 'dark' ? <Sun className="size-4" /> : <Moon className="size-4" />}
    </Button>
  );
}

export function AppShell({ role, children }: { role: Exclude<Role, null>; children: ReactNode }) {
  const { state, submit } = useApp();
  return (
    <SidebarProvider defaultOpen>
      <AppNavigation role={role} />
      <SidebarInset className="min-w-0 bg-background">
        <header className="mobile-header sticky top-0 z-20 flex h-14 items-center gap-3 border-b bg-background px-4 md:px-6">
          <SidebarTrigger aria-label="Toggle sidebar" className="hidden md:inline-flex" />
          <Separator orientation="vertical" className="hidden h-5 md:block" />
          <div className="flex min-w-0 flex-1 items-center gap-2">
            <span className="hidden text-sm text-muted-foreground sm:inline">mcp_worker</span>
            <span className="hidden text-muted-foreground sm:inline">/</span>
            <BreadcrumbTitle />
          </div>
          <Badge variant="outline" className="hidden gap-1.5 text-xs sm:inline-flex">
            <span
              className={
                state?.storage.state === 'READY'
                  ? 'size-1.5 rounded-full bg-success'
                  : 'size-1.5 rounded-full bg-warning'
              }
            />
            {state?.storage.state === 'READY' ? 'Healthy' : 'Check storage'}
          </Badge>
          <ThemeToggle />
          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <Button variant="ghost" aria-label="Account menu" className="mobile-account-trigger gap-2 px-2">
                <Avatar className="size-7">
                  <AvatarFallback className="text-xs">
                    {state?.identity?.username?.slice(0, 2).toUpperCase() || 'MW'}
                  </AvatarFallback>
                </Avatar>
                <span className="hidden max-w-28 truncate text-xs md:inline">
                  {state?.identity?.username}
                </span>
                <ChevronDown className="size-3 text-muted-foreground" />
              </Button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="end" className="w-52">
              <DropdownMenuLabel>
                {state?.identity?.username} · {role}
              </DropdownMenuLabel>
              <DropdownMenuSeparator />
              {role === 'user' && (
                <DropdownMenuItem asChild>
                  <Link to="/account/profile">
                    <UserCircle className="size-4" />
                    My profile
                  </Link>
                </DropdownMenuItem>
              )}
              {role === 'admin' && (
                <DropdownMenuItem asChild>
                  <Link to="/admin/settings/database">
                    <Database className="size-4" />
                    Settings
                  </Link>
                </DropdownMenuItem>
              )}
              <DropdownMenuItem asChild>
                <Link to={role==='admin'?'/admin/security':'/account/security'}><KeyRound className="size-4"/>Passkeys &amp; Security</Link>
              </DropdownMenuItem>
              <DropdownMenuItem
                onSelect={() => {
                  void submit('/logout')
                    .then(() => window.location.assign('/login'))
                    .catch(() => {});
                }}
              >
                <LogOut className="size-4" />
                Sign out
              </DropdownMenuItem>
            </DropdownMenuContent>
          </DropdownMenu>
        </header>
        <main className="mobile-main mx-auto w-full min-w-0 max-w-[1500px] flex-1 px-4 py-5 md:px-6 md:py-6">
          {children}
        </main>
        <footer className="hidden md:flex flex-wrap items-center justify-between gap-2 border-t border-border/50 px-5 py-3 text-[11px] text-muted-foreground md:px-8">
          <span>mcp_worker · Centralized MCP Platform</span>
          <span className="inline-flex items-center gap-1">
            <ShieldCheck className="size-3" />
            Secured by OAuth + PKCE
          </span>
        </footer>
        <MobileNavigation role={role} />
      </SidebarInset>
    </SidebarProvider>
  );
}
