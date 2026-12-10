import { type ReactNode } from 'react';
import { Link, useLocation } from 'react-router-dom';
import { useTheme } from 'next-themes';
import {
  Activity,
  ArrowLeft,
  ChevronDown,
  CircleHelp,
  Database,
  Home,
  KeyRound,
  LayoutDashboard,
  LogOut,
  Moon,
  Plug,
  Server,
  Settings2,
  Sun,
  TerminalSquare,
  UserCircle,
  Users,
} from 'lucide-react';
import { useApp } from '@/app-context';
import { Avatar, AvatarFallback } from '@/components/ui/avatar';
import { Button } from '@/components/ui/button';
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu';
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
      { label: 'Workers', href: '/admin/workers', icon: Server },
      { label: 'OAuth Clients', href: '/admin/clients', icon: KeyRound },
    ],
  },
  {
    title: 'Management',
    items: [
      { label: 'Users', href: '/admin/users', icon: Users },
      { label: 'Activity', href: '/admin/audit', icon: Activity },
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

const settingsGroups: NavGroup[] = [
  { title: 'Workspace', items: [
    { label: 'Database', href: '/admin/settings/database', icon: Database },
    { label: 'MCP', href: '/admin/settings/mcp', icon: Plug },
    { label: 'Telegram', href: '/admin/settings/telegram', icon: Settings2 },
    { label: 'Runtime', href: '/admin/settings/runtime', icon: TerminalSquare },
  ] },
  { title: 'Access & security', items: [
    { label: 'Enrollment & registration', href: '/admin/users?section=policies', icon: Users },
    { label: 'Turnstile', href: '/admin/settings/turnstile', icon: KeyRound },
    { label: 'Passkeys & Security', href: '/admin/security', icon: KeyRound },
  ] },
];

function isSettingsView(path: string, search: string) {
  return path.startsWith('/admin/settings/') || path === '/admin/security' ||
    (path === '/admin/users' && new URLSearchParams(search).get('section') === 'policies');
}

function isNavActive(item: NavItem, pathname: string) {
  return pathname === item.href ||
    (item.href.startsWith('/admin/settings/') && pathname.startsWith('/admin/settings/'));
}

function AppNavigation({ role }: { role: Exclude<Role, null> }) {
  const { setOpenMobile, isMobile } = useSidebar();
  const { pathname, search } = useLocation();
  const settings = role === 'admin' && isSettingsView(pathname, search);
  const currentPath = settings ? pathname + search : pathname;
  const { state } = useApp();
  const groups = settings ? settingsGroups : role === 'admin' ? adminGroups : userGroups;
  return (
    <Sidebar collapsible="offcanvas" className="border-e-0">
      <SidebarHeader className="flex-row items-center justify-between px-3 py-3">
        <Link
          to={role === 'admin' ? '/admin' : '/account'}
          onClick={() => setOpenMobile(false)}
          className="flex min-w-0 items-center gap-2 px-1 py-1"
        >
          {settings && <ArrowLeft className="size-4" />}
          <span className="truncate text-base font-semibold tracking-tight">{settings ? "Back to app" : "MCP Worker"}</span>
        </Link>
        <SidebarTrigger aria-label={isMobile ? "Close navigation" : "Collapse sidebar"} className="shrink-0" />
      </SidebarHeader>
      <SidebarContent className="gap-3 px-2 py-3" role="navigation" aria-label="Primary navigation">
        {groups.map((group) => (
          <SidebarGroup key={group.title} className="px-0 py-0">
            <SidebarGroupLabel className="mb-1 px-2 text-sm font-medium text-muted-foreground">
              {group.title}
            </SidebarGroupLabel>
            <SidebarGroupContent>
              <SidebarMenu className="gap-0.5">
                {group.items.map((item) => (
                  <SidebarMenuItem key={item.href}>
                    <SidebarMenuButton
                      asChild
                      tooltip={item.label}
                      isActive={(settings ? item.href === currentPath : isNavActive(item, currentPath))}
                      className="min-h-11 md:min-h-0 h-10 rounded-md px-3 hover:bg-sidebar-accent/60 data-[active=true]:bg-sidebar-accent data-[active=true]:font-medium data-[active=true]:hover:bg-sidebar-accent"
                    >
                      <Link
                        to={item.href}
                        aria-current={(settings ? item.href === currentPath : isNavActive(item, currentPath)) ? 'page' : undefined}
                        onClick={() => setOpenMobile(false)}
                        className="flex items-center gap-3 rounded-md"
                        aria-label={item.label}
                      >
                        <item.icon className="size-[18px]" />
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
      <SidebarFooter className="gap-1 p-3">
        {state?.storage.state !== "READY" && <div className="flex items-center gap-2 px-2 py-1 text-sm text-muted-foreground">
          <span aria-hidden="true" className={state?.storage.state === 'READY' ? 'size-2 rounded-full bg-success' : 'size-2 rounded-full bg-warning'} />
          Check storage
        </div>}
        <AccountMenu role={role} inSidebar />
      </SidebarFooter>
      <SidebarRail />
    </Sidebar>
  );
}

function CurrentPageTitle() {
  const location = useLocation();
  const { state } = useApp();
  const groups = state?.role === 'admin' ? adminGroups : userGroups;
  const active = groups
    .flatMap((group) => group.items)
    .find((item) => isNavActive(item, location.pathname));
  const section = isSettingsView(location.pathname, location.search)
    ? 'Settings'
    : active?.label || 'Workspace';
  return <span className="sr-only">{section}</span>;
}

function HeaderSidebarTrigger() {
  const { isMobile, open } = useSidebar();
  return isMobile || !open ? <SidebarTrigger aria-label="Toggle sidebar" /> : null;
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

function AccountMenu({ role, inSidebar = false }: { role: Exclude<Role, null>; inSidebar?: boolean }) {
  const { state, submit, busy } = useApp();
  const { setOpenMobile, isMobile, open } = useSidebar();
  const { theme, setTheme } = useTheme();
  if (!inSidebar && !isMobile && open) return null;
  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <Button variant="ghost" aria-label="Account menu" className={inSidebar ? "h-12 w-full justify-start gap-2 px-2" : "mobile-account-trigger gap-2 px-2"}>
          <Avatar className="size-7">
            <AvatarFallback className="text-xs">
              {state?.identity?.username?.slice(0, 2).toUpperCase() || 'MW'}
            </AvatarFallback>
          </Avatar>
          <span className={inSidebar ? "min-w-0 flex-1 truncate text-start text-sm" : "hidden max-w-28 truncate text-xs md:inline"}>
            {state?.identity?.username}
          </span>
          <ChevronDown className="size-3 text-muted-foreground" />
        </Button>
      </DropdownMenuTrigger>
      <DropdownMenuContent side={inSidebar ? "top" : "bottom"} align={inSidebar ? "start" : "end"} className="w-56 rounded-xl">
        <DropdownMenuLabel>
          {state?.identity?.username} · {role}
        </DropdownMenuLabel>
        <DropdownMenuSeparator />
        {role === 'user' && (
          <DropdownMenuItem asChild>
            <Link to="/account/profile" onClick={() => setOpenMobile(false)}>
              <UserCircle className="size-4" />
              My profile
            </Link>
          </DropdownMenuItem>
        )}
        {role === 'admin' && (
          <DropdownMenuItem asChild>
            <Link to="/admin/settings/database" onClick={() => setOpenMobile(false)}>
              <Database className="size-4" />
              Settings
            </Link>
          </DropdownMenuItem>
        )}
        <DropdownMenuItem asChild>
          <Link to={role==='admin'?'/admin/security':'/account/security'} onClick={() => setOpenMobile(false)}><KeyRound className="size-4"/>Passkeys &amp; Security</Link>
        </DropdownMenuItem>
        <DropdownMenuItem onSelect={() => setTheme(theme === "dark" ? "light" : "dark")}>
          {theme === "dark" ? <Sun className="size-4" /> : <Moon className="size-4" />}
          Switch theme
        </DropdownMenuItem>
        <DropdownMenuItem
          disabled={busy}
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
  );
}

export function AppShell({ role, children }: { role: Exclude<Role, null>; children: ReactNode }) {
  const { pathname, search } = useLocation();
  const settings = role === "admin" && isSettingsView(pathname, search);
  return (
    <SidebarProvider defaultOpen>
      <AppNavigation role={role} />
      <SidebarInset className="min-w-0 bg-background">
        <header className="mobile-header sticky top-0 z-20 flex h-12 items-center gap-2 bg-background px-3 md:px-5">
          <HeaderSidebarTrigger />
          <div className="flex min-w-0 flex-1 items-center gap-2">
            <CurrentPageTitle />
          </div>
          <ThemeToggle />
          <AccountMenu role={role} />
        </header>
        <main className={"mobile-main mx-auto w-full min-w-0 flex-1 px-4 py-5 md:px-10 md:py-6 " + (settings ? "max-w-[820px]" : "max-w-[1440px]")}>
          {children}
        </main>
      </SidebarInset>
    </SidebarProvider>
  );
}
