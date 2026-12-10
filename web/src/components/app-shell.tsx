import { type ReactNode } from 'react';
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
  const { setOpenMobile, isMobile } = useSidebar();
  const currentPath = useLocation().pathname;
  const { state } = useApp();
  const groups = role === 'admin' ? adminGroups : userGroups;
  return (
    <Sidebar collapsible="offcanvas" className="border-e-0">
      <SidebarHeader className="flex-row items-center justify-between px-3 py-3">
        <Link
          to={role === 'admin' ? '/admin' : '/account'}
          onClick={() => setOpenMobile(false)}
          className="flex min-w-0 items-center gap-2 px-1 py-1"
        >
          <div className="flex size-8 shrink-0 items-center justify-center rounded-full bg-secondary text-sm font-bold tracking-tight">
            MW
          </div>
          <div className="min-w-0 space-y-0.5 group-data-[collapsible=icon]:hidden">
            <p className="text-sm font-bold tracking-tight">mcp_worker</p>
            <p className="text-[11px] text-muted-foreground">
              {role === 'admin' ? 'Administration' : 'User Workspace'}
            </p>
          </div>
        </Link>
        <SidebarTrigger aria-label={isMobile ? "Close navigation" : "Collapse sidebar"} className="shrink-0" />
      </SidebarHeader>
      <SidebarContent className="gap-3 px-2 py-2" role="navigation" aria-label="Primary navigation">
        {groups.map((group) => (
          <SidebarGroup key={group.title} className="px-0 py-1">
            <SidebarGroupLabel className="mb-1 text-xs font-medium text-muted-foreground">
              {group.title}
            </SidebarGroupLabel>
            <SidebarGroupContent>
              <SidebarMenu className="gap-0.5">
                {group.items.map((item) => (
                  <SidebarMenuItem key={item.href}>
                    <SidebarMenuButton
                      asChild
                      tooltip={item.label}
                      isActive={isNavActive(item, currentPath)}
                      className="min-h-11 md:min-h-0 h-9 rounded-lg px-3 hover:bg-sidebar-accent/60 data-[active=true]:bg-sidebar-accent data-[active=true]:font-medium data-[active=true]:hover:bg-sidebar-accent"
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
      <SidebarFooter className="gap-2 p-3">
        <div className="flex items-center gap-2 px-2 py-1 text-xs text-muted-foreground">
          <span aria-hidden="true" className={state?.storage.state === 'READY' ? 'size-2 rounded-full bg-success' : 'size-2 rounded-full bg-warning'} />
          MCP Service · {state?.storage.state === 'READY' ? 'Ready' : 'Check'}
        </div>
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
  const section = location.pathname.startsWith('/admin/settings/')
    ? 'Settings'
    : active?.label || 'Workspace';
  return <span className="mobile-breadcrumb truncate text-sm font-medium">{section}</span>;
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
  const { state } = useApp();
  return (
    <SidebarProvider defaultOpen>
      <AppNavigation role={role} />
      <SidebarInset className="min-w-0 bg-background">
        <header className="mobile-header sticky top-0 z-20 flex h-14 items-center gap-2 bg-background px-3 md:px-5">
          <HeaderSidebarTrigger />
          <div className="flex min-w-0 flex-1 items-center gap-2">
            <CurrentPageTitle />
          </div>
          <Badge variant="outline" className="hidden gap-1.5 border-transparent text-xs sm:inline-flex">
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
          <AccountMenu role={role} />
        </header>
        <main className="mobile-main mx-auto w-full min-w-0 max-w-[1280px] flex-1 px-4 py-6 md:px-8 md:py-8">
          {children}
        </main>
      </SidebarInset>
    </SidebarProvider>
  );
}
