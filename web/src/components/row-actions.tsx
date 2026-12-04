import { Fragment, useState, type ReactNode } from 'react';
import { Link } from 'react-router-dom';
import { ChevronDown, MoreHorizontal, type LucideIcon } from 'lucide-react';
import { useIsMobile } from '@/hooks/use-mobile';
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle, SheetTrigger } from '@/components/ui/sheet';
import { Button } from '@/components/ui/button';
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu';
import { ConfirmAction, FormDialog } from '@/components/common';

type BaseAction = { label: string; icon: LucideIcon; disabled?: boolean };
export type RowAction =
  | (BaseAction & { kind: 'link'; to: string })
  | (BaseAction & { kind: 'callback'; onSelect: () => void })
  | (BaseAction & {
      kind: 'confirm';
      action: string;
      title?: string;
      description?: string;
      destructive?: boolean;
    })
  | (BaseAction & {
      kind: 'form';
      action: string;
      title: string;
      description?: string;
      submitLabel?: string;
      children: ReactNode;
    });

/** One consistent table-cell action picker; confirmation and form dialogs remain mounted
 * after the dropdown closes, so destructive operations still require an explicit choice. */
export function RowActions({
  resource,
  actions,
}: {
  resource: string;
  actions: RowAction[];
}) {
  const mobile = useIsMobile();
  const [selected, setSelected] = useState<number | null>(null);
  const [menuOpen, setMenuOpen] = useState(false);
  const firstDestructive = actions.findIndex(
    (action) => action.kind === 'confirm' && action.destructive,
  );

  return (
    <div className="flex justify-end">
      {mobile ? (
        <Sheet open={menuOpen} onOpenChange={setMenuOpen}>
          <SheetTrigger asChild>
            <Button size="sm" variant="outline" aria-label={'Actions for ' + resource} className="min-h-11 w-full">
              <MoreHorizontal className="size-4" /> Actions
            </Button>
          </SheetTrigger>
          <SheetContent side="bottom" className="mobile-action-sheet" onCloseAutoFocus={event => {
            if (selected !== null) event.preventDefault();
          }}>
            <SheetHeader><SheetTitle className="break-words">{resource}</SheetTitle><SheetDescription>Available actions</SheetDescription></SheetHeader>
            <div className="grid gap-1 px-4 pb-4">
              {actions.map((item, index) => {
                const Icon = item.icon;
                const destructive = item.kind === 'confirm' && item.destructive;
                return (
                  <Fragment key={item.label + ':' + index}>
                    {index === firstDestructive && index > 0 && <div className="my-1 border-t" />}
                    {item.kind === 'link' && !item.disabled ? (
                      <Link to={item.to} onClick={() => setMenuOpen(false)} className="flex min-h-11 items-center gap-3 rounded-lg px-3 hover:bg-muted">
                        <Icon className="size-5 shrink-0" />{item.label}
                      </Link>
                    ) : (
                      <button type="button" disabled={item.disabled || item.kind === 'link'}
                        className={'flex min-h-11 items-center gap-3 rounded-lg px-3 text-start hover:bg-muted disabled:opacity-50 ' + (destructive ? 'text-destructive' : '')}
                        onClick={() => {
                          setMenuOpen(false);
                          if (item.kind === 'callback') item.onSelect();
                          else if (item.kind !== 'link') setSelected(index);
                        }}>
                        <Icon className="size-5 shrink-0" />{item.label}
                      </button>
                    )}
                  </Fragment>
                );
              })}
              <Button variant="outline" onClick={() => setMenuOpen(false)}>Cancel</Button>
            </div>
          </SheetContent>
        </Sheet>
      ) : (
      <DropdownMenu open={menuOpen} onOpenChange={setMenuOpen}>
        <DropdownMenuTrigger asChild>
          <Button
            size="sm"
            variant="outline"
            aria-label={'Actions for ' + resource}
            aria-haspopup="menu"
            className="min-w-28 justify-between gap-2"
          >
            <MoreHorizontal className="size-4" />
            Actions
            <ChevronDown className="size-3.5 text-muted-foreground" />
          </Button>
        </DropdownMenuTrigger>
        <DropdownMenuContent
          align="end"
          className="w-48"
          onCloseAutoFocus={(event) => {
            if (selected !== null) event.preventDefault();
          }}
        >
          {actions.map((item, index) => {
            const Icon = item.icon;
            return (
              <Fragment key={item.label + ':' + index}>
                {index === firstDestructive && index > 0 && <DropdownMenuSeparator />}
                {item.kind === 'link' ? (
                  <DropdownMenuItem asChild disabled={item.disabled} className="gap-2">
                    <Link to={item.to}>
                      <Icon className="size-4" aria-hidden="true" />
                      {item.label}
                    </Link>
                  </DropdownMenuItem>
                ) : (
                  <DropdownMenuItem
                    className="gap-2"
                    disabled={item.disabled}
                    variant={item.kind === 'confirm' && item.destructive ? 'destructive' : 'default'}
                    onSelect={() => {
                      if (item.kind === 'callback') item.onSelect();
                      else setSelected(index);
                    }}
                  >
                    <Icon className="size-4" aria-hidden="true" />
                    {item.label}
                  </DropdownMenuItem>
                )}
              </Fragment>
            );
          })}
        </DropdownMenuContent>
      </DropdownMenu>
      )}
      {actions.map((item, index) => {
        if (item.kind === 'confirm') {
          return (
            <ConfirmAction
              key={index}
              label={item.label}
              action={item.action}
              title={item.title}
              description={item.description}
              destructive={item.destructive}
              hideTrigger
              open={selected === index}
              onOpenChange={(open) => { if (!open) setSelected(null); }}
            />
          );
        }
        if (item.kind === 'form') {
          return (
            <FormDialog
              key={index}
              title={item.title}
              description={item.description}
              action={item.action}
              submitLabel={item.submitLabel}
              open={selected === index}
              onOpenChange={(open) => { if (!open) setSelected(null); }}
            >
              {item.children}
            </FormDialog>
          );
        }
        return null;
      })}
    </div>
  );
}
