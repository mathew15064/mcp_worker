"use client"

import * as React from "react"
import { cn } from "cn"
import { ChevronDown } from "lucide-react"

function Table({ className, ...props }: React.ComponentProps<"table">) {
  return (
    <div
      data-slot="table-container"
      className="relative w-full overflow-x-auto"
    >
      <table
        data-slot="table" role="table"
        className={cn("w-full caption-bottom text-sm", className)}
        {...props}
      />
    </div>
  )
}

function TableHeader({ className, ...props }: React.ComponentProps<"thead">) {
  return (
    <thead
      data-slot="table-header" role="rowgroup"
      className={cn("[&_tr]:border-b", className)}
      {...props}
    />
  )
}

function TableBody({ className, ...props }: React.ComponentProps<"tbody">) {
  return (
    <tbody
      data-slot="table-body" role="rowgroup"
      className={cn("[&_tr:last-child]:border-0", className)}
      {...props}
    />
  )
}

function TableFooter({ className, ...props }: React.ComponentProps<"tfoot">) {
  return (
    <tfoot
      data-slot="table-footer" role="rowgroup"
      className={cn(
        "border-t bg-muted/50 font-medium [&>tr]:last:border-b-0",
        className
      )}
      {...props}
    />
  )
}

function TableRow({ className, compactLabel, children, ...props }: React.ComponentProps<"tr"> & { compactLabel?: string }) {
  const [expanded, setExpanded] = React.useState(false)
  const cells = React.Children.toArray(children)
  const first = cells[0]
  if (compactLabel && React.isValidElement<React.ComponentProps<"td">>(first)) {
    cells[0] = React.cloneElement(first, {}, <>
      <div className="row-summary">{first.props.children}</div>
      <button type="button" className="row-detail-toggle" title={"Details for " + compactLabel} aria-label={"Details for " + compactLabel}
        aria-expanded={expanded} onClick={() => setExpanded(value => !value)}>
        <ChevronDown className="size-4" />
      </button>
    </>)
  }
  return (
    <tr
      data-slot="table-row" role="row"
      data-expanded={compactLabel ? expanded : undefined}
      className={cn(
        "border-b transition-colors hover:bg-muted/35 data-[state=selected]:bg-muted",
        className
      )}
      {...props}
    >
      {compactLabel ? cells : children}
    </tr>
  )
}

function TableHead({ className, ...props }: React.ComponentProps<"th">) {
  return (
    <th
      data-slot="table-head" role="columnheader" scope="col"
      className={cn(
        "h-9 px-2 text-left align-middle text-xs font-medium whitespace-nowrap text-muted-foreground [&:has([role=checkbox])]:pr-0",
        className
      )}
      {...props}
    />
  )
}

function TableCell({ className, ...props }: React.ComponentProps<"td">) {
  return (
    <td
      data-slot="table-cell" role="cell"
      className={cn(
        "px-2 py-2 align-middle whitespace-nowrap [&:has([role=checkbox])]:pr-0",
        className
      )}
      {...props}
    />
  )
}

function TableCaption({
  className,
  ...props
}: React.ComponentProps<"caption">) {
  return (
    <caption
      data-slot="table-caption"
      className={cn("mt-4 text-sm text-muted-foreground", className)}
      {...props}
    />
  )
}

export {
  Table,
  TableHeader,
  TableBody,
  TableFooter,
  TableHead,
  TableRow,
  TableCell,
  TableCaption,
}
