import React, { useEffect, useRef } from 'react'
import { cn } from '../../lib/utils'

const INTERACTIVE_SELECTOR = 'button, a, input, select, textarea, label, [data-card-action]'

/**
 * Guard for clickable cards: ignores clicks that were already handled,
 * non-primary button clicks, active text-selection drags, or clicks inside
 * nested interactive controls.
 */
export function shouldIgnoreCardClick(e: React.MouseEvent<HTMLElement>): boolean {
  if (e.defaultPrevented || e.button !== 0) return true
  if (typeof window !== 'undefined' && window.getSelection?.()?.toString()) return true
  const raw = e.target as Node | null
  const el = raw instanceof Element ? raw : raw?.parentElement ?? null
  if (!el) return false
  const interactive = el.closest(INTERACTIVE_SELECTOR)
  return Boolean(interactive && interactive !== e.currentTarget && e.currentTarget.contains(interactive))
}

/**
 * Computes the next selected set for a card toggle, supporting Shift+Click
 * range selection over the visible item order.
 */
export function applyRangeSelection(
  prev: Set<string>,
  visibleIds: string[],
  id: string,
  index: number,
  anchorIndex: number | null,
  shiftKey: boolean,
): Set<string> {
  const next = new Set(prev)
  if (shiftKey && anchorIndex !== null && index >= 0 && index < visibleIds.length) {
    const clampedAnchor = Math.max(0, Math.min(anchorIndex, visibleIds.length - 1))
    const start = Math.min(clampedAnchor, index)
    const end = Math.max(clampedAnchor, index)
    const shouldSelect = !prev.has(id)
    for (let i = start; i <= end; i++) {
      const itemId = visibleIds[i]
      if (shouldSelect) next.add(itemId)
      else next.delete(itemId)
    }
    return next
  }
  if (next.has(id)) next.delete(id)
  else next.add(id)
  return next
}

export interface CardSelectCheckboxProps {
  checked: boolean
  anySelected: boolean
  label: string
  onToggle: (shiftKey: boolean) => void
  className?: string
}

export function CardSelectCheckbox({
  checked,
  anySelected,
  label,
  onToggle,
  className,
}: CardSelectCheckboxProps) {
  const lastShiftRef = useRef(false)

  return (
    <label
      data-card-action
      className={cn(
        'inline-flex items-center justify-center p-1.5 -m-1.5 shrink-0 cursor-pointer select-none transition-opacity duration-150',
        checked || anySelected
          ? 'opacity-100'
          : 'opacity-60 group-hover:opacity-100 focus-within:opacity-100',
        className,
      )}
      onMouseDown={e => {
        lastShiftRef.current = e.shiftKey
      }}
      onClick={e => {
        e.stopPropagation()
        if (e.shiftKey) lastShiftRef.current = true
      }}
      onKeyDown={e => e.stopPropagation()}
    >
      <input
        type="checkbox"
        aria-label={label}
        checked={checked}
        onClick={e => {
          e.stopPropagation()
          if (e.shiftKey) lastShiftRef.current = true
        }}
        onChange={() => {
          const shift = lastShiftRef.current
          lastShiftRef.current = false
          onToggle(shift)
        }}
        onKeyDown={e => e.stopPropagation()}
        className="sr-only peer"
      />
      <span
        aria-hidden="true"
        className={cn(
          'w-[18px] h-[18px] rounded-[5px] border flex items-center justify-center transition-all duration-150',
          'peer-focus-visible:ring-2 peer-focus-visible:ring-accent/60 peer-focus-visible:ring-offset-1 peer-focus-visible:ring-offset-[#070a12]',
          checked
            ? 'border-accent bg-accent text-[#080a14] shadow-sm shadow-accent/30'
            : 'border-border-strong/80 bg-surface-alt/80 hover:border-accent/70 hover:bg-accent/10',
        )}
      >
        {checked && (
          <svg
            viewBox="0 0 12 12"
            className="w-3 h-3"
            fill="none"
            stroke="currentColor"
            strokeWidth={2.5}
            strokeLinecap="round"
            strokeLinejoin="round"
          >
            <path d="M2.5 6.2 5 8.7 9.5 3.5" />
          </svg>
        )}
      </span>
    </label>
  )
}

export interface BulkSelectionBarProps {
  selectedVisibleCount: number
  visibleCount: number
  allVisibleSelected: boolean
  selectAllLabel: string
  onToggleSelectAll: () => void
  onClear: () => void
  warnings?: React.ReactNode
  actions?: React.ReactNode
  escapeDisabled?: boolean
  className?: string
}

export function BulkSelectionBar({
  selectedVisibleCount,
  visibleCount,
  allVisibleSelected,
  selectAllLabel,
  onToggleSelectAll,
  onClear,
  warnings,
  actions,
  escapeDisabled = false,
  className,
}: BulkSelectionBarProps) {
  const masterRef = useRef<HTMLInputElement>(null)
  const onClearRef = useRef(onClear)
  onClearRef.current = onClear

  const isIndeterminate = selectedVisibleCount > 0 && !allVisibleSelected

  useEffect(() => {
    if (masterRef.current) {
      masterRef.current.indeterminate = isIndeterminate
    }
  }, [isIndeterminate])

  useEffect(() => {
    if (escapeDisabled) return
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key !== 'Escape' || e.defaultPrevented) return
      if (document.querySelector('[role="dialog"]')) return
      e.preventDefault()
      onClearRef.current()
    }
    document.addEventListener('keydown', handleKeyDown)
    return () => document.removeEventListener('keydown', handleKeyDown)
  }, [escapeDisabled])

  return (
    <div
      role="region"
      aria-label="Bulk actions"
      className={cn(
        'card sticky top-2 z-20 flex flex-wrap items-center justify-between gap-3 px-4 py-2.5 border-accent/30 bg-surface-2/95 backdrop-blur-md shadow-lg',
        className,
      )}
    >
      <div className="flex flex-col gap-1 min-w-0">
        <div className="flex flex-wrap items-center gap-2.5">
          <label className="inline-flex items-center justify-center p-1.5 -m-1.5 shrink-0 cursor-pointer select-none">
            <input
              ref={masterRef}
              type="checkbox"
              aria-label={selectAllLabel}
              checked={allVisibleSelected}
              onChange={onToggleSelectAll}
              disabled={visibleCount === 0}
              className="sr-only peer"
            />
            <span
              aria-hidden="true"
              className={cn(
                'w-[18px] h-[18px] rounded-[5px] border flex items-center justify-center transition-all duration-150',
                'peer-focus-visible:ring-2 peer-focus-visible:ring-accent/60 peer-focus-visible:ring-offset-1 peer-focus-visible:ring-offset-[#070a12]',
                allVisibleSelected || isIndeterminate
                  ? 'border-accent bg-accent text-[#080a14] shadow-sm shadow-accent/30'
                  : 'border-border-strong/80 bg-surface-alt/80 hover:border-accent/70 hover:bg-accent/10',
                visibleCount === 0 && 'opacity-40 cursor-not-allowed',
              )}
            >
              {allVisibleSelected ? (
                <svg
                  viewBox="0 0 12 12"
                  className="w-3 h-3"
                  fill="none"
                  stroke="currentColor"
                  strokeWidth={2.5}
                  strokeLinecap="round"
                  strokeLinejoin="round"
                >
                  <path d="M2.5 6.2 5 8.7 9.5 3.5" />
                </svg>
              ) : isIndeterminate ? (
                <svg
                  viewBox="0 0 12 12"
                  className="w-3 h-3"
                  fill="none"
                  stroke="currentColor"
                  strokeWidth={2.5}
                  strokeLinecap="round"
                >
                  <path d="M2.5 6h7" />
                </svg>
              ) : null}
            </span>
          </label>
          <span className="inline-flex items-center rounded-full border border-accent/30 bg-accent/15 px-2.5 py-0.5 text-xs font-semibold text-accent tabular-nums">
            {selectedVisibleCount} selected
          </span>
          {visibleCount > 0 && (
            <button
              type="button"
              onClick={onToggleSelectAll}
              className="rounded-md px-1.5 py-1 text-xs text-text-secondary hover:bg-white/[.05] hover:text-text-primary transition-colors"
            >
              {allVisibleSelected ? 'Deselect visible' : `Select all visible (${visibleCount})`}
            </button>
          )}
        </div>
        {warnings && <div className="space-y-0.5 text-xs text-severity-medium">{warnings}</div>}
        {!escapeDisabled && (
          <span className="text-[10px] text-text-muted">Click cards to select · Esc to exit</span>
        )}
      </div>
      <div className="flex flex-wrap items-center gap-2">
        {actions}
        <button
          type="button"
          onClick={onClear}
          className="btn btn-ghost text-xs px-2.5 py-1"
        >
          Clear
        </button>
      </div>
    </div>
  )
}
