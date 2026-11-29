import { useEffect, useMemo, useState } from 'react'
import { Badge, Button, SkeletonRows } from '../ui'
import { cn, timeAgo } from '../../lib/utils'
import { scopeChangedFields, scopeReviewLabel } from '../changes/changesModel'
import type { BountyScopeEvent, ProgramRevision, ProgramRevisionItem } from '../../types'

export interface ProgramHistoryProps {
  revisions: ProgramRevision[]
  events?: BountyScopeEvent[]
  programNames?: Record<string, string>
  totalCount?: number
  loading?: boolean
  watchOnly?: boolean
  eventBusy?: string | null
  onResolveEvent?: (event: BountyScopeEvent, decision: 'approve' | 'reject') => void
  emptyMessage?: string
  onLoadMore?: () => void
  loadingMore?: boolean
  hasMore?: boolean
}

function fmtDateTime(value: string): string {
  if (!value) return '—'
  const iso = value.includes('T') ? value : value.replace(' ', 'T') + 'Z'
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return value
  return d.toLocaleString([], {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  })
}

const PROVIDER_LABEL: Record<string, string> = {
  hackerone: 'HackerOne',
  bugcrowd: 'Bugcrowd',
  intigriti: 'Intigriti',
  yeswehack: 'YesWeHack',
}

const ITEM_STYLE: Record<
  ProgramRevisionItem['kind'],
  { symbol: string; row: string; symbolCls: string; label: string }
> = {
  added: {
    symbol: '+',
    row: 'border-severity-low/20 bg-severity-low/[.05]',
    symbolCls: 'text-severity-low',
    label: 'Added',
  },
  removed: {
    symbol: '-',
    row: 'border-severity-critical/20 bg-severity-critical/[.05]',
    symbolCls: 'text-severity-critical',
    label: 'Removed',
  },
  modified: {
    symbol: '~',
    row: 'border-severity-medium/20 bg-severity-medium/[.05]',
    symbolCls: 'text-severity-medium',
    label: 'Modified',
  },
}

function eventKey(programId: string, identifier: string): string {
  return `${programId}::${identifier.trim().toLowerCase()}`
}

function eventPriority(ev: BountyScopeEvent): number {
  if (ev.status === 'pending') return 0
  if (ev.status === 'approved') return 1
  if (ev.status === 'rejected') return 2
  return 3
}

function parseTimestampMs(value?: string | null): number {
  if (!value) return NaN
  const iso = value.includes('T') ? value : value.replace(' ', 'T') + 'Z'
  return new Date(iso).getTime()
}

function isCompatibleEventKind(
  itemKind: ProgramRevisionItem['kind'],
  eventType: BountyScopeEvent['event_type'],
): boolean {
  if (itemKind === eventType) return true
  return itemKind === 'modified' || eventType === 'modified'
}

function EventStatusBadge({ event }: { event: BountyScopeEvent }) {
  if (event.status === 'pending') return <Badge variant="medium">Pending</Badge>
  if (event.status === 'approved' && event.decision_source === 'auto') {
    return <Badge variant="low">Auto-approved</Badge>
  }
  if (event.status === 'approved') return <Badge variant="low">Approved</Badge>
  if (event.status === 'rejected') return <Badge variant="neutral">Dismissed</Badge>
  return <Badge variant="neutral">{scopeReviewLabel(event.status) || event.status}</Badge>
}

function EventActions({
  event,
  busy,
  onResolveEvent,
}: {
  event: BountyScopeEvent
  busy?: boolean
  onResolveEvent?: (event: BountyScopeEvent, decision: 'approve' | 'reject') => void
}) {
  if (!onResolveEvent) return null
  if (event.status === 'pending') {
    return (
      <div className="flex items-center gap-1.5 shrink-0">
        <Button size="sm" variant="ghost" disabled={busy} onClick={() => onResolveEvent(event, 'reject')}>
          Dismiss
        </Button>
        <Button size="sm" loading={busy} onClick={() => onResolveEvent(event, 'approve')}>
          Approve
        </Button>
      </div>
    )
  }
  if (event.status === 'rejected') {
    return (
      <div className="flex items-center gap-1.5 shrink-0">
        <Button size="sm" loading={busy} onClick={() => onResolveEvent(event, 'approve')}>
          Approve
        </Button>
      </div>
    )
  }
  return null
}

export function ProgramHistory({
  revisions,
  events = [],
  programNames,
  totalCount,
  loading = false,
  eventBusy = null,
  onResolveEvent,
  emptyMessage = 'No program scope revisions recorded yet.',
  onLoadMore,
  loadingMore = false,
  hasMore = false,
}: ProgramHistoryProps) {
  const [filterMode, setFilterMode] = useState<'all' | 'pending'>('all')

  // Ignore rule_added/rule_removed out-of-scope rules — those belong in Out-of-scope.
  const scopeEvents = useMemo(
    () => events.filter(e => e.event_type !== 'rule_added' && e.event_type !== 'rule_removed'),
    [events],
  )

  const pendingEvents = useMemo(
    () => scopeEvents.filter(e => e.status === 'pending'),
    [scopeEvents],
  )

  // Bind each revision item to the best unconsumed event with the same
  // (program_id, identifier) and matching/compatible kind closest in time to rev.recorded_at.
  const { itemEvents, unmatchedEvents } = useMemo(() => {
    const eventsByKey = new Map<string, BountyScopeEvent[]>()
    for (const ev of scopeEvents) {
      const k = eventKey(ev.program_id, ev.identifier)
      const list = eventsByKey.get(k)
      if (list) list.push(ev)
      else eventsByKey.set(k, [ev])
    }

    interface ItemCandidate {
      itemKey: string
      revIdx: number
      itemKind: ProgramRevisionItem['kind']
      revMs: number
    }
    const itemsByKey = new Map<string, ItemCandidate[]>()
    for (let revIdx = 0; revIdx < revisions.length; revIdx++) {
      const rev = revisions[revIdx]
      const revMs = parseTimestampMs(rev.recorded_at)
      const revItems = rev.items || []
      for (let idx = 0; idx < revItems.length; idx++) {
        const item = revItems[idx]
        const k = eventKey(rev.program_id, item.identifier)
        const entry: ItemCandidate = {
          itemKey: `${rev.id}:${idx}`,
          revIdx,
          itemKind: item.kind,
          revMs,
        }
        const list = itemsByKey.get(k)
        if (list) list.push(entry)
        else itemsByKey.set(k, [entry])
      }
    }

    const assigned = new Map<string, BountyScopeEvent>()
    const matchedIds = new Set<string>()

    for (const [k, itemList] of itemsByKey) {
      const candidates = eventsByKey.get(k)
      if (!candidates || candidates.length === 0) continue

      const pairs: {
        item: ItemCandidate
        ev: BountyScopeEvent
        kindMismatch: number
        timeDiff: number
      }[] = []

      for (const item of itemList) {
        for (const ev of candidates) {
          if (!isCompatibleEventKind(item.itemKind, ev.event_type)) continue
          const evMs = parseTimestampMs(ev.detected_at)
          const timeDiff =
            Number.isFinite(item.revMs) && Number.isFinite(evMs)
              ? Math.abs(evMs - item.revMs)
              : Number.MAX_SAFE_INTEGER
          pairs.push({
            item,
            ev,
            kindMismatch: item.itemKind === ev.event_type ? 0 : 1,
            timeDiff,
          })
        }
      }

      pairs.sort((a, b) => {
        if (a.kindMismatch !== b.kindMismatch) return a.kindMismatch - b.kindMismatch
        if (a.timeDiff !== b.timeDiff) return a.timeDiff - b.timeDiff
        const prio = eventPriority(a.ev) - eventPriority(b.ev)
        if (prio !== 0) return prio
        const det = (b.ev.detected_at || '').localeCompare(a.ev.detected_at || '')
        if (det !== 0) return det
        return a.item.revIdx - b.item.revIdx
      })

      for (const pair of pairs) {
        if (assigned.has(pair.item.itemKey) || matchedIds.has(pair.ev.id)) continue
        assigned.set(pair.item.itemKey, pair.ev)
        matchedIds.add(pair.ev.id)
      }
    }

    // Events without a matching revision are still real history (notably rows
    // created before revisions existed). Keep every status, not just pending.
    const unmatched = scopeEvents
      .filter(ev => !matchedIds.has(ev.id))
      .sort((a, b) => (b.detected_at || '').localeCompare(a.detected_at || ''))
    return { itemEvents: assigned, unmatchedEvents: unmatched }
  }, [revisions, scopeEvents])

  useEffect(() => {
    if (pendingEvents.length === 0 && filterMode === 'pending') setFilterMode('all')
  }, [pendingEvents.length, filterMode])

  const effectiveFilter = pendingEvents.length === 0 ? 'all' : filterMode

  const visibleRevisions = useMemo(() => {
    if (effectiveFilter !== 'pending') return revisions
    return revisions.filter(rev =>
      (rev.items || []).some((_, idx) => itemEvents.get(`${rev.id}:${idx}`)?.status === 'pending'),
    )
  }, [revisions, effectiveFilter, itemEvents])

  const visibleUnmatched = useMemo(
    () => (effectiveFilter === 'pending' ? unmatchedEvents.filter(e => e.status === 'pending') : unmatchedEvents),
    [effectiveFilter, unmatchedEvents],
  )

  if (loading) {
    return (
      <div className="py-2">
        <SkeletonRows rows={4} cols={3} />
      </div>
    )
  }

  if (revisions.length === 0 && unmatchedEvents.length === 0) {
    return <p className="text-xs text-text-muted py-3">{emptyMessage}</p>
  }

  return (
    <div className="space-y-3">
      {pendingEvents.length > 0 && (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-severity-medium/30 bg-severity-medium/[.07] px-3 py-2 text-xs">
          <div className="flex items-center gap-2">
            <Badge variant="medium">{pendingEvents.length} pending</Badge>
            <span className="text-text-secondary">
              Upstream scope {pendingEvents.length === 1 ? 'change awaits' : 'changes await'} review before scanning.
            </span>
          </div>
          <div className="flex items-center gap-1">
            <button
              type="button"
              onClick={() => setFilterMode('all')}
              className={cn(
                'rounded px-2 py-0.5 text-[11px] font-medium transition-colors',
                effectiveFilter === 'all'
                  ? 'bg-white/10 text-text-primary'
                  : 'text-text-muted hover:text-text-primary',
              )}
            >
              All ({totalCount ?? revisions.length})
            </button>
            <button
              type="button"
              onClick={() => setFilterMode('pending')}
              className={cn(
                'rounded px-2 py-0.5 text-[11px] font-medium transition-colors',
                effectiveFilter === 'pending'
                  ? 'bg-severity-medium/20 text-severity-medium'
                  : 'text-text-muted hover:text-text-primary',
              )}
            >
              Pending review ({pendingEvents.length})
            </button>
          </div>
        </div>
      )}

      {visibleRevisions.length === 0 && visibleUnmatched.length === 0 ? (
        <p className="text-xs text-text-muted py-3">No revisions match the current filter.</p>
      ) : (
        <>
          {visibleRevisions.length > 0 && (
            <div className="space-y-3">
              {visibleRevisions.map(rev => {
                const progName = programNames?.[rev.program_id] || rev.program_name || rev.program_id
                const providerLabel = rev.provider ? (PROVIDER_LABEL[rev.provider] || rev.provider) : ''
                const items = (rev.items || []).filter((_, idx) => {
                  if (effectiveFilter !== 'pending') return true
                  return itemEvents.get(`${rev.id}:${idx}`)?.status === 'pending'
                })
                const addedCount =
                  effectiveFilter === 'pending' ? items.filter(i => i.kind === 'added').length : rev.added_count
                const removedCount =
                  effectiveFilter === 'pending' ? items.filter(i => i.kind === 'removed').length : rev.removed_count
                const modifiedCount =
                  effectiveFilter === 'pending' ? items.filter(i => i.kind === 'modified').length : rev.modified_count
                const totalChanges = addedCount + removedCount + modifiedCount

                return (
                  <div key={rev.id} className="rounded-lg border border-border bg-white/[.02] overflow-hidden">
                    <div className="flex flex-wrap items-center justify-between gap-2 px-3 py-2 border-b border-white/[.06] bg-white/[.02]">
                      <div className="flex items-center gap-2 flex-wrap min-w-0">
                        <span className="text-xs font-medium text-text-primary" title={rev.recorded_at}>
                          {fmtDateTime(rev.recorded_at)}
                        </span>
                        {progName && (
                          <span className="rounded border border-border bg-surface-alt px-1.5 py-0.5 text-[10px] font-medium text-text-secondary">
                            {progName}
                          </span>
                        )}
                        {providerLabel && (
                          <span className="text-[10px] text-text-muted">{providerLabel}</span>
                        )}
                      </div>
                      <div className="flex items-center gap-1.5 flex-wrap">
                        {addedCount > 0 && (
                          <span className="rounded-full border border-severity-low/30 bg-severity-low/10 px-2 py-0.5 text-[10px] font-semibold text-severity-low tabular-nums">
                            +{addedCount} added
                          </span>
                        )}
                        {removedCount > 0 && (
                          <span className="rounded-full border border-severity-critical/30 bg-severity-critical/10 px-2 py-0.5 text-[10px] font-semibold text-severity-critical tabular-nums">
                            -{removedCount} removed
                          </span>
                        )}
                        {modifiedCount > 0 && (
                          <span className="rounded-full border border-severity-medium/30 bg-severity-medium/10 px-2 py-0.5 text-[10px] font-semibold text-severity-medium tabular-nums">
                            ~{modifiedCount} modified
                          </span>
                        )}
                        {totalChanges === 0 && (
                          <span className="rounded-full border border-border px-2 py-0.5 text-[10px] text-text-muted">
                            Baseline
                          </span>
                        )}
                      </div>
                    </div>

                {items.length > 0 ? (
                  <div className="divide-y divide-white/[.04] p-2 space-y-1.5">
                    {rev.items.map((item, idx) => {
                      const ev = itemEvents.get(`${rev.id}:${idx}`)
                      if (effectiveFilter === 'pending' && ev?.status !== 'pending') return null
                      const style = ITEM_STYLE[item.kind] || ITEM_STYLE.modified
                      return (
                        <div
                          key={`${rev.id}:${item.kind}:${item.identifier}:${idx}`}
                          className={cn('rounded-md border px-2.5 py-2 flex flex-col sm:flex-row sm:items-center justify-between gap-2', style.row)}
                        >
                          <div className="min-w-0 flex-1 space-y-1">
                            <div className="flex items-center gap-2 flex-wrap">
                              <span className={cn('font-mono text-xs font-bold w-3 text-center shrink-0', style.symbolCls)}>
                                {style.symbol}
                              </span>
                              <code className="text-[11px] font-mono text-text-primary break-all">
                                {item.identifier}
                              </code>
                              {item.asset_type && (
                                <span className="text-[9px] uppercase rounded bg-white/[.06] px-1.5 py-0.5 text-text-muted">
                                  {item.asset_type}
                                </span>
                              )}
                              {item.eligible_bounty && (
                                <span className="text-[9px] rounded bg-severity-low/10 px-1.5 py-0.5 text-severity-low">
                                  paid
                                </span>
                              )}
                              {!item.in_scope && item.kind !== 'removed' && (
                                <span className="text-[9px] rounded bg-severity-critical/10 px-1.5 py-0.5 text-severity-critical">
                                  out of scope
                                </span>
                              )}
                              {item.max_severity && (
                                <span className="text-[9px] uppercase rounded bg-white/[.05] px-1.5 py-0.5 text-text-muted">
                                  max: {item.max_severity}
                                </span>
                              )}
                              {ev && <EventStatusBadge event={ev} />}
                            </div>
                            {item.fields && item.fields.length > 0 && (
                              <div className="pl-5 space-y-0.5 text-[11px] text-text-muted">
                                {item.fields.map((f, fIdx) => (
                                  <div key={`${f.field}:${fIdx}`} className="flex flex-wrap items-baseline gap-1">
                                    <span className="font-semibold text-text-secondary">{f.field}:</span>
                                    <span className="text-severity-medium line-through">{f.before || '—'}</span>
                                    <span>→</span>
                                    <span className="text-severity-low">{f.after || '—'}</span>
                                  </div>
                                ))}
                              </div>
                            )}
                          </div>
                          {ev && (
                            <EventActions
                              event={ev}
                              busy={eventBusy === ev.id}
                              onResolveEvent={onResolveEvent}
                            />
                          )}
                        </div>
                      )
                    })}
                  </div>
                ) : (
                  <p className="px-3 py-2 text-[11px] text-text-muted">Initial scope baseline recorded.</p>
                )}
              </div>
                )
              })}
            </div>
          )}
          {visibleUnmatched.length > 0 && (
            <div className="rounded-lg border border-severity-medium/30 bg-white/[.02] divide-y divide-white/[.05]">
              {visibleUnmatched.map(ev => {
                const progLabel = programNames?.[ev.program_id] || ev.program_id
                const fields = scopeChangedFields(ev.old_json, ev.new_json)
                return (
                  <div key={ev.id} className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 px-3 py-2.5">
                    <div className="min-w-0 flex-1 space-y-1">
                      <div className="flex items-center gap-2 flex-wrap">
                        <Badge variant={ev.event_type === 'removed' ? 'critical' : ev.event_type === 'added' ? 'low' : 'medium'}>
                          {ev.event_type}
                        </Badge>
                        <code className="text-[11px] font-mono text-text-primary break-all">{ev.identifier}</code>
                        <EventStatusBadge event={ev} />
                      </div>
                      <p className="text-[10px] text-text-muted">
                        {progLabel ? `${progLabel} · ` : ''}Detected {timeAgo(ev.detected_at)}
                      </p>
                      {fields.length > 0 && (
                        <div className="space-y-0.5 text-[10px] text-text-muted">
                          {fields.map(f => (
                            <div key={f.field} className="flex flex-wrap items-baseline gap-1">
                              <span className="font-semibold">{f.field}:</span>
                              <span className="text-severity-medium line-through">{f.before}</span>
                              <span>→</span>
                              <span className="text-severity-low">{f.after}</span>
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
                    <EventActions event={ev} busy={eventBusy === ev.id} onResolveEvent={onResolveEvent} />
                  </div>
                )
              })}
            </div>
          )}
        </>
      )}
      {hasMore && onLoadMore && (
        <div className="flex justify-center pt-1">
          <Button size="sm" variant="ghost" loading={loadingMore} onClick={onLoadMore}>
            Load older revisions
          </Button>
        </div>
      )}
    </div>
  )
}
