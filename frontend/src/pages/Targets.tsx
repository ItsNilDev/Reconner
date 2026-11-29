import { useCallback, useEffect, useRef, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { targets as targetsApi } from '../lib/api'
import { Button, Input, Modal, Spinner, EmptyState, Badge } from '../components/ui'
import { ProgramLogo } from '../components/ui/ProgramLogo'
import { ScanModal } from '../components/targets/ScanModal'
import { useUIStore } from '../store/ui'
import { useAuthStore } from '../store/auth'
import { timeAgo, timeUntil, cn } from '../lib/utils'
import { ws } from '../lib/websocket'
import { notifyNotificationsChanged } from '../lib/notifications'
import type { BulkResetTargetsResponse, Target } from '../types'

// One bulk reset request is bounded to 100 projects. Keep the UI guard in sync
// with the backend so the canonical visible selection is never submitted short
// or oversized.
const RESET_SELECT_LIMIT = 100

// A confirmation screen freezes the canonical visible selection when it opens.
// Background reloads and later checkbox changes can never rewrite what was
// confirmed or sent to the backend.
type ResetSnapshot = { ids: string[]; names: string[]; activeNames: string[] }

// filterKind remains for rendering legacy network projects. New v3 projects use
// the supported web pipeline; old network rows stay visible for review/export.
export default function Targets({ filterKind }: { filterKind?: 'web' | 'network' } = {}) {
  const navigate = useNavigate()
  const { addToast } = useUIStore()
  const { user } = useAuthStore()
  const [targets, setTargets] = useState<Target[]>([])
  const [loading, setLoading] = useState(true)
  const [search, setSearch] = useState('')
  const [priorityFilter, setPriorityFilter] = useState('')
  const [statusFilter, setStatusFilter] = useState('')
  const [createOpen, setCreateOpen] = useState(false)
  const [quickScanOpen, setQuickScanOpen] = useState(false)
  const [quickScanRaw, setQuickScanRaw] = useState('')
  const [quickScanName, setQuickScanName] = useState('')
  const [quickScanBusy, setQuickScanBusy] = useState(false)
  const [scanTarget, setScanTarget] = useState<Target | null>(null)
  const [deleteTarget, setDeleteTarget] = useState<Target | null>(null)
  const [deleting, setDeleting] = useState(false)
  const [form, setForm] = useState({ domain: '', name: '', description: '', tags: '', priority: 'medium', notes: '', exclude: '', scanUserAgent: '', scanHeaders: '' })
  const [editTarget, setEditTarget] = useState<Target | null>(null)
  const [sortBy, setSortBy] = useState('findings')
  const [submitting, setSubmitting] = useState(false)
  const fileRef = useRef<HTMLInputElement>(null)
  const loadSeq = useRef(0)
  // Multi-select state for bulk actions (checkbox per card + select-all).
  const [selected, setSelected] = useState<Set<string>>(new Set())
  const [selectMode, setSelectMode] = useState(false)
  const [bulkOpen, setBulkOpen] = useState(false)
  const [bulkDeleting, setBulkDeleting] = useState(false)
  // Coverage axis: 'all' | 'deep' | 'breadth'. Breadth projects run chained
  // watch rounds (passive discovery + HTTP probe) instead of the deep pipeline.
  const [coverageFilter, setCoverageFilter] = useState<'all' | 'deep' | 'breadth'>('all')
  const [coverageOpen, setCoverageOpen] = useState(false)
  const [coverageChoice, setCoverageChoice] = useState<'deep' | 'breadth'>('breadth')
  const [coverageBusy, setCoverageBusy] = useState(false)
  const [resetOpen, setResetOpen] = useState(false)
  const [resetBusy, setResetBusy] = useState(false)
  const [resetRefresh, setResetRefresh] = useState(false)
  const [resetResults, setResetResults] = useState<BulkResetTargetsResponse | null>(null)
  const [resetSnapshot, setResetSnapshot] = useState<ResetSnapshot | null>(null)
  const selectButtonRef = useRef<HTMLButtonElement>(null)
  const resultsHeadingRef = useRef<HTMLHeadingElement>(null)

  // The single page-wide selection reset. Every control that drops the whole
  // selection goes through this so mode and the selected set cannot diverge.
  const clearSelection = useCallback(() => {
    setSelected(new Set())
    setSelectMode(false)
  }, [])
  // The banner button disappears together with the selection. Give keyboard
  // users a stable place to land instead of dropping focus to <body>.
  const clearSelectionFromBanner = () => {
    clearSelection()
    if (typeof requestAnimationFrame === 'function') {
      requestAnimationFrame(() => selectButtonRef.current?.focus())
    } else {
      selectButtonRef.current?.focus()
    }
  }
  useEffect(() => {
    if (resetResults && resultsHeadingRef.current) resultsHeadingRef.current.focus()
  }, [resetResults])
  // `load` runs from effects, where the state closure may be stale.
  const selectedRef = useRef(selected)
  selectedRef.current = selected

  const load = async (q = search, background = false) => {
    const seq = ++loadSeq.current
    if (!background) setLoading(true)
    try {
      const p: Record<string, string> = {}
      if (q) p.search = q
      if (priorityFilter) p.priority = priorityFilter
      if (statusFilter) p.status = statusFilter
      const list = await targetsApi.list(p) || []
      if (seq !== loadSeq.current) return
      setTargets(list)
      // Drop the whole selection when a reload/filter makes a selected id
      // disappear. Hidden-but-existing ids stay selected (and are reported in
      // the bulk banner) because only the visible set may be reset.
      if ([...selectedRef.current].some(id => !list.some(t => t.id === id))) clearSelection()
    } catch (e) {
      if (seq === loadSeq.current) addToast('error', e instanceof Error ? e.message : 'Could not load projects')
    } finally {
      if (seq === loadSeq.current) setLoading(false)
    }
  }

  useEffect(() => { clearSelection() }, [clearSelection])

  // A target matches the Web view when it carries any web scope (kind 'web' or
  // 'mixed'), the Network view when it carries any network scope ('network' or
  // 'mixed'). Older rows may have no kind set — treat those as web so they never
  // vanish from the default landing view. Undefined filterKind = combined view.
  const matchesKind = (t: Target) => {
    if (!filterKind) return true
    const k = t.kind || 'web'
    return filterKind === 'web' ? (k === 'web' || k === 'mixed') : (k === 'network' || k === 'mixed')
  }
  const kindTargets = targets.filter(matchesKind)
  // Coverage is the second filter axis. 'breadth' = watch_only projects.
  const coverageTargets = kindTargets.filter(t =>
    coverageFilter === 'all' ? true : coverageFilter === 'breadth' ? !!t.watch_only : !t.watch_only)
  const breadthCount = kindTargets.filter(t => t.watch_only).length
  const deepCount = kindTargets.length - breadthCount
  // A selected project can be refused a breadth flip when it carries network assets.
  const networkKindTargets = coverageTargets.filter(t => {
    if (!selected.has(t.id)) return false
    const k = t.kind || 'web'
    return k === 'network' || k === 'mixed'
  })

  const toggleSelect = (id: string) => setSelected(prev => {
    const next = new Set(prev)
    if (next.has(id)) next.delete(id); else next.add(id)
    return next
  })
  // Clicking the only selected card unpicks it and leaves picking mode; any
  // other card click only changes the selection.
  const toggleSelectFromCard = (id: string) => {
    if (selected.size === 1 && selected.has(id)) clearSelection()
    else toggleSelect(id)
  }
  const allSelected = coverageTargets.length > 0 && coverageTargets.every(t => selected.has(t.id))
  const toggleSelectAll = () => setSelected(allSelected ? new Set() : new Set(coverageTargets.map(t => t.id)))
  // A bulk action may only touch projects still visible under the coverage
  // filter. A hidden selection must never be submitted (B12).
  const selectedVisibleIDs = coverageTargets.filter(t => selected.has(t.id)).map(t => t.id)
  const selectedVisibleNames = coverageTargets.filter(t => selected.has(t.id)).map(t => t.name || t.domain)
  const hiddenSelectedCount = selected.size - selectedVisibleIDs.length
  // The canonical set is frozen here; everything below (display, guard and
  // POST body) reads the snapshot, never the live selection.
  const resetIds = resetSnapshot?.ids ?? []

  const openReset = () => {
    const visible = coverageTargets.filter(t => selected.has(t.id))
    setResetSnapshot({
      ids: visible.map(t => t.id),
      names: visible.map(t => t.name || t.domain),
      // has_active_task also covers queued/watch tasks on an idle-looking row.
      // Older responses omit it, so scan_status remains the fallback.
      activeNames: visible
        .filter(t => t.scan_status === 'running' || t.scan_status === 'paused' || !!t.has_active_task)
        .map(t => t.name || t.domain),
    })
    setResetResults(null)
    // Forced upstream refresh is admin-only and defaults off above 20 projects.
    setResetRefresh(user?.role === 'admin' && visible.length <= 20)
    setResetOpen(true)
  }

  const handleBulkReset = async () => {
    if (resetIds.length === 0 || resetIds.length > RESET_SELECT_LIMIT) return
    setResetBusy(true)
    try {
      const res = await targetsApi.bulkReset(
        resetIds,
        user?.role === 'admin' && resetRefresh,
      )
      setResetResults(res)
      addToast('success', `${res.reset} project${res.reset === 1 ? '' : 's'} reset${res.failed ? ` · ${res.failed} skipped or rejected` : ''}`)
      // The reset deletes this project's notifications; refresh the bell badge.
      notifyNotificationsChanged()
      void load(search, true)
    } catch (e) {
      addToast('error', e instanceof Error ? e.message : 'Bulk reset failed')
    } finally { setResetBusy(false) }
  }

  const handleBulkDelete = async () => {
    if (selectedVisibleIDs.length === 0) return
    setBulkDeleting(true)
    try {
      const res = await targetsApi.bulkDelete(selectedVisibleIDs)
      addToast('success', `Deleted ${res.deleted} target${res.deleted === 1 ? '' : 's'}${res.failed ? ` · ${res.failed} failed` : ''}`)
      setBulkOpen(false)
      clearSelection()
      load(search)
    } catch {
      addToast('error', 'Bulk delete failed')
    } finally { setBulkDeleting(false) }
  }

  // Set the coverage tier for every selected project. The API is the
  // enforcement point: a project with network assets is refused a breadth
  // flip, and the response reports the refusal per project.
  const applyBulkCoverage = async (toBreadth: boolean) => {
    if (selectedVisibleIDs.length === 0) return
    setCoverageBusy(true)
    try {
      const res = await targetsApi.bulkCoverage(selectedVisibleIDs, toBreadth)
      const applied = (res.results || []).filter(r => r.ok)
      const refused = (res.results || []).filter(r => !r.ok)
      if (applied.length > 0) {
        addToast('success', `${applied.length} project${applied.length === 1 ? '' : 's'} set to ${toBreadth ? 'breadth watch' : 'deep scan'}`)
      }
      if (refused.length > 0) {
        const first = refused[0]
        addToast('info', `${refused.length} refused: ${first.reason || 'not eligible'}${refused.length > 1 ? ` (+${refused.length - 1} more)` : ''}`)
      }
      setCoverageOpen(false)
      clearSelection()
      load(search)
    } catch (e) {
      addToast('error', e instanceof Error ? e.message : 'Could not change coverage')
    } finally { setCoverageBusy(false) }
  }

  useEffect(() => {
    const t = setTimeout(() => load(search), 300)
    return () => clearTimeout(t)
  }, [search, priorityFilter, statusFilter])

  // Keep counts and statuses fresh while scans or monitor passes run. Event
  // bursts are coalesced into one background request so the grid never flickers.
  useEffect(() => {
    let timer: ReturnType<typeof setTimeout> | null = null
    const refresh = () => {
      if (timer) clearTimeout(timer)
      timer = setTimeout(() => { void load(search, true) }, 250)
    }
    const offs = [
      'target_created', 'target_updated', 'target_deleted',
      'task_started', 'task_finished', 'task_cancelled', 'task_paused', 'task_resumed',
    ].map(event => ws.on(event, refresh))
    return () => {
      if (timer) clearTimeout(timer)
      offs.forEach(off => off())
    }
  }, [search, priorityFilter, statusFilter])

  const emptyForm = { domain: '', name: '', description: '', tags: '', priority: 'medium', notes: '', exclude: '', scanUserAgent: '', scanHeaders: '' }

  const openEdit = async (summary: Target) => {
    try {
      // Compliance headers may contain a private program token, so the list API
      // deliberately omits them. Fetch only the selected target's full record.
      const t = await targetsApi.get(summary.id)
      setForm({
        domain: t.domain, name: t.name || '', description: t.description || '',
        tags: (t.tags || []).join(', '), priority: t.priority || 'medium',
        notes: t.notes || '', exclude: t.exclude_scope || '',
        scanUserAgent: t.scan_user_agent || '',
        scanHeaders: Object.entries(t.scan_headers || {}).map(([k, v]) => `${k}: ${v}`).join('\n'),
      })
      setEditTarget(t)
    } catch (e) {
      addToast('error', e instanceof Error ? e.message : 'Could not load project settings')
    }
  }

  const handleSubmit = async () => {
    if (!form.domain.trim()) return
    const scanHeaders: Record<string, string> = {}
    for (const rawLine of form.scanHeaders.split('\n')) {
      const line = rawLine.trim()
      if (!line || line.startsWith('#')) continue
      const colon = line.indexOf(':')
      if (colon < 1 || !line.slice(colon + 1).trim()) {
        addToast('error', `Invalid header line: ${line}`)
        return
      }
      scanHeaders[line.slice(0, colon).trim()] = line.slice(colon + 1).trim()
    }
    setSubmitting(true)
    const basePayload = {
      name: form.name.trim(),
      description: form.description,
      tags: form.tags.split(',').map(t => t.trim()).filter(Boolean),
      priority: form.priority,
      notes: form.notes,
      scan_user_agent: form.scanUserAgent.trim(),
      scan_headers: scanHeaders,
    }
    try {
      if (editTarget) {
        const next = form.domain.trim()
        await targetsApi.update(editTarget.id, {
          ...basePayload,
          ...(next !== editTarget.domain ? { domain: next } : {}),
        })
        addToast('success', `${form.name.trim() || form.domain.trim()} updated`)
        setEditTarget(null)
      } else {
        await targetsApi.create({ ...basePayload, exclude_scope: form.exclude.trim(), domain: form.domain.trim() })
        const hostCount = form.domain.split(/[\s,;]+/).filter(Boolean).length
        const addedLabel = form.name.trim() || (hostCount > 1 ? `${hostCount} targets` : form.domain.trim())
        addToast('success', `${addedLabel} added`)
        setCreateOpen(false)
      }
      setForm(emptyForm)
      load(search)
    } catch (e: unknown) {
      addToast('error', e instanceof Error ? e.message : 'Failed')
    } finally { setSubmitting(false) }
  }

  const handleDelete = async () => {
    if (!deleteTarget) return
    setDeleting(true)
    try {
      await targetsApi.delete(deleteTarget.id)
      addToast('success', `${deleteTarget.domain} deleted`)
      setDeleteTarget(null)
      load(search)
    } catch {
      addToast('error', 'Failed to delete target')
    } finally { setDeleting(false) }
  }

  const handleImport = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0]
    if (!file) return
    try {
      const res = await targetsApi.importFile(file)
      const skipped = (res.invalid || 0) + (res.duplicates || 0)
      addToast(skipped ? 'info' : 'success', `Imported ${res.imported} of ${res.total}${skipped ? ` · ${res.invalid || 0} invalid · ${res.duplicates || 0} duplicate` : ''}`)
      load(search)
    } catch { addToast('error', 'Import failed') }
    if (fileRef.current) fileRef.current.value = ''
  }

  const submitQuickScan = async () => {
    if (!quickScanRaw.trim()) { addToast('error', 'Paste a raw HTTP request first'); return }
    setQuickScanBusy(true)
    try {
      const res = await targetsApi.quickScan(quickScanRaw, quickScanName.trim() || undefined)
      setQuickScanOpen(false); setQuickScanRaw(''); setQuickScanName('')
      if (res.modules_queued > 0) {
        addToast('success', `Project created · ${res.modules_queued} test${res.modules_queued === 1 ? '' : 's'} (${res.modules_detected.join(', ')}) running now`)
      } else {
        addToast('info', res.note || 'Project created, but no automated tests apply to this request')
      }
      navigate(`/targets/${res.target_id}`)
    } catch (e) { addToast('error', e instanceof Error ? e.message : 'Quick scan failed') }
    finally { setQuickScanBusy(false) }
  }

  const dot: Record<string, string> = {
    idle: 'bg-text-muted',
    pending: 'bg-series-3 animate-pulse',
    running: 'bg-accent animate-pulse',
    paused: 'bg-severity-medium',
    finished: 'bg-severity-low',
    failed: 'bg-severity-critical',
  }

  const prioRank: Record<string, number> = { critical: 4, high: 3, medium: 2, low: 1 }
  const sortedTargets = [...coverageTargets].sort((a, b) => {
    const byName = () => (a.name || a.domain).localeCompare(b.name || b.domain) || a.id.localeCompare(b.id)
    let result = 0
    switch (sortBy) {
      case 'findings':   result = (b.finding_count || 0) - (a.finding_count || 0); break
      case 'subdomains': result = (b.subdomain_count || 0) - (a.subdomain_count || 0); break
      case 'alive':      result = (b.alive_host_count || 0) - (a.alive_host_count || 0); break
      case 'name':       return byName()
      case 'priority':   result = (prioRank[b.priority] || 0) - (prioRank[a.priority] || 0); break
      case 'status':     result = (a.scan_status || '').localeCompare(b.scan_status || ''); break
      case 'last_scan':  result = (b.last_scan_at || '').localeCompare(a.last_scan_at || ''); break
      case 'last_watch': result = (b.watch_last_run || '').localeCompare(a.watch_last_run || ''); break
      case 'last_monitor': result = (b.monitor_last_run || '').localeCompare(a.monitor_last_run || ''); break
      case 'created':
      default:           result = (b.created_at || '').localeCompare(a.created_at || '')
    }
    return result || byName()
  })

  return (
    <div className="space-y-5">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
        <div>
          <p className="page-kicker">Scope control</p>
          <h1 className="mt-1 text-3xl font-semibold tracking-[-.04em]">
            {filterKind === 'web' ? 'Web Projects' : filterKind === 'network' ? 'Network Projects' : 'Projects'}
          </h1>
          <p className="page-lede mt-1">
            {kindTargets.length} project{kindTargets.length === 1 ? '' : 's'} · {deepCount} deep scan{deepCount === 1 ? '' : 's'} · {breadthCount} breadth watch{breadthCount === 1 ? '' : 'es'} · group domains, URLs, JavaScript files, IP-hosted web URLs, or a public bounty program
          </p>
        </div>
        <div className="flex gap-2 flex-wrap">
          {kindTargets.length > 0 && (
            <Button ref={selectButtonRef} size="sm" variant="ghost" onClick={() => {
              if (selectMode) clearSelection()
              else { setSelected(new Set()); setSelectMode(true) }
            }}>
              {selectMode ? 'Done' : 'Select'}
            </Button>
          )}
          <Button size="sm" variant="ghost" onClick={() => fileRef.current?.click()}>Import</Button>
          <Button size="sm" variant="ghost" onClick={() => setQuickScanOpen(true)}>Quick scan from request</Button>
          <Button size="sm" variant="primary" onClick={() => setCreateOpen(true)}>+ New Project</Button>
          <input ref={fileRef} type="file" accept=".txt,.csv" onChange={handleImport} className="hidden" />
        </div>
      </div>

      <div className="card flex items-center gap-3 flex-wrap p-3">
        <Input placeholder="Search…" value={search} onChange={e => setSearch(e.target.value)} className="sm:max-w-xs" />
        <select value={priorityFilter} onChange={e => setPriorityFilter(e.target.value)} aria-label="Filter by priority"
          className="bg-surface-alt border border-border rounded px-2 py-1.5 text-xs text-text-primary">
          <option value="" className="bg-surface-3">All priorities</option>
          {['critical', 'high', 'medium', 'low'].map(p => <option key={p} value={p} className="bg-surface-3 capitalize">{p}</option>)}
        </select>
        <select value={statusFilter} onChange={e => setStatusFilter(e.target.value)} aria-label="Filter by scan status"
          className="bg-surface-alt border border-border rounded px-2 py-1.5 text-xs text-text-primary">
          <option value="" className="bg-surface-3">All statuses</option>
          {['running', 'pending', 'paused', 'finished', 'failed', 'idle'].map(s => <option key={s} value={s} className="bg-surface-3 capitalize">{s}</option>)}
        </select>
        {/* Coverage axis: deep scans vs breadth watch rounds. */}
        <div className="flex items-center gap-1 rounded border border-border bg-surface-alt p-0.5" role="group" aria-label="Filter by coverage">
          {([['all', 'All'], ['deep', 'Deep scans'], ['breadth', 'Breadth watches']] as const).map(([value, label]) => (
            <button
              key={value}
              onClick={() => { setCoverageFilter(value); clearSelection() }}
              className={cn(
                'rounded px-2 py-1 text-xs transition-colors',
                coverageFilter === value ? 'bg-accent text-white' : 'text-text-muted hover:text-text-primary',
              )}
            >
              {label}
            </button>
          ))}
        </div>
        {(search || priorityFilter || statusFilter || coverageFilter !== 'all') && <button className="text-[11px] text-accent hover:text-accent-hover" onClick={() => { clearSelection(); setSearch(''); setPriorityFilter(''); setStatusFilter(''); setCoverageFilter('all') }}>Clear filters</button>}
        <label className="flex items-center gap-1.5 text-xs text-text-muted">
          Sort
          <select value={sortBy} onChange={e => setSortBy(e.target.value)}
            className="bg-surface-alt border border-border rounded px-2 py-1.5 text-xs text-text-primary">
            <option value="findings" className="bg-surface-3">Findings</option>
            <option value="subdomains" className="bg-surface-3">Subdomains</option>
            <option value="alive" className="bg-surface-3">Alive hosts</option>
            <option value="priority" className="bg-surface-3">Priority</option>
            <option value="name" className="bg-surface-3">Name (A–Z)</option>
            <option value="status" className="bg-surface-3">Scan status</option>
            <option value="last_scan" className="bg-surface-3">Last deep scan</option>
            <option value="last_watch" className="bg-surface-3">Last watch round</option>
            <option value="last_monitor" className="bg-surface-3">Last monitor check</option>
            <option value="created" className="bg-surface-3">Newest</option>
          </select>
        </label>
        {selectMode && (
          <div className="flex items-center gap-3 text-xs">
            <label className="flex items-center gap-1.5 p-1 cursor-pointer text-text-secondary select-none">
              <input type="checkbox" aria-label="Select all visible projects" checked={allSelected} onChange={toggleSelectAll}
                onClick={e => e.stopPropagation()} onKeyDown={e => e.stopPropagation()}
                className="accent-accent w-5 h-5" />
              Select all
            </label>
            <span className="text-text-muted">{selectedVisibleIDs.length} selected</span>
            {/* The coverage action is pointless in the Network view: a network
                project can never run watch rounds. */}
            {filterKind !== 'network' && (
              <Button size="sm" variant="ghost" disabled={selectedVisibleIDs.length === 0} onClick={() => setCoverageOpen(true)}>
                Set coverage
              </Button>
            )}
            <Button size="sm" variant="danger" disabled={selectedVisibleIDs.length === 0} onClick={() => setBulkOpen(true)}>
              Delete selected
            </Button>
          </div>
        )}
      </div>

      {selected.size > 0 && (
        <div className="card flex flex-wrap items-center justify-between gap-3 px-4 py-3">
          <div>
            <p className="text-xs text-text-secondary">
              <span className="font-semibold text-text-primary">{selectedVisibleIDs.length}</span> project{selectedVisibleIDs.length === 1 ? '' : 's'} selected
            </p>
            {selectedVisibleIDs.length > RESET_SELECT_LIMIT && (
              <p className="mt-1 text-xs text-severity-medium">
                Reset allows at most {RESET_SELECT_LIMIT} projects. Deselect {selectedVisibleIDs.length - RESET_SELECT_LIMIT} to continue.
              </p>
            )}
            {hiddenSelectedCount > 0 && (
              <p className="mt-1 text-xs text-severity-medium">
                {hiddenSelectedCount} selected project{hiddenSelectedCount === 1 ? '' : 's'} hidden by the coverage/filter are not included in Reset. Use Clear selection to drop them.
              </p>
            )}
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <Button size="sm" variant="ghost" onClick={toggleSelectAll}>
              {allSelected ? 'Deselect visible' : 'Select visible'}
            </Button>
            <Button size="sm" variant="secondary" onClick={clearSelectionFromBanner}>Clear selection</Button>
            {/* A network project can never run watch rounds, so coverage is
                meaningless in the Network view. */}
            {filterKind !== 'network' && (
              <Button size="sm" variant="secondary" disabled={selectedVisibleIDs.length === 0} onClick={() => setCoverageOpen(true)}>
                Set coverage
              </Button>
            )}
            <Button size="sm" variant="secondary" disabled={selectedVisibleIDs.length === 0 || selectedVisibleIDs.length > RESET_SELECT_LIMIT} onClick={openReset}>
              Reset projects
            </Button>
            <Button size="sm" variant="danger" disabled={selectedVisibleIDs.length === 0} onClick={() => setBulkOpen(true)}>
              Delete selected
            </Button>
          </div>
        </div>
      )}

      {loading
        ? <div className="flex items-center justify-center h-48"><Spinner /></div>
        : kindTargets.length === 0
          ? <div className="card mt-2 min-h-[340px] grid place-items-center"><EmptyState
              icon={<svg viewBox="0 0 24 24" className="h-6 w-6" fill="none" stroke="currentColor" strokeWidth="1.5"><circle cx="12" cy="12" r="8"/><circle cx="12" cy="12" r="3"/><path d="M12 2v3M22 12h-3M12 22v-3M2 12h3"/></svg>}
              title={filterKind === 'network' ? 'No legacy network projects' : 'Build your first attack surface'}
              description={filterKind === 'web' ? 'Add a domain to start discovery, crawling, JavaScript analysis and verification.' : 'Create a project from a domain, URL, JavaScript file, or a public bounty program.'}
              action={<Button variant="primary" onClick={() => setCreateOpen(true)}>+ Create first project</Button>}
            /></div>
          : coverageTargets.length === 0
            ? <div className="card mt-2 min-h-[200px] grid place-items-center"><EmptyState
                icon={<svg viewBox="0 0 24 24" className="h-6 w-6" fill="none" stroke="currentColor" strokeWidth="1.5"><circle cx="12" cy="12" r="8"/><path d="M12 8v4M12 16h.01"/></svg>}
                title="No projects in this view"
                description={`All ${kindTargets.length} project${kindTargets.length === 1 ? '' : 's'} are in the other coverage group. Switch the coverage filter to see them.`}
                action={<Button variant="ghost" onClick={() => setCoverageFilter('all')}>Show all</Button>}
              /></div>
          : (
            <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-3">
              {sortedTargets.map(t => (
                <div
                  key={t.id}
                  // Button semantics live on the card root only while the
                  // secondary controls are hidden. In normal mode the root is
                  // a plain container, so it never claims to be a button while
                  // it still holds the Scan/Edit/Delete controls.
                  {...(selectMode ? {
                    role: 'button',
                    tabIndex: 0,
                    'aria-pressed': selected.has(t.id),
                    'aria-label': `${t.name || t.domain} project card`,
                  } : {})}
                  className={cn('card-hover p-4 cursor-pointer', selectMode && selected.has(t.id) && 'ring-1 ring-accent')}
                  onClick={selectMode ? () => toggleSelectFromCard(t.id) : undefined}
                  onKeyDown={selectMode ? (e: React.KeyboardEvent<HTMLDivElement>) => {
                    // Inner controls own their keyboard events; only a key
                    // pressed on the card itself may toggle the selection.
                    if (e.target !== e.currentTarget) return
                    if (e.key === 'Enter' || e.key === ' ' || e.key === 'Spacebar') {
                      e.preventDefault()
                      toggleSelectFromCard(t.id)
                    }
                  } : undefined}
                >
                  <div className="flex items-start justify-between gap-2 mb-3">
                    <div className="flex items-start gap-3 min-w-0 flex-1">
                      {/* Always rendered: the first checkbox click is also the
                          entry point into whole-card selection mode. */}
                      <label
                        className="flex items-center p-1 shrink-0 cursor-pointer select-none"
                        onClick={e => e.stopPropagation()}
                        onKeyDown={e => e.stopPropagation()}
                      >
                        <input
                          type="checkbox"
                          aria-label={`Select ${t.name || t.domain}`}
                          checked={selected.has(t.id)}
                          onChange={() => { toggleSelect(t.id); if (!selectMode) setSelectMode(true) }}
                          onClick={e => e.stopPropagation()}
                          onKeyDown={e => e.stopPropagation()}
                          className="accent-accent w-5 h-5"
                        />
                      </label>
                      <ProgramLogo src={t.program_logo_url} name={t.name || t.domain} size="md" />
                      <div className="min-w-0 flex-1">
                        <div className="flex items-center gap-1.5 min-w-0">
                          <span className={cn('w-2 h-2 rounded-full shrink-0', dot[t.scan_status] || 'bg-text-muted')} />
                          {/* The project name is the only in-card navigation
                              control; the card root never navigates in normal
                              mode. In picking mode it becomes plain text so a
                              click toggles the whole card instead. */}
                          {selectMode ? (
                            <span className="text-sm font-semibold truncate" title={t.domain}>{t.name || t.domain}</span>
                          ) : (
                            <button
                              type="button"
                              onClick={e => { e.stopPropagation(); navigate(`/targets/${t.id}`) }}
                              title={`Open ${t.name || t.domain}`}
                              className="text-sm font-semibold truncate text-left hover:text-accent focus:outline-none focus:underline"
                            >
                              {t.name || t.domain}
                            </button>
                          )}
                        </div>
                        <div className="flex flex-wrap items-center gap-1.5 mt-1">
                          {/* Coverage badge: the tier the project runs. */}
                          <span
                            className={cn(
                              'shrink-0 rounded px-1.5 py-0.5 text-[10px] font-medium',
                              t.watch_only ? 'bg-accent/15 text-accent' : 'bg-surface-alt text-text-muted',
                            )}
                            title={t.watch_only ? 'Breadth watch: passive discovery + HTTP probe, chained rounds' : 'Deep scan: the full pipeline'}
                          >
                            {t.watch_only ? 'Breadth' : 'Deep'}
                          </span>
                          {t.watch_only && t.watch_paused && (
                            <span className="shrink-0 rounded bg-severity-medium/15 px-1.5 py-0.5 text-[10px] font-medium text-severity-medium" title="Watching is paused">
                              Paused
                            </span>
                          )}
                          {t.watch_only && t.watch_paused && (t.watch_fail_count || 0) > 0 && (
                            <span className="shrink-0 rounded bg-severity-critical/15 px-1.5 py-0.5 text-[10px] font-medium text-severity-critical"
                              title={`Auto-paused after ${t.watch_fail_count} failed round(s)`}>
                              {t.watch_fail_count} failed
                            </span>
                          )}
                        </div>
                      </div>
                    </div>
                    {!selectMode && (
                    <div className="flex items-center gap-1 shrink-0"
                      onClick={e => e.stopPropagation()}
                      onKeyDown={e => e.stopPropagation()}>
                      <Button
                        size="sm"
                        variant="primary"
                        onClick={e => { e.stopPropagation(); setScanTarget(t) }}
                      >
                        Scan
                      </Button>
                      <button
                        onClick={e => { e.stopPropagation(); openEdit(t) }}
                        className="p-1.5 rounded text-text-muted hover:text-accent hover:bg-accent/10 transition-colors"
                        title="Edit target"
                      >
                        <svg className="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                          <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M11 5H6a2 2 0 00-2 2v11a2 2 0 002 2h11a2 2 0 002-2v-5m-1.414-9.414a2 2 0 112.828 2.828L11.828 15H9v-2.828l8.586-8.586z" />
                        </svg>
                      </button>
                      <button
                        onClick={e => { e.stopPropagation(); setDeleteTarget(t) }}
                        className="p-1.5 rounded text-text-muted hover:text-severity-critical hover:bg-severity-critical/10 transition-colors"
                        title="Delete target"
                      >
                        <svg className="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                          <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M19 7l-.867 12.142A2 2 0 0116.138 21H7.862a2 2 0 01-1.995-1.858L5 7m5 4v6m4-6v6m1-10V4a1 1 0 00-1-1h-4a1 1 0 00-1 1v3M4 7h16" />
                        </svg>
                      </button>
                    </div>
                    )}
                  </div>

                  <div className="grid grid-cols-3 gap-2 mb-3 text-center">
                    <div>
                      <p className="text-lg font-semibold text-severity-low">{t.subdomain_count}</p>
                      <p className="text-xs text-text-muted">Subdomains</p>
                    </div>
                    <div>
                      <p className="text-lg font-semibold">{t.alive_host_count}</p>
                      <p className="text-xs text-text-muted">Alive</p>
                    </div>
                    <div>
                      <p className={cn('text-lg font-semibold', t.finding_count > 0 ? 'text-severity-high' : '')}>{t.finding_count}</p>
                      <p className="text-xs text-text-muted">All findings</p>
                    </div>
                  </div>

                  {t.tags.length > 0 && (
                    <div className="flex flex-wrap gap-1 mb-2">
                      {t.tags.map(tag => <Badge key={tag}>{tag}</Badge>)}
                    </div>
                  )}

                  <div className="flex justify-between gap-2 text-xs text-text-muted">
                    <span className="capitalize shrink-0">{t.scan_status}</span>
                    {t.watch_only ? (
                      <span className="truncate text-right">
                        Watch: {t.watch_last_run ? timeAgo(t.watch_last_run) : 'never'} · Next: {t.watch_paused ? 'paused' : t.watch_next_run ? timeUntil(t.watch_next_run) : 'not scheduled'}
                      </span>
                    ) : (
                      <span>Deep: {t.last_scan_at ? timeAgo(t.last_scan_at) : 'never'}</span>
                    )}
                  </div>
                  {t.watch_only && t.last_scan_at && (
                    <div className="flex justify-end text-xs text-text-muted">
                      <span>Deep: {timeAgo(t.last_scan_at)}</span>
                    </div>
                  )}
                  {t.monitor_last_run && (
                    <div className="flex justify-between text-xs text-text-muted">
                      <span>Monitor</span>
                      <span>{timeAgo(t.monitor_last_run)}</span>
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}

      {/* Quick scan from a raw request */}
      <Modal open={quickScanOpen} onClose={() => { if (!quickScanBusy) setQuickScanOpen(false) }} title="Quick scan from raw request" width="md">
        <div className="space-y-3">
          <p className="text-xs text-text-muted">Paste one raw HTTP request (from Burp, browser devtools, or curl -v). Reconner creates a project scoped to this exact request, automatically identifies which vulnerability classes apply (XSS, SQLi, NoSQLi, SSRF, LFI, SSTI, IDOR, open redirect, CORS, file upload), and runs every applicable check immediately — no manual step-through.</p>
          <Input label="Project name (optional)" placeholder="defaults to the method + path"
            value={quickScanName} onChange={e => setQuickScanName(e.target.value)} disabled={quickScanBusy} />
          <div>
            <label className="label" htmlFor="quick-scan-raw">Raw HTTP request *</label>
            <textarea id="quick-scan-raw" className="input resize-none font-mono text-xs" dir="ltr" rows={12} spellCheck={false}
              placeholder={'GET /api/user?id=1 HTTP/1.1\nHost: app.example.com\nCookie: session=…\n\n'}
              value={quickScanRaw} onChange={e => setQuickScanRaw(e.target.value)} disabled={quickScanBusy} />
          </div>
          <div className="rounded-lg border border-severity-medium/30 bg-severity-medium/5 p-3 text-[11px]">Only paste requests you are authorized to test. This immediately sends bounded active probes to the request's own host — the same active testing Guided Analyze performs after an explicit "run" confirmation.</div>
          <div className="flex justify-end gap-2">
            <Button variant="ghost" disabled={quickScanBusy} onClick={() => setQuickScanOpen(false)}>Cancel</Button>
            <Button variant="primary" loading={quickScanBusy} disabled={quickScanBusy || !quickScanRaw.trim()} onClick={submitQuickScan}>Create project & run all applicable tests →</Button>
          </div>
        </div>
      </Modal>

      {/* Create / Edit Modal */}
      <Modal open={createOpen || !!editTarget} onClose={() => { setCreateOpen(false); setEditTarget(null); setForm(emptyForm) }}
        title={editTarget ? 'Edit Project' : 'Create Project'} width="md">
        <div className="space-y-3">
          {!editTarget && <button type="button" onClick={() => { setCreateOpen(false); navigate('/bounty-programs') }} className="w-full rounded-lg border border-accent/20 bg-accent/[.06] px-3 py-2 text-left text-xs text-accent hover:bg-accent/[.1]">Or choose a HackerOne / Bugcrowd program and import its current scope →</button>}
          <Input label="Project name" placeholder="friendly label for this project (optional)"
            value={form.name} onChange={e => setForm({ ...form, name: e.target.value })} />
          <div>
            <label className="label" htmlFor="project-assets">Initial assets *</label>
            <textarea id="project-assets" className="input resize-none font-mono text-xs" rows={5}
							placeholder={"One asset per line — domains, URLs/pages, JS files, IP, CIDR, or IP range:\nexample.com\nhttps://app.example.com/account\n192.168.1.10\n192.168.1.0/24\n192.168.1.1-192.168.1.10"}
              value={form.domain} onChange={e => setForm({ ...form, domain: e.target.value })} />
            <p className="text-[10px] text-text-muted mt-1">
							Reconner creates individually manageable web and network assets. A full URL stays a page seed; network assets accept a single IP, CIDR, or inclusive range such as <span className="font-mono">192.168.1.1-192.168.1.10</span>. Network modules appear only after choosing Network Scan.
            </p>
          </div>
          {!editTarget ? (
            <div>
              <label className="label" htmlFor="project-exclude">Exclude (out of scope) — optional</label>
              <textarea id="project-exclude" className="input resize-none font-mono text-xs" rows={2}
                placeholder={"never scan these: dev.example.com, *.staging.example.com, 10.0.0.0/24, https://admin.example.com/"}
                value={form.exclude} onChange={e => setForm({ ...form, exclude: e.target.value })} />
              <p className="text-[10px] text-text-muted mt-1">
                Excluded hosts/IPs/CIDRs/URLs are dropped before probing — nothing excluded is ever scanned or reported. Supports
                <span className="font-mono"> *.wildcards</span> and CIDRs.
              </p>
            </div>
          ) : (
            <div className="rounded-lg border border-border bg-surface-alt/40 p-2.5 text-[11px] text-text-muted">
              Out-of-scope rules are managed in the project's <span className="font-medium text-text-secondary">Out-of-scope</span> card for concurrent-safe rule edits.
            </div>
          )}
          {editTarget?.managed_exclusions && editTarget.managed_exclusions.length > 0 && (
            <div className="rounded-lg border border-border bg-surface-alt/40 p-2.5">
              <p className="text-[11px] font-medium text-text-secondary">Program deny rules (managed by sync)</p>
              <div className="mt-1.5 flex flex-wrap gap-1.5">
                {editTarget.managed_exclusions.map((rule, idx) => (
                  <span
                    key={`${rule.program_id}:${rule.pattern}:${idx}`}
                    className="rounded border border-border bg-surface-3/60 px-2 py-0.5 font-mono text-[11px] text-text-muted"
                  >
                    {rule.pattern}
                  </span>
                ))}
              </div>
            </div>
          )}
          <div className="rounded-lg border border-border bg-surface-alt/40 p-3 space-y-3">
            <div>
              <p className="text-xs font-semibold">Bug-bounty request identity</p>
              <p className="mt-0.5 text-[10px] text-text-muted">Applied only to this project's approved hosts, including monitoring and supported external tools.</p>
            </div>
            <Input label="User-Agent override" placeholder="Mozilla/5.0 … researcher-id / ywh-public"
              value={form.scanUserAgent} onChange={e => setForm({ ...form, scanUserAgent: e.target.value })} />
            <div>
              <label className="label" htmlFor="project-headers">Custom HTTP headers — one per line</label>
              <textarea id="project-headers" className="input resize-none font-mono text-xs" rows={3}
                placeholder={"X-Bug-Bounty: researcher@example.com\nbb-client: BookBeatApp\nbb-device: api ywh"}
                value={form.scanHeaders} onChange={e => setForm({ ...form, scanHeaders: e.target.value })} />
            </div>
          </div>
          <Input label="Description" value={form.description} onChange={e => setForm({ ...form, description: e.target.value })} />
          <Input label="Tags (comma separated)" placeholder="bug-bounty, prod" value={form.tags} onChange={e => setForm({ ...form, tags: e.target.value })} />
          <div>
            <label className="label" htmlFor="project-priority">Priority</label>
            <select id="project-priority" className="input" value={form.priority} onChange={e => setForm({ ...form, priority: e.target.value })}>
              {['low', 'medium', 'high', 'critical'].map(p => (
                <option key={p} value={p} className="bg-surface-3 capitalize">{p}</option>
              ))}
            </select>
          </div>
          <div>
            <label className="label" htmlFor="project-notes">Notes</label>
            <textarea id="project-notes" className="input resize-none" rows={2} value={form.notes} onChange={e => setForm({ ...form, notes: e.target.value })} />
          </div>
          <div className="flex justify-end gap-2 pt-2 border-t border-border">
            <Button variant="ghost" onClick={() => { setCreateOpen(false); setEditTarget(null); setForm(emptyForm) }}>Cancel</Button>
            <Button variant="primary" loading={submitting} onClick={handleSubmit}>{editTarget ? 'Save changes' : 'Create'}</Button>
          </div>
        </div>
      </Modal>

      {/* Delete Confirm Modal */}
      <Modal open={!!deleteTarget} onClose={() => setDeleteTarget(null)} title="Delete Project" width="sm">
        <div className="space-y-4">
          <p className="text-sm text-text-secondary">
            Are you sure you want to delete <span className="font-semibold text-text-primary break-words" title={deleteTarget?.domain}>
              {deleteTarget?.name || (deleteTarget && deleteTarget.domain.length > 60 ? deleteTarget.domain.slice(0, 60) + '…' : deleteTarget?.domain)}
            </span>?
            This will permanently remove all subdomains, findings, and scan data.
          </p>
          <div className="flex justify-end gap-2 pt-2 border-t border-border">
            <Button variant="ghost" onClick={() => setDeleteTarget(null)}>Cancel</Button>
            <Button variant="danger" loading={deleting} onClick={handleDelete}>Delete</Button>
          </div>
        </div>
      </Modal>

      {/* Set Coverage Modal (bulk) */}
      <Modal open={coverageOpen} onClose={() => !coverageBusy && setCoverageOpen(false)} title="Set coverage" width="sm">
        <div className="space-y-4">
          <p className="text-sm text-text-secondary">
            Apply the scan tier to <span className="font-semibold text-text-primary">{selectedVisibleIDs.length}</span> selected
            project{selectedVisibleIDs.length === 1 ? '' : 's'}.
          </p>
          <div className="space-y-2">
            <label className="flex items-start gap-2 cursor-pointer">
              <input type="radio" name="coverage" checked={coverageChoice === 'breadth'} onChange={() => setCoverageChoice('breadth')} className="accent-accent mt-0.5" />
              <span>
                <span className="text-sm font-semibold">Breadth watch</span>
                <span className="block text-xs text-text-muted">Passive discovery + HTTP probe only, chained rounds, no brute force. New eligible scope lands automatically.</span>
              </span>
            </label>
            <label className="flex items-start gap-2 cursor-pointer">
              <input type="radio" name="coverage" checked={coverageChoice === 'deep'} onChange={() => setCoverageChoice('deep')} className="accent-accent mt-0.5" />
              <span>
                <span className="text-sm font-semibold">Deep scan</span>
                <span className="block text-xs text-text-muted">The full pipeline on the next scan. Landed hosts stay as scope.</span>
              </span>
            </label>
          </div>
          {coverageChoice === 'breadth' && networkKindTargets.length > 0 && (
            <div className="rounded-lg border border-severity-medium/30 bg-severity-medium/5 p-3 text-[11px] text-text-secondary">
              <p className="font-semibold text-severity-medium">
                {networkKindTargets.length} of these project{networkKindTargets.length === 1 ? '' : 's'} carry network assets and cannot run watch rounds
              </p>
              <ul className="mt-1 space-y-0.5">
                {networkKindTargets.map(t => (
                  <li key={t.id} className="truncate">
                    {t.name || t.domain} <span className="text-text-muted">({t.kind})</span>
                  </li>
                ))}
              </ul>
              <p className="mt-1 text-text-muted">They are skipped. Drop their network assets first if you want breadth coverage.</p>
            </div>
          )}
          <div className="flex justify-end gap-2 pt-2 border-t border-border">
            <Button variant="ghost" disabled={coverageBusy} onClick={() => setCoverageOpen(false)}>Cancel</Button>
            <Button variant="primary" loading={coverageBusy} onClick={() => applyBulkCoverage(coverageChoice === 'breadth')}>
              Apply to {selectedVisibleIDs.length}
            </Button>
          </div>
        </div>
      </Modal>

      {/* Bulk Delete Confirm Modal */}
      <Modal open={bulkOpen} onClose={() => setBulkOpen(false)} title="Delete Selected Projects" width="sm">
        <div className="space-y-4">
          <p className="text-sm text-text-secondary">
            Permanently delete <span className="font-semibold text-text-primary">{selectedVisibleIDs.length}</span> selected
            target{selectedVisibleIDs.length === 1 ? '' : 's'} and all of their subdomains,
            findings, and scan data?
            {selectedVisibleNames.length > 0 && (
              <span className="block mt-1 text-xs text-text-muted">{selectedVisibleNames.join(', ')}</span>
            )}
            This cannot be undone.
          </p>
          <div className="flex justify-end gap-2 pt-2 border-t border-border">
            <Button variant="ghost" onClick={() => setBulkOpen(false)}>Cancel</Button>
            <Button variant="danger" loading={bulkDeleting} onClick={handleBulkDelete}>Delete {selectedVisibleIDs.length}</Button>
          </div>
        </div>
      </Modal>

      {/* Reset: one confirmation screen for the whole canonical visible
          selection, then a per-target results view. */}
      <Modal
        open={resetOpen}
        onClose={() => { if (!resetBusy) { setResetOpen(false); setResetResults(null); setResetSnapshot(null) } }}
        title="Reset Selected Projects"
        width="lg"
      >
        {!resetResults ? (
          <div className="space-y-4">
            <p className="text-sm text-text-secondary">
              Clear program cache, delete scan &amp; change history, drop manual out-of-scope rules, and re-import initial scope.
            </p>
            {!resetSnapshot && (
              <p className="rounded-lg border border-border bg-surface-alt/40 p-3 text-[11px] text-text-secondary">
                The selection was cleared. Close this dialog and select projects again to reset more.
              </p>
            )}
            <div>
              <p className="text-xs font-semibold text-text-primary">
                Resetting {resetIds.length} project{resetIds.length === 1 ? '' : 's'}
              </p>
              <p className="mt-0.5 text-[11px] text-text-muted">This is exactly the set sent to the backend{hiddenSelectedCount > 0 ? ' — hidden selections are excluded' : ''}.</p>
              <div className="mt-2 max-h-[40dvh] overflow-y-auto rounded-lg border border-border divide-y divide-white/[.05]">
                {(resetSnapshot?.names ?? []).map((name, idx) => (
                  <div key={resetIds[idx]} className="px-3 py-2 text-[11px] text-text-secondary">{name}</div>
                ))}
                {resetIds.length === 0 && <p className="p-4 text-center text-xs text-text-muted">No visible projects are selected.</p>}
              </div>
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-[11px]">
              <div className="rounded-lg border border-border bg-surface-alt/40 p-3 space-y-1">
                <p className="font-semibold text-severity-medium">Cleared</p>
                <p className="text-text-secondary">Program cache; subdomains, alive hosts, HTTP services, JS/CSS, parameters, directories, findings, candidates and evidence; OOB / blind-XSS probes, screenshots, tasks &amp; logs; watch, monitor and change history; notifications; manual out-of-scope rules; per-target program history and reject memory; derived login-verification status.</p>
              </div>
              <div className="rounded-lg border border-border bg-surface-alt/40 p-3 space-y-1">
                <p className="font-semibold text-severity-low">Re-populated / kept</p>
                <p className="text-text-secondary">A fresh baseline of initial-import assets and the linked program&apos;s deny rules. Notes and project settings are preserved. Stored login profiles are kept, but their usage logs and derived verification status are cleared.</p>
              </div>
            </div>
            <div className="rounded-lg border border-border bg-surface-alt/40 p-3 text-[11px] text-text-secondary space-y-1">
              <p>Previously rejected upstream additions will reappear as new events — reject memory is intentionally cleared.</p>
              <p>Pending scans are cancelled and removed before the reset; they do not block it. Running or paused scans are rejected.</p>
            </div>
            {(resetSnapshot?.activeNames.length ?? 0) > 0 && (
              <div className="rounded-lg border border-severity-medium/30 bg-severity-medium/5 p-3 text-[11px] text-text-secondary">
                <p className="font-semibold text-severity-medium">Active scans must be stopped first</p>
                <p className="mt-0.5">These selected projects have a running or paused task and will be rejected unless stopped:</p>
                <ul className="mt-1 list-inside list-disc">{(resetSnapshot?.activeNames ?? []).map(name => <li key={name} className="truncate">{name}</li>)}</ul>
              </div>
            )}
            <div className="rounded-lg border border-accent/20 bg-accent/[.06] p-3 text-[11px] text-text-secondary">
              The first automatic scan/watch round after reset records results but stays silent — no in-app or Telegram notifications. Normal behavior resumes afterwards. Starting a scan manually first is a normal scan and ends the quiet period.
            </div>
            {user?.role === 'admin' && (
              <label className="flex items-start gap-2 cursor-pointer text-xs text-text-secondary">
                <input
                  type="checkbox"
                  aria-label="Refresh upstream bounty program cache before re-populating"
                  checked={resetRefresh}
                  onChange={e => setResetRefresh(e.target.checked)}
                  className="mt-0.5 accent-accent"
                />
                <span>
                  Refresh upstream bounty program cache before re-populating
                  <span className="mt-0.5 block text-[11px] text-text-muted">A forced global refresh can change the shared catalog and other projects. Those side effects are not rolled back if a target reset later fails.</span>
                </span>
              </label>
            )}
            {resetIds.length > 20 && (
              <p className="rounded-lg border border-border bg-surface-alt/40 p-3 text-[11px] text-text-secondary">
                Forced refresh is off by default for more than 20 projects to avoid many provider calls. {user?.role === 'admin' ? 'Admins can re-enable it above.' : 'Only an admin can enable it.'}
              </p>
            )}
          </div>
        ) : (
          <div className="space-y-2" aria-live="polite">
            <h3 ref={resultsHeadingRef} tabIndex={-1} aria-live="polite" className="text-sm font-semibold text-text-primary focus:outline-none">Reset results</h3>
            <div className="flex items-center gap-3 text-xs">
              <span className="text-severity-low">{resetResults.reset} reset</span>
              <span aria-hidden="true">·</span>
              <span className="text-text-muted">{resetResults.failed} skipped or rejected</span>
            </div>
            <div className="max-h-[40dvh] overflow-y-auto rounded-lg border border-border divide-y divide-white/[.05]">
              {resetResults.results.map(r => (
                <div key={r.id} className="flex items-center gap-2 px-3 py-2 text-[11px]">
                  <span className={cn('shrink-0', r.ok ? 'text-severity-low' : 'text-severity-medium')}>{r.ok ? '✓' : '—'}</span>
                  <span className="min-w-0 flex-1 truncate text-text-primary" title={r.name || r.id}>{r.name || r.id}</span>
                  <span className="max-w-[45%] truncate text-text-muted" title={r.message || r.reason}>
                    {r.ok
                      ? `${r.assets ?? 0} asset(s)${r.refreshed_programs ? ` · ${r.refreshed_programs} program(s) refreshed` : ''}`
                      : (r.message || r.reason || 'failed')}
                  </span>
                </div>
              ))}
            </div>
          </div>
        )}
        <div className="flex justify-end gap-2 pt-4">
          {resetResults ? (
            <>
              {/* Back clears the selection so a second click on Reset cannot
                  reset the same projects again by accident. */}
              <Button variant="secondary" disabled={resetBusy} onClick={() => {
                setResetResults(null)
                setResetSnapshot(null)
                clearSelection()
              }}>Back</Button>
              <Button onClick={() => { setResetOpen(false); setResetResults(null); setResetSnapshot(null); clearSelection() }}>Done</Button>
            </>
          ) : (
            <>
              <Button variant="ghost" disabled={resetBusy} onClick={() => setResetOpen(false)}>Cancel</Button>
              <Button
                loading={resetBusy}
                disabled={resetIds.length === 0 || resetIds.length > RESET_SELECT_LIMIT}
                onClick={handleBulkReset}
              >
                Reset {resetIds.length} project{resetIds.length === 1 ? '' : 's'}
              </Button>
            </>
          )}
        </div>
      </Modal>

      {scanTarget && (
        <ScanModal
          target={scanTarget}
          open={true}
          onClose={() => setScanTarget(null)}
          onStarted={() => load()}
        />
      )}
    </div>
  )
}
