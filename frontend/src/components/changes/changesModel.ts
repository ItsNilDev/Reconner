import { diffWordsWithSpace } from 'diff'
import type { ChangeCategory, ChangeEntry, NewHostEntry } from '../../types'

export type { NewHostEntry } from '../../types'

export type ChangeTabFilter = 'all' | 'hosts' | 'status' | 'title' | 'tech' | 'scope' | 'security_js'

export const CHANGE_TABS: { id: ChangeTabFilter; label: string; category?: string; title?: string }[] = [
  { id: 'all', label: 'All' },
  { id: 'hosts', label: 'New hosts', category: 'hosts', title: 'New subdomains & hosts (breadth + deep)' },
  { id: 'status', label: 'Status & Redirects', category: 'status', title: 'HTTP status code transitions and redirect destination changes' },
  { id: 'title', label: 'Titles', category: 'title', title: 'Page title changes across breadth, deep, and monitor scans' },
  { id: 'tech', label: 'Tech', category: 'tech', title: 'Server and technology stack changes' },
  { id: 'scope', label: 'Scope', category: 'scope', title: 'Program and watch scope changes' },
  { id: 'security_js', label: 'Scripts & Security', category: 'security,headers,scripts', title: 'JavaScript, stylesheet, and security header changes' },
]

// Exact mirror of changeCategoryExpr in internal/api/changes_handlers.go.
// Keep both lists in sync: the feed ships a `category` column computed there.
export const CATEGORY_BY_TYPE: Record<string, ChangeCategory> = {
  status_change: 'http',
  http_change: 'http',
  redirect_change: 'http',
  page_change: 'http',
  content_change: 'http',
  js_change: 'scripts',
  css_change: 'scripts',
  tech_change: 'tech',
  new_subdomain: 'assets',
  new_host: 'assets',
  scope_proposed: 'assets',
  scope_rule_added: 'assets',
  scope_rule_removed: 'assets',
  scope_re_eligible: 'assets',
  scope_added: 'assets',
  scope_landed: 'assets',
  scope_modified: 'assets',
  scope_removed: 'assets',
  scope_rejected: 'assets',
  out_of_scope: 'assets',
  watch_failed: 'alerts',
  watch_kind_conflict: 'alerts',
  monitor_failed: 'alerts',
  monitor_escalation_started: 'alerts',
  scan_auto_paused: 'alerts',
  bounty_scope_change: 'alerts',
}

export function categoryForChangeType(changeType: string): ChangeCategory {
  if (!changeType) return 'http'
  const exact = CATEGORY_BY_TYPE[changeType]
  if (exact) return exact
  if (changeType === 'js_change' || changeType.includes('script') || changeType.includes('stylesheet')) return 'scripts'
  if (changeType.includes('header')) return 'headers'
  if (changeType.startsWith('security')) return 'security'
  return 'http'
}

export function isNewHostChangeType(changeType: string | undefined): boolean {
  return changeType === 'new_subdomain' || changeType === 'new_host'
}

function urlMatchesHost(rawUrl: string | undefined, host: string): boolean {
  if (!rawUrl) return false
  const trimmed = rawUrl.trim()
  if (!/^https?:\/\//i.test(trimmed)) return false
  try {
    return new URL(trimmed).hostname.toLowerCase() === host.toLowerCase()
  } catch {
    return false
  }
}

function parseStatusNumber(value: unknown): number | undefined {
  return typeof value === 'number' && Number.isFinite(value) ? value : undefined
}

function parseNonEmptyString(value: unknown): string | undefined {
  if (typeof value !== 'string') return undefined
  const trimmed = value.trim()
  return trimmed ? trimmed : undefined
}

// extractHostEntriesFromMeta parses per-host rows from either the consolidated
// metadata.entries format or legacy metadata.members / metadata.hosts payloads.
export function extractHostEntriesFromMeta(
  metadata: Record<string, unknown> | undefined,
  fallbackSeverity = 'info',
  fallbackUrl?: string,
): { entries: NewHostEntry[]; total: number; truncated: boolean } {
  if (!metadata) return { entries: [], total: 0, truncated: false }
  const out: NewHostEntry[] = []
  const byKey = new Map<string, number>()

  const push = (candidate: NewHostEntry) => {
    const host = candidate.host.trim()
    if (!host) return
    const key = host.toLowerCase()
    const existingIdx = byKey.get(key)
    if (existingIdx !== undefined) {
      const prev = out[existingIdx]
      if ((!prev.status || prev.status <= 0) && candidate.status && candidate.status > 0) {
        out[existingIdx] = {
          ...prev,
          status: candidate.status,
          url: prev.url || candidate.url,
          title: prev.title || candidate.title,
          server: prev.server || candidate.server,
        }
      }
      return
    }
    byKey.set(key, out.length)
    out.push({ ...candidate, host })
  }

  const rowStatus = parseStatusNumber(metadata.status)
  const rowTitle = parseNonEmptyString(metadata.title)
  const rowServer = parseNonEmptyString(metadata.server)
  const rowSeverity = parseNonEmptyString(fallbackSeverity) || 'info'

  if (Array.isArray(metadata.entries)) {
    for (const raw of metadata.entries) {
      if (!raw || typeof raw !== 'object') continue
      const e = raw as Record<string, unknown>
      const host = parseNonEmptyString(e.host)
      if (!host) continue
      const entry: NewHostEntry = {
        host,
        severity: parseNonEmptyString(e.severity) || rowSeverity,
      }
      const url = parseNonEmptyString(e.url)
      if (url) entry.url = url
      const status = parseStatusNumber(e.status)
      if (status !== undefined) entry.status = status
      const title = parseNonEmptyString(e.title)
      if (title) entry.title = title
      const server = parseNonEmptyString(e.server)
      if (server) entry.server = server
      push(entry)
    }
  }

  if (out.length === 0 && Array.isArray(metadata.members)) {
    for (const raw of metadata.members) {
      if (!raw || typeof raw !== 'object') continue
      const m = raw as Record<string, unknown>
      const host = parseNonEmptyString(m.host)
      if (!host) continue
      const entry: NewHostEntry = {
        host,
        severity: parseNonEmptyString(m.severity) || rowSeverity,
      }
      const url = parseNonEmptyString(m.url) || (urlMatchesHost(fallbackUrl, host) ? fallbackUrl!.trim() : undefined)
      if (url) entry.url = url
      const status = parseStatusNumber(m.status) ?? rowStatus
      if (status !== undefined) entry.status = status
      const title = parseNonEmptyString(m.title) || rowTitle
      if (title) entry.title = title
      const server = parseNonEmptyString(m.server) || rowServer
      if (server) entry.server = server
      push(entry)
    }
  }

  if (out.length === 0 && Array.isArray(metadata.hosts)) {
    for (const raw of metadata.hosts) {
      const host = parseNonEmptyString(raw)
      if (!host) continue
      const entry: NewHostEntry = { host, severity: rowSeverity }
      if (urlMatchesHost(fallbackUrl, host)) entry.url = fallbackUrl!.trim()
      if (rowStatus !== undefined) entry.status = rowStatus
      if (rowTitle) entry.title = rowTitle
      if (rowServer) entry.server = rowServer
      push(entry)
    }
  }

  const metaTotal = typeof metadata.total === 'number' && Number.isFinite(metadata.total) ? metadata.total : 0
  const total = Math.max(out.length, metaTotal)
  const truncated = metadata.truncated === true || total > out.length
  return { entries: out, total, truncated }
}

// changeHosts returns the new-host names stored on a new_subdomain / new_host
// ChangeEntry. Returns null for any other change type, missing metadata, or a
// non-string hosts value so callers can keep the prior count-only rendering.
export function changeHosts(item: Pick<ChangeEntry, 'change_type' | 'metadata'>): string[] | null {
  if (!isNewHostChangeType(item.change_type)) return null
  const hosts = item.metadata?.hosts
  if (Array.isArray(hosts)) {
    const out = hosts.filter((h): h is string => typeof h === 'string' && h.length > 0)
    if (out.length > 0) return out
  }
  const entries = item.metadata?.entries
  if (Array.isArray(entries)) {
    const out = entries
      .map(e => (e && typeof e === 'object' ? parseNonEmptyString((e as Record<string, unknown>).host) : undefined))
      .filter((h): h is string => Boolean(h))
    if (out.length > 0) return out
  }
  return null
}

// changeHostEntries consolidates new-host entries across one or more ChangeEntry
// rows (supporting both new metadata.entries and legacy metadata.members/hosts),
// deduplicated by host name.
export function changeHostEntries(
  items: readonly (Pick<ChangeEntry, 'change_type' | 'metadata' | 'severity'> & { url?: string })[],
): NewHostEntry[] {
  const out: NewHostEntry[] = []
  const byKey = new Map<string, number>()
  for (const item of items) {
    if (!isNewHostChangeType(item.change_type)) continue
    const { entries } = extractHostEntriesFromMeta(item.metadata, item.severity, item.url)
    for (const entry of entries) {
      const key = entry.host.toLowerCase()
      const existingIdx = byKey.get(key)
      if (existingIdx !== undefined) {
        const prev = out[existingIdx]
        if ((!prev.status || prev.status <= 0) && entry.status && entry.status > 0) {
          out[existingIdx] = {
            ...prev,
            status: entry.status,
            url: prev.url || entry.url,
            title: prev.title || entry.title,
            server: prev.server || entry.server,
          }
        }
        continue
      }
      byKey.set(key, out.length)
      out.push(entry)
    }
  }
  return out
}

// summarizeNewHosts returns deduplicated entries plus the aggregate total and
// truncation flag across consolidated new-host items.
export function summarizeNewHosts(
  items: readonly (Pick<ChangeEntry, 'change_type' | 'metadata' | 'severity'> & { url?: string })[],
): { entries: NewHostEntry[]; total: number; truncated: boolean } {
  const entries = changeHostEntries(items)
  let extra = 0
  let truncated = false
  for (const item of items) {
    if (!isNewHostChangeType(item.change_type)) continue
    const parsed = extractHostEntriesFromMeta(item.metadata, item.severity, item.url)
    if (parsed.total > parsed.entries.length) {
      extra += parsed.total - parsed.entries.length
    }
    if (parsed.truncated) truncated = true
  }
  const total = entries.length + extra
  return { entries, total, truncated: truncated || total > entries.length }
}

export type ChangeBadgeVariant = 'critical' | 'high' | 'medium' | 'low' | 'info'

export const changeBadgeVariant = (c: { severity?: string; change_type?: string }): ChangeBadgeVariant => {
  const sev = (c.severity || '').toLowerCase()
  if (sev === 'critical' || sev === 'high' || sev === 'medium' || sev === 'low' || sev === 'info') {
    return sev as ChangeBadgeVariant
  }
  const ct = typeof c.change_type === 'string' ? c.change_type : ''
  return ct === 'js_change' ? 'medium'
    : ct.startsWith('security') || ct.includes('header') ? 'high'
      : ct === 'tech_change' ? 'low'
        : 'info'
}

export function parseFormattedStatusTitle(value: string): { code?: number; title?: string } | null {
  const match = /^status=(\d+)\s+title=(.*)$/s.exec(value || '')
  if (!match) return null
  const parsed = Number(match[1])
  const code = Number.isInteger(parsed) && parsed >= 100 && parsed <= 599 ? parsed : undefined
  return { code, title: match[2] }
}

export function parseStatusTransition(oldValue: string, newValue: string): { oldCode?: number; newCode?: number } {
  // Mirror changesStatusCodeExpr in changes_handlers.go: require a leading
  // "status=NNN " prefix (optionally after a YYYY-MM-DD date prefix) so raw
  // page titles containing "status=200 " cannot spoof a status transition.
  const pick = (value: string) => {
    const match = /^(?:\d{4}-\d{2}-\d{2}\s+)?status=([1-5]\d{2})\s/.exec(value || '')
    if (!match) return undefined
    const code = Number(match[1])
    return Number.isFinite(code) ? code : undefined
  }
  return { oldCode: pick(oldValue), newCode: pick(newValue) }
}

export interface InlineDiffPiece {
  kind: 'same' | 'added' | 'removed'
  text: string
}

export function inlineDiffPieces(oldValue: string, newValue: string): InlineDiffPiece[] {
  return diffWordsWithSpace(oldValue || '', newValue || '').map(part => ({
    kind: part.added ? 'added' : part.removed ? 'removed' : 'same',
    text: part.value,
  }))
}

// Scope events carry JSON snapshots in old_value/new_value. The feed also
// ships legacy scope_landed bell rows. A dedicated renderer reads these fields
// once, so neither the card nor the Details drawer prints serialized JSON.
const SCOPE_EVENT_TYPES = new Set([
  'scope_added', 'scope_landed', 'scope_proposed', 'scope_modified', 'scope_removed',
  'scope_rule_added', 'scope_rule_removed', 'scope_rejected',
  'scope_re_eligible', 'out_of_scope',
])

export function isScopeEvent(row: { change_type?: string }): boolean {
  return !!row.change_type && SCOPE_EVENT_TYPES.has(row.change_type)
}

type ScopeSnapshot = Record<string, unknown>

// parseScopeSnapshot accepts any JSON object. Malformed or non-object input
// returns null, so callers fall back to the event label and asset identifier.
export function parseScopeSnapshot(raw: string | undefined | null): ScopeSnapshot | null {
  if (typeof raw !== 'string' || !raw.trim()) return null
  try {
    const parsed: unknown = JSON.parse(raw)
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      return parsed as ScopeSnapshot
    }
  } catch {
    // Fall through to the label/identifier fallback.
  }
  return null
}

const SCOPE_FIELD_LABELS: Record<string, string> = {
  identifier: 'Host',
  asset_type: 'Asset type',
  category: 'Category',
  in_scope: 'In scope',
  eligible_submission: 'Eligible submission',
  eligible_bounty: 'Eligible bounty',
  max_severity: 'Max severity',
  instruction: 'Instruction',
  active: 'Active',
  is_wildcard: 'Wildcard',
  program_id: 'Program',
  status: 'Status',
}

const SCOPE_VERBS: Record<string, string> = {
  scope_added: 'Added to program scope.',
  scope_landed: 'Host landed.',
  scope_proposed: 'Scope proposed.',
  scope_modified: 'Scope modified.',
  scope_removed: 'Scope removed.',
  scope_rejected: 'Proposal rejected.',
  scope_re_eligible: 'Host re-eligible.',
  scope_rule_added: 'Rule added.',
  scope_rule_removed: 'Rule withdrawn.',
  out_of_scope: 'Removed from eligible scope.',
}

function scopeDisplayValue(value: unknown): string {
  if (value === null || value === undefined || value === '') return '—'
  if (typeof value === 'boolean') return value ? 'yes' : 'no'
  if (typeof value === 'object') {
    try {
      return JSON.stringify(value)
    } catch {
      return String(value)
    }
  }
  return String(value)
}

export interface ScopeChangedField {
  field: string
  before: string
  after: string
}

// scopeChangedFields compares only parsed snapshots. It never returns the raw
// JSON text, so the renderer cannot leak a serialized payload by accident.
export function scopeChangedFields(oldRaw: string | undefined, newRaw: string | undefined): ScopeChangedField[] {
  const before = parseScopeSnapshot(oldRaw)
  const after = parseScopeSnapshot(newRaw)
  if (!before || !after) return []
  const keys = [...new Set([...Object.keys(before), ...Object.keys(after)])]
  const fields: ScopeChangedField[] = []
  for (const key of keys) {
    const oldValue = scopeDisplayValue(before[key])
    const newValue = scopeDisplayValue(after[key])
    if (oldValue === newValue) continue
    fields.push({ field: SCOPE_FIELD_LABELS[key] ?? key, before: oldValue, after: newValue })
  }
  return fields
}

// scopeIdentifier prefers the snapshot's identifier. Legacy rows and rows with
// an unparseable snapshot fall back to url, which the feed sets to the asset
// identifier.
export function scopeIdentifier(item: { url?: string; program_asset_id?: string; old_value?: string; new_value?: string }): string {
  const snapshots = [parseScopeSnapshot(item.new_value), parseScopeSnapshot(item.old_value)]
  for (const snapshot of snapshots) {
    const value = snapshot?.identifier
    if (typeof value === 'string' && value.trim()) return value
  }
  return (item.url || item.program_asset_id || '').trim()
}

// scopeEventSummary builds "api.example.test · Example Program · Host landed."
export function scopeEventSummary(
  item: { change_type?: string; url?: string; program_id?: string; program_asset_id?: string; old_value?: string; new_value?: string; source?: string; scope_status?: string },
  programName?: string,
): string {
  const identifier = scopeIdentifier(item)
  const program = (programName || item.program_id || '').trim()
  const type = item.change_type || ''
  let verb = SCOPE_VERBS[type] || `${type.replace(/_/g, ' ')}.`
  if (type === 'scope_landed') {
    if (item.source === 'bounty') {
      if (item.scope_status === 'pending') verb = 'Scope proposed.'
      else if (item.scope_status === 'superseded') verb = 'Proposal superseded.'
      else if (item.scope_status === 'rejected') verb = 'Proposal dismissed.'
      else verb = 'Scope added.'
    } else {
      verb = 'Host landed.'
    }
  }
  return [identifier, program, verb].filter(Boolean).join(' · ')
}

const SCOPE_STATUS_LABELS: Record<string, string> = {
  pending: 'Pending',
  approved: 'Approved',
  rejected: 'Rejected',
  superseded: 'Superseded',
}

export function scopeReviewLabel(status: string | undefined): string {
  if (!status) return ''
  return SCOPE_STATUS_LABELS[status] || status
}
