import { describe, expect, it } from 'vitest'
import {
  CHANGE_TABS,
  categoryForChangeType,
  changeBadgeVariant,
  changeHostEntries,
  changeHosts,
  inlineDiffPieces,
  isScopeEvent,
  parseFormattedStatusTitle,
  parseStatusTransition,
  scopeEventSummary,
  summarizeNewHosts,
} from './changesModel'

describe('categoryForChangeType', () => {
  it('maps the new watch change types', () => {
    expect(categoryForChangeType('status_change')).toBe('http')
    expect(categoryForChangeType('page_change')).toBe('http')
    expect(categoryForChangeType('new_subdomain')).toBe('assets')
    expect(categoryForChangeType('scope_added')).toBe('assets')
    expect(categoryForChangeType('scope_landed')).toBe('assets')
    expect(categoryForChangeType('scope_modified')).toBe('assets')
    expect(categoryForChangeType('scope_removed')).toBe('assets')
  })

  it('maps alert change types to the alerts category', () => {
    for (const type of [
      'watch_failed', 'watch_kind_conflict', 'monitor_failed',
      'monitor_escalation_started', 'scan_auto_paused', 'bounty_scope_change',
    ]) {
      expect(categoryForChangeType(type)).toBe('alerts')
    }
    expect(categoryForChangeType('new_host')).toBe('assets')
    expect(categoryForChangeType('scope_proposed')).toBe('assets')
    expect(categoryForChangeType('scope_rejected')).toBe('assets')
  })

  it('maps redirect_change and content_change to http', () => {
    expect(categoryForChangeType('redirect_change')).toBe('http')
    expect(categoryForChangeType('content_change')).toBe('http')
  })

  it('routes stylesheets and scripts to scripts, not css', () => {
    expect(categoryForChangeType('css_change')).toBe('scripts')
    expect(categoryForChangeType('js_change')).toBe('scripts')
    expect(categoryForChangeType('security:script_added')).toBe('scripts')
    expect(categoryForChangeType('security:stylesheet_added')).toBe('scripts')
  })

  it('routes header changes to headers before the security prefix', () => {
    expect(categoryForChangeType('security_header_removed')).toBe('headers')
    expect(categoryForChangeType('security:header_removed')).toBe('headers')
  })

  it('falls back to http for unknown or missing types', () => {
    expect(categoryForChangeType('')).toBe('http')
    expect(categoryForChangeType('something_new')).toBe('http')
  })
})

describe('changeBadgeVariant', () => {
  it('honours a stored severity including critical', () => {
    expect(changeBadgeVariant({ severity: 'critical' })).toBe('critical')
    expect(changeBadgeVariant({ severity: 'high' })).toBe('high')
    expect(changeBadgeVariant({ severity: 'info' })).toBe('info')
  })

  it('falls back by type when severity is missing', () => {
    expect(changeBadgeVariant({ change_type: 'js_change' })).toBe('medium')
    expect(changeBadgeVariant({ change_type: 'security:script_added' })).toBe('high')
    expect(changeBadgeVariant({ change_type: 'tech_change' })).toBe('low')
    expect(changeBadgeVariant({ change_type: 'status_change' })).toBe('info')
  })

  it('tolerates foreign rows without change_type or severity', () => {
    const stale = { id: 's1', target_id: 't1', subdomain: 'a.example.test' } as Record<string, unknown>
    expect(changeBadgeVariant(stale)).toBe('info')
  })
})

describe('changeHosts', () => {
  it('returns host names for a new_subdomain entry with metadata', () => {
    expect(changeHosts({
      change_type: 'new_subdomain',
      metadata: { hosts: ['a.example', 'b.example'], total: 2 },
    })).toEqual(['a.example', 'b.example'])
  })

  it('keeps only string host names', () => {
    expect(changeHosts({
      change_type: 'new_subdomain',
      metadata: { hosts: ['a.example', 42, null, 'b.example'] },
    })).toEqual(['a.example', 'b.example'])
  })

  it('returns null for other change types', () => {
    expect(changeHosts({ change_type: 'status_change', metadata: { hosts: ['a.example'] } })).toBeNull()
  })

  it('returns null for missing or malformed metadata', () => {
    expect(changeHosts({ change_type: 'new_subdomain' })).toBeNull()
    expect(changeHosts({ change_type: 'new_subdomain', metadata: { hosts: 'a.example' } })).toBeNull()
    expect(changeHosts({ change_type: 'new_subdomain', metadata: { hosts: [] } })).toBeNull()
  })
})

describe('parseStatusTransition', () => {
  it('reads codes from the monitor value format', () => {
    expect(parseStatusTransition('status=403 title=Forbidden', 'status=200 title=OK')).toEqual({ oldCode: 403, newCode: 200 })
  })

  it('ignores bare codes that do not match the monitor format', () => {
    // The server parses only "status=NNN " with a trailing space. Bare numbers
    // must not produce pills where status filters exclude the row.
    expect(parseStatusTransition('301', '302')).toEqual({ oldCode: undefined, newCode: undefined })
    expect(parseStatusTransition('status=200x', 'path /403')).toEqual({ oldCode: undefined, newCode: undefined })
  })

  it('reads the explicit status code after a timestamp', () => {
    expect(parseStatusTransition('2026-01-02 status=403 ', '2026-01-02 status=200 ')).toEqual({ oldCode: 403, newCode: 200 })
  })

  it('returns undefined when no code is present', () => {
    expect(parseStatusTransition('title changed', 'new title')).toEqual({ oldCode: undefined, newCode: undefined })
  })

  it('ignores status=NNN embedded inside raw page titles', () => {
    expect(parseStatusTransition('API status=200 Live', 'API status=403 Down')).toEqual({
      oldCode: undefined,
      newCode: undefined,
    })
  })
})

describe('parseFormattedStatusTitle', () => {
  it('extracts valid status code and title', () => {
    expect(parseFormattedStatusTitle('status=200 title=Welcome Home')).toEqual({
      code: 200,
      title: 'Welcome Home',
    })
  })

  it('handles 1-digit status=0, out-of-range codes, empty titles, and multiline titles', () => {
    expect(parseFormattedStatusTitle('status=0 title=Offline')).toEqual({
      code: undefined,
      title: 'Offline',
    })
    expect(parseFormattedStatusTitle('status=999 title=Invalid')).toEqual({
      code: undefined,
      title: 'Invalid',
    })
    expect(parseFormattedStatusTitle('status=200 title=')).toEqual({
      code: 200,
      title: '',
    })
    expect(parseFormattedStatusTitle('status=200 title=Line 1\nLine 2 title=extra')).toEqual({
      code: 200,
      title: 'Line 1\nLine 2 title=extra',
    })
  })

  it('returns null for unformatted strings', () => {
    expect(parseFormattedStatusTitle('')).toBeNull()
    expect(parseFormattedStatusTitle('Plain page title')).toBeNull()
    expect(parseFormattedStatusTitle('2026-01-02 status=200 title=Home')).toBeNull()
  })
})

describe('CHANGE_TABS', () => {
  it('exposes the 7 non-overlapping tabs with categories and tooltips', () => {
    expect(CHANGE_TABS.map(t => [t.id, t.label, t.category])).toEqual([
      ['all', 'All', undefined],
      ['hosts', 'New hosts', 'hosts'],
      ['status', 'Status & Redirects', 'status'],
      ['title', 'Titles', 'title'],
      ['tech', 'Tech', 'tech'],
      ['scope', 'Scope', 'scope'],
      ['security_js', 'Scripts & Security', 'security,headers,scripts'],
    ])
    for (const tab of CHANGE_TABS.filter(t => t.id !== 'all')) {
      expect(tab.title).toBeTruthy()
    }
  })
})

describe('inlineDiffPieces', () => {
  it('marks only the changed words', () => {
    const pieces = inlineDiffPieces('Server: nginx', 'Server: apache')
    const removed = pieces.filter(p => p.kind === 'removed').map(p => p.text).join('')
    const added = pieces.filter(p => p.kind === 'added').map(p => p.text).join('')
    expect(removed).toContain('nginx')
    expect(added).toContain('apache')
    expect(pieces.some(p => p.kind === 'same' && p.text.includes('Server'))).toBe(true)
  })
})

describe('scope event recognition', () => {
  it('recognizes scope_added, legacy scope_landed, re-eligible, and out-of-scope events', () => {
    expect(isScopeEvent({ change_type: 'scope_added' })).toBe(true)
    expect(isScopeEvent({ change_type: 'scope_landed' })).toBe(true)
    expect(isScopeEvent({ change_type: 'scope_re_eligible' })).toBe(true)
    expect(isScopeEvent({ change_type: 'out_of_scope' })).toBe(true)
  })
})

describe('scopeEventSummary', () => {
  it('uses review-state aware scope verbs', () => {
    const base = { change_type: 'scope_landed', url: 'api.example.test' }
    expect(scopeEventSummary({ ...base, source: 'bounty', scope_status: 'pending', program_id: 'p1' })).toContain('Scope proposed.')
    expect(scopeEventSummary({ ...base, source: 'bounty', scope_status: 'superseded', program_id: 'p1' })).toContain('Proposal superseded.')
    expect(scopeEventSummary({ ...base, source: 'notification', program_id: 'p1' })).toContain('Host landed.')
    expect(scopeEventSummary({ change_type: 'out_of_scope', url: 'api.example.test' })).toContain('Removed from eligible scope.')
    expect(scopeEventSummary({ change_type: 'scope_added', source: 'bounty', url: 'api.example.test', program_id: 'p1' })).toBe('api.example.test · p1 · Added to program scope.')
  })
})

describe('changeHostEntries', () => {
  it('parses structured metadata.entries for consolidated new_subdomain / new_host rows', () => {
    const entries = changeHostEntries([
      {
        change_type: 'new_subdomain',
        severity: 'medium',
        metadata: {
          total: 3,
          entries: [
            { host: 'admin.example.test', url: 'https://admin.example.test', status: 200, severity: 'medium', title: 'Admin', server: 'nginx' },
            { host: 'api.example.test', url: 'https://api.example.test', status: 403, severity: 'low', server: 'cloudflare' },
            { host: 'dns.example.test', url: '', status: 0, severity: 'low' },
          ],
        },
      },
    ])
    expect(entries).toEqual([
      { host: 'admin.example.test', url: 'https://admin.example.test', status: 200, severity: 'medium', title: 'Admin', server: 'nginx' },
      { host: 'api.example.test', url: 'https://api.example.test', status: 403, severity: 'low', server: 'cloudflare' },
      { host: 'dns.example.test', status: 0, severity: 'low' },
    ])
  })

  it('falls back to legacy metadata.members and metadata.hosts and deduplicates across rows', () => {
    const entries = changeHostEntries([
      {
        change_type: 'new_subdomain',
        severity: 'low',
        url: 'https://a.example.test',
        metadata: {
          status: 403,
          server: 'cloudflare',
          in_scope: true,
          members: [
            { host: 'a.example.test', in_scope: true },
            { host: 'b.example.test', in_scope: true },
          ],
        },
      },
      {
        change_type: 'new_host',
        severity: 'medium',
        url: 'https://c.example.test',
        metadata: {
          status: 200,
          hosts: ['B.EXAMPLE.TEST', 'c.example.test'],
        },
      },
      {
        change_type: 'status_change',
        severity: 'high',
        metadata: { hosts: ['ignored.example.test'] },
      },
    ])
    expect(entries).toEqual([
      { host: 'a.example.test', url: 'https://a.example.test', status: 403, severity: 'low', server: 'cloudflare' },
      { host: 'b.example.test', status: 403, severity: 'low', server: 'cloudflare' },
      { host: 'c.example.test', url: 'https://c.example.test', status: 200, severity: 'medium' },
    ])
  })

  it('upgrades a DNS-only duplicate entry when another row provides a live HTTP status', () => {
    const entries = changeHostEntries([
      { change_type: 'new_host', severity: 'low', metadata: { hosts: ['app.example.test'] } },
      {
        change_type: 'new_subdomain',
        severity: 'medium',
        metadata: {
          entries: [{ host: 'app.example.test', url: 'https://app.example.test', status: 200, severity: 'medium', title: 'App' }],
        },
      },
    ])
    expect(entries).toEqual([
      { host: 'app.example.test', url: 'https://app.example.test', status: 200, severity: 'low', title: 'App' },
    ])
  })

  it('computes aggregate totals and truncation in summarizeNewHosts', () => {
    const summary = summarizeNewHosts([
      {
        change_type: 'new_subdomain',
        severity: 'medium',
        metadata: {
          total: 52,
          truncated: true,
          entries: [
            { host: 'a.example.test', status: 200, severity: 'medium' },
            { host: 'b.example.test', status: 403, severity: 'low' },
          ],
        },
      },
    ])
    expect(summary.entries).toHaveLength(2)
    expect(summary.total).toBe(52)
    expect(summary.truncated).toBe(true)
  })
})
