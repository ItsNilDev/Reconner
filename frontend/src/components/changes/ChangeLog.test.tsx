import { fireEvent, render, screen } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, describe, expect, it, vi } from 'vitest'
import ChangeLog from './ChangeLog'
import InlineChangeDiff from './InlineChangeDiff'
import { ws } from '../../lib/websocket'
import type { ChangeEntry } from '../../types'
import { parseStatusTransition } from './changesModel'

// Real default-feed rows: a watch host discovery, an alert notification and a
// program-scope row from the bounty feed.
const watchHost: ChangeEntry = {
  id: 'a1', source: 'watch', target_id: 't1', target_name: 'alpha.test',
  task_id: 'round-1', url: 'alpha.test', change_type: 'new_subdomain',
  category: 'assets', severity: 'info', seen: false,
  old_value: '', new_value: '1 new subdomain(s) found on alpha.test',
  metadata: { hosts: ['new.alpha.test'], total: 1 },
  detected_at: '2026-01-02 10:00:00',
}

const alertRow: ChangeEntry = {
  id: 'b1', source: 'monitor', target_id: 't1', target_name: 'alpha.test',
  task_id: '', url: 'https://alpha.test/alert', change_type: 'status_change', old_status: 403, new_status: 200,
  category: 'alerts', severity: 'medium', seen: false,
  old_value: '', new_value: 'Watch round failed',
  detected_at: '2026-01-03 10:00:00',
}

const bountyScope: ChangeEntry = {
  id: 'c1', source: 'bounty', target_id: 't2', target_name: 'beta.test',
  task_id: '', url: 'beta.test/scope', change_type: 'scope_modified',
  category: 'assets', severity: 'info', seen: false,
  old_value: JSON.stringify({ identifier: 'api.beta.test', in_scope: false }),
  new_value: JSON.stringify({ identifier: 'api.beta.test', in_scope: true }),
  program_id: 'Example Program',
  scope_status: 'approved',
  detected_at: '2026-01-04 10:00:00',
}

const techChangeRow: ChangeEntry = {
  ...watchHost,
  id: 't-tech',
  source: 'monitor',
  change_type: 'tech_change',
  category: 'tech',
  task_id: '',
  url: 'https://alpha.test',
  old_value: 'nginx',
  new_value: 'caddy',
  metadata: undefined,
}

// None of these belong in Daily signals.
const noiseRows: ChangeEntry[] = [
  { ...watchHost, id: 'n1', change_type: 'status_change', category: 'http', url: 'https://alpha.test', metadata: undefined, new_value: 'status=200' },
  { ...alertRow, id: 'n2', change_type: 'finding', new_value: 'Finding text' },
  { ...alertRow, id: 'n4', change_type: 'scan_deep' },
]

function envelope(data: unknown[]) {
  return new Response(JSON.stringify({ data, total: data.length, page: 1, limit: 200 }), {
    status: 200, headers: { 'Content-Type': 'application/json' },
  })
}

function success(data: unknown) {
  return new Response(JSON.stringify({ success: true, data }), {
    status: 200, headers: { 'Content-Type': 'application/json' },
  })
}

function deferred<T>() {
  let resolve!: (value: T) => void
  const promise = new Promise<T>(r => { resolve = r })
  return { promise, resolve }
}

function callsFor(fetchMock: ReturnType<typeof vi.fn>, prefix: string) {
  return fetchMock.mock.calls.filter(([input]) => String(input).startsWith(prefix))
}

function changesCount(fetchMock: ReturnType<typeof vi.fn>) {
  return callsFor(fetchMock, '/api/changes?').length
}

function lastUrl(fetchMock: ReturnType<typeof vi.fn>, prefix: string): string {
  const calls = callsFor(fetchMock, prefix)
  return decodeURIComponent(String(calls[calls.length - 1][0]))
}

function lastChangesUrl(fetchMock: ReturnType<typeof vi.fn>): string {
  return lastUrl(fetchMock, '/api/changes?')
}

function lastSeenAllUrl(fetchMock: ReturnType<typeof vi.fn>): string {
  return lastUrl(fetchMock, '/api/changes/seen-all?')
}

function matchesDefaultView(r: ChangeEntry): boolean {
  if (r.source === 'watch' && r.change_type === 'new_subdomain') return true
  if ((r.source === 'watch' || r.source === 'monitor') && r.change_type === 'tech_change') return true
  if ((r.source === 'watch' || r.source === 'monitor') &&
    (r.change_type === 'status_change' || r.change_type === 'http_change' || r.change_type === 'page_change')) {
    const parsed = parseStatusTransition(r.old_value || '', r.new_value || '')
    const oldCode = r.old_status || parsed.oldCode || 0
    const newCode = r.new_status || parsed.newCode || 0
    return oldCode >= 100 && oldCode <= 599 && newCode >= 100 && newCode <= 599 && oldCode !== newCode
  }
  if (r.source === 'bounty') return true
  if (r.source === 'notification' && r.change_type === 'new_host') return true
  return false
}

function installFetch(options?: { rows?: ChangeEntry[]; firstChanges?: Promise<Response> }) {
  let changesCalls = 0
  const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
    const url = typeof input === 'string' ? input : input.toString()
    if (url.startsWith('/api/changes?')) {
      changesCalls++
      if (changesCalls === 1 && options?.firstChanges) return options.firstChanges
      const u = new URL(url, 'http://localhost')
      const allRows = options?.rows ?? [watchHost]
      const rows = u.searchParams.get('default_view') === '1'
        ? allRows.filter(matchesDefaultView)
        : allRows
      return envelope(rows)
    }
    if (url.startsWith('/api/watch/rounds?')) return envelope([])
    if (url.startsWith('/api/targets?')) return success([])
    return success([])
  })
  vi.stubGlobal('fetch', fetchMock)
  return fetchMock
}

type WsHandler = (payload: unknown) => void

function captureWs() {
  const handlers = new Map<string, WsHandler[]>()
  const spy = vi.spyOn(ws, 'on').mockImplementation((type: string, handler: WsHandler) => {
    const list = handlers.get(type) ?? []
    list.push(handler)
    handlers.set(type, list)
    return () => {}
  })
  return {
    handlers,
    spy,
    fire(type: string) { (handlers.get(type) ?? []).forEach(h => h({})) },
  }
}

afterEach(() => {
  vi.useRealTimers()
  vi.restoreAllMocks()
})

describe('ChangeLog loading and refresh', () => {
  it('renders cards and clears the skeleton after the first load', async () => {
    installFetch()
    render(<ChangeLog />)
    expect(await screen.findByText('NEW HOSTS')).toBeInTheDocument()
    await vi.waitFor(() => {
      expect(document.querySelectorAll('.skeleton').length).toBe(0)
    })
  })

  it('coalesces a refresh triggered during the first load and still clears the skeleton', async () => {
    vi.useFakeTimers()
    const first = deferred<Response>()
    const fetchMock = installFetch({ firstChanges: first.promise, rows: [alertRow] })
    const wsMock = captureWs()
    render(<ChangeLog />)

    expect(document.querySelectorAll('.skeleton').length).toBeGreaterThan(0)
    wsMock.fire('task_finished')
    await vi.advanceTimersByTimeAsync(2500)
    // The refresh was folded into the in-flight load; no extra query yet.
    expect(changesCount(fetchMock)).toBe(1)

    first.resolve(envelope([watchHost]))
    // The follow-up refresh runs once the first load finishes.
    await vi.waitFor(() => expect(changesCount(fetchMock)).toBe(2))
    await vi.waitFor(() => expect(screen.getByText('STATUS CODE')).toBeInTheDocument())
    await vi.waitFor(() => {
      expect(document.querySelectorAll('.skeleton').length).toBe(0)
    })
  })

  it('reloads only on feed-write events, not on task_progress or scope_landed', async () => {
    vi.useFakeTimers()
    const fetchMock = installFetch()
    const wsMock = captureWs()
    render(<ChangeLog />)
    await vi.waitFor(() => expect(screen.getByText('NEW HOSTS')).toBeInTheDocument())

    const before = changesCount(fetchMock)
    wsMock.fire('task_progress')
    wsMock.fire('scope_landed')
    await vi.advanceTimersByTimeAsync(2500)
    expect(changesCount(fetchMock)).toBe(before)

    wsMock.fire('task_finished')
    wsMock.fire('changes_written')
    wsMock.fire('bounty_scope_change')
    await vi.advanceTimersByTimeAsync(2500)
    await vi.waitFor(() => expect(changesCount(fetchMock)).toBe(before + 1))

    await vi.advanceTimersByTimeAsync(5000)
    expect(changesCount(fetchMock)).toBe(before + 1)
  })

  it('does not poll the changes feed on a 30 second interval', async () => {
    vi.useFakeTimers()
    const fetchMock = installFetch()
    captureWs()
    render(<ChangeLog />)
    await vi.waitFor(() => expect(screen.getByText('NEW HOSTS')).toBeInTheDocument())

    const before = changesCount(fetchMock)
    await vi.advanceTimersByTimeAsync(60_000)
    expect(changesCount(fetchMock)).toBe(before)
  })

  it('requests at most 20 watch rounds', async () => {
    const fetchMock = installFetch()
    render(<ChangeLog />)
    await vi.waitFor(() => expect(screen.getByText('NEW HOSTS')).toBeInTheDocument())
    expect(lastUrl(fetchMock, '/api/watch/rounds?')).toContain('limit=20')
  })
})

describe('ChangeLog default feed', () => {
  it('defaults to All history, places All history before Daily signals, and includes tech_change in Daily signals', async () => {
    const fetchMock = installFetch({ rows: [...noiseRows, techChangeRow, bountyScope] })
    render(<ChangeLog />)

    expect(await screen.findByText('api.beta.test · Example Program · Scope modified.')).toBeInTheDocument()
    expect(lastChangesUrl(fetchMock)).not.toContain('default_view=1')
    expect(screen.getByText('TECHNOLOGIES')).toBeInTheDocument()
    expect(screen.getByText('FINDING')).toBeInTheDocument()
    expect(screen.getByText('SCAN DEEP')).toBeInTheDocument()

    const feedModeGroup = screen.getByRole('group', { name: 'Feed mode' })
    const modeButtons = Array.from(feedModeGroup.querySelectorAll('button')).map(b => b.textContent?.trim())
    expect(modeButtons).toEqual(['All history', 'Daily signals'])
    expect(screen.getByRole('button', { name: 'All history' })).toHaveClass('active')
    expect(screen.getByRole('button', { name: 'Daily signals' })).not.toHaveClass('active')

    fireEvent.click(screen.getByRole('button', { name: 'Daily signals' }))
    await vi.waitFor(() => expect(lastChangesUrl(fetchMock)).toContain('default_view=1'))
    expect(await screen.findByText('TECHNOLOGIES')).toBeInTheDocument()
    expect(screen.getByText('api.beta.test · Example Program · Scope modified.')).toBeInTheDocument()
    expect(screen.queryByText('FINDING')).not.toBeInTheDocument()
    expect(screen.queryByText('SCAN DEEP')).not.toBeInTheDocument()

    fireEvent.click(screen.getByRole('button', { name: 'All history' }))
    await vi.waitFor(() => expect(lastChangesUrl(fetchMock)).not.toContain('default_view=1'))
    expect(await screen.findByText('FINDING')).toBeInTheDocument()

    fireEvent.click(screen.getByRole('button', { name: 'Scripts & Security' }))
    await vi.waitFor(() => {
      expect(lastChangesUrl(fetchMock)).toContain('category=security,headers,scripts')
      expect(lastChangesUrl(fetchMock)).not.toContain('default_view=1')
    })
  })

  it('only renders http(s) links and promotes bare hosts', async () => {
    installFetch({ rows: [bountyScope, { ...alertRow, url: 'javascript:alert(1)' }] })
    render(<ChangeLog />)
    expect(await screen.findByText('api.beta.test · Example Program · Scope modified.')).toBeInTheDocument()

    const hostLink = screen.getByText('beta.test/scope').closest('a')
    expect(hostLink).toHaveAttribute('href', 'https://beta.test/scope')
    expect(document.querySelector('a[href^="javascript:"]')).toBeNull()
  })
})

describe('ChangeLog filter controls', () => {
  it('switches mutually-exclusive type tabs and All clears category', async () => {
    const fetchMock = installFetch()
    render(<ChangeLog />)
    await vi.waitFor(() => expect(screen.getByText('NEW HOSTS')).toBeInTheDocument())

    fireEvent.click(screen.getByRole('button', { name: 'New hosts' }))
    await vi.waitFor(() => expect(lastChangesUrl(fetchMock)).toContain('category=hosts'))

    fireEvent.click(screen.getByRole('button', { name: 'Status & Redirects' }))
    await vi.waitFor(() => expect(lastChangesUrl(fetchMock)).toContain('category=status'))

    fireEvent.click(screen.getByRole('button', { name: 'Titles' }))
    await vi.waitFor(() => expect(lastChangesUrl(fetchMock)).toContain('category=title'))

    fireEvent.click(screen.getByRole('button', { name: 'Tech' }))
    await vi.waitFor(() => expect(lastChangesUrl(fetchMock)).toContain('category=tech'))

    fireEvent.click(screen.getByRole('button', { name: 'Scope' }))
    await vi.waitFor(() => {
      expect(lastChangesUrl(fetchMock)).toContain('category=scope')
      expect(lastChangesUrl(fetchMock)).not.toContain('hosts')
    })

    fireEvent.click(screen.getByRole('button', { name: 'Scripts & Security' }))
    await vi.waitFor(() => expect(lastChangesUrl(fetchMock)).toContain('category=security,headers,scripts'))

    fireEvent.click(screen.getByRole('button', { name: 'All' }))
    await vi.waitFor(() => expect(lastChangesUrl(fetchMock)).not.toContain('category='))
  })

  it('sends status class, exact codes, source alerts and search as query params', async () => {
    const fetchMock = installFetch()
    render(<ChangeLog />)
    await vi.waitFor(() => expect(screen.getByText('NEW HOSTS')).toBeInTheDocument())

    fireEvent.click(screen.getByRole('button', { name: 'Filters' }))
    expect(screen.getByText('Status codes')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Status changes only' })).not.toBeInTheDocument()

    fireEvent.click(screen.getByRole('button', { name: '4xx' }))
    await vi.waitFor(() => expect(lastChangesUrl(fetchMock)).toContain('status_class=4'))
    expect(screen.getByRole('button', { name: 'Filters · 1' })).toBeInTheDocument()

    fireEvent.change(screen.getByPlaceholderText('200,403'), { target: { value: '200,403' } })
    await vi.waitFor(() => expect(lastChangesUrl(fetchMock)).toContain('status_code=200,403'))
    expect(screen.getByRole('button', { name: 'Filters · 2' })).toBeInTheDocument()

    fireEvent.change(screen.getByLabelText('Source'), { target: { value: 'alerts' } })
    await vi.waitFor(() => expect(lastChangesUrl(fetchMock)).toContain('category=alerts'))

    fireEvent.change(screen.getByPlaceholderText('Search changes…'), { target: { value: 'Forbidden' } })
    await vi.waitFor(() => expect(lastChangesUrl(fetchMock)).toContain('q=Forbidden'))
  })

  it('shows muted status-codes helper note only on non-HTTP tabs', async () => {
    installFetch()
    render(<ChangeLog />)
    await vi.waitFor(() => expect(screen.getByText('NEW HOSTS')).toBeInTheDocument())

    fireEvent.click(screen.getByRole('button', { name: 'Filters' }))
    expect(screen.queryByText('Matches rows carrying HTTP status codes')).not.toBeInTheDocument()

    fireEvent.click(screen.getByRole('button', { name: 'Tech' }))
    expect(screen.getByText('Matches rows carrying HTTP status codes')).toBeInTheDocument()

    fireEvent.click(screen.getByRole('button', { name: 'Status & Redirects' }))
    expect(screen.queryByText('Matches rows carrying HTTP status codes')).not.toBeInTheDocument()
  })

  it('drops invalid status codes instead of truncating them', async () => {
    const fetchMock = installFetch()
    render(<ChangeLog />)
    await vi.waitFor(() => expect(screen.getByText('NEW HOSTS')).toBeInTheDocument())

    fireEvent.click(screen.getByRole('button', { name: 'Filters' }))
    fireEvent.change(screen.getByPlaceholderText('200,403'), { target: { value: '20,2000,abc,403' } })
    await vi.waitFor(() => expect(lastChangesUrl(fetchMock)).toContain('status_code=403'))
    expect(lastChangesUrl(fetchMock)).not.toContain('status_code=20,')

    fireEvent.change(screen.getByPlaceholderText('200,403'), { target: { value: '20,2000' } })
    await vi.waitFor(() => expect(lastChangesUrl(fetchMock)).not.toContain('status_code='))
  })

  it('passes the new filters through to mark-all-read', async () => {
    const fetchMock = installFetch()
    render(<ChangeLog />)
    await vi.waitFor(() => expect(screen.getByText('NEW HOSTS')).toBeInTheDocument())

    fireEvent.click(screen.getByRole('button', { name: 'Scripts & Security' }))
    await vi.waitFor(() => expect(lastChangesUrl(fetchMock)).toContain('category=security,headers,scripts'))

    fireEvent.click(screen.getByRole('button', { name: 'Filters' }))
    fireEvent.click(screen.getByRole('button', { name: '4xx' }))
    fireEvent.click(screen.getByRole('button', { name: 'Mark all read' }))
    await vi.waitFor(() => {
      expect(lastSeenAllUrl(fetchMock)).toContain('category=security,headers,scripts')
      expect(lastSeenAllUrl(fetchMock)).toContain('status_class=4')
    })
  })
  it('mark-all-read uses raw search text before the debounce settles', async () => {
    vi.useFakeTimers()
    const fetchMock = installFetch()
    render(<ChangeLog />)
    await vi.advanceTimersByTimeAsync(0)
    await vi.waitFor(() => expect(screen.getByText('NEW HOSTS')).toBeInTheDocument())

    // Type and click within the 300ms debounce window. The seen-all request
    // must carry the raw text, not the still-empty debounced value.
    fireEvent.change(screen.getByPlaceholderText('Search changes…'), { target: { value: 'Forbidden' } })
    fireEvent.click(screen.getByRole('button', { name: 'Mark all read' }))

    await vi.waitFor(() => {
      expect(lastSeenAllUrl(fetchMock)).toContain('q=Forbidden')
    })
  })

  it('clears source alerts and drops category=alerts when clicking the All tab', async () => {
    const fetchMock = installFetch()
    render(<ChangeLog />)
    await vi.waitFor(() => expect(screen.getByText('NEW HOSTS')).toBeInTheDocument())

    fireEvent.click(screen.getByRole('button', { name: 'Filters' }))
    fireEvent.change(screen.getByLabelText('Source'), { target: { value: 'alerts' } })
    await vi.waitFor(() => expect(lastChangesUrl(fetchMock)).toContain('category=alerts'))

    fireEvent.click(screen.getByRole('button', { name: 'All' }))
    await vi.waitFor(() => expect(lastChangesUrl(fetchMock)).not.toContain('category=alerts'))
    expect((screen.getByLabelText('Source') as HTMLSelectElement).value).toBe('')
  })

  it('switches feed mode out of Daily signals on search and restores default_view=1 when clicking Daily signals', async () => {
    const fetchMock = installFetch()
    render(<ChangeLog />)
    await vi.waitFor(() => expect(screen.getByText('NEW HOSTS')).toBeInTheDocument())

    const dailyBtn = screen.getByRole('button', { name: 'Daily signals' })
    const allHistoryBtn = screen.getByRole('button', { name: 'All history' })
    const searchInput = screen.getByPlaceholderText('Search changes…') as HTMLInputElement

    expect(allHistoryBtn).toHaveClass('active')
    expect(dailyBtn).not.toHaveClass('active')

    fireEvent.click(dailyBtn)
    expect(dailyBtn).toHaveClass('active')
    expect(allHistoryBtn).not.toHaveClass('active')
    await vi.waitFor(() => expect(lastChangesUrl(fetchMock)).toContain('default_view=1'))

    fireEvent.change(searchInput, { target: { value: 'alpha' } })
    expect(dailyBtn).not.toHaveClass('active')
    expect(allHistoryBtn).toHaveClass('active')
    await vi.waitFor(() => {
      expect(lastChangesUrl(fetchMock)).toContain('q=alpha')
      expect(lastChangesUrl(fetchMock)).not.toContain('default_view=1')
    })

    fireEvent.click(dailyBtn)
    expect(searchInput.value).toBe('')
    expect(dailyBtn).toHaveClass('active')
    expect(allHistoryBtn).not.toHaveClass('active')
    await vi.waitFor(() => {
      expect(lastChangesUrl(fetchMock)).toContain('default_view=1')
      expect(lastChangesUrl(fetchMock)).not.toContain('q=')
    })
  })

  it('stays in All history after selecting a type tab and returning to All', async () => {
    const fetchMock = installFetch()
    render(<ChangeLog />)
    await vi.waitFor(() => expect(screen.getByText('NEW HOSTS')).toBeInTheDocument())
    expect(lastChangesUrl(fetchMock)).not.toContain('default_view=1')

    fireEvent.click(screen.getByRole('button', { name: 'Daily signals' }))
    await vi.waitFor(() => expect(lastChangesUrl(fetchMock)).toContain('default_view=1'))

    fireEvent.click(screen.getByRole('button', { name: 'Status & Redirects' }))
    await vi.waitFor(() => {
      expect(lastChangesUrl(fetchMock)).toContain('category=status')
      expect(lastChangesUrl(fetchMock)).not.toContain('default_view=1')
    })

    fireEvent.click(screen.getByRole('button', { name: 'All' }))
    await vi.waitFor(() => expect(lastChangesUrl(fetchMock)).not.toContain('category='))
    expect(lastChangesUrl(fetchMock)).not.toContain('default_view=1')
    expect(screen.getByRole('button', { name: 'All history' })).toHaveClass('active')
    expect(screen.getByRole('button', { name: 'Daily signals' })).not.toHaveClass('active')
  })

  it('clears activeEventId and drops event_id when clicking a Row 2 tab or Daily signals', async () => {
    const fetchMock = installFetch({ rows: [watchHost] })
    const onClearEventId = vi.fn()
    render(<MemoryRouter><ChangeLog initialEventId="a1" onClearEventId={onClearEventId} /></MemoryRouter>)

    await vi.waitFor(() => expect(lastChangesUrl(fetchMock)).toContain('event_id=a1'))
    expect(screen.getByText('Showing focused event')).toBeInTheDocument()

    fireEvent.click(screen.getByRole('button', { name: 'Titles' }))
    expect(onClearEventId).toHaveBeenCalledTimes(1)
    expect(screen.queryByText('Showing focused event')).not.toBeInTheDocument()
    await vi.waitFor(() => {
      expect(lastChangesUrl(fetchMock)).toContain('category=title')
      expect(lastChangesUrl(fetchMock)).not.toContain('event_id=')
    })
  })

  it('clears activeEventId and activates Daily signals when clicking Daily signals from a focused event', async () => {
    const fetchMock = installFetch({ rows: [watchHost] })
    const onClearEventId = vi.fn()
    render(<MemoryRouter><ChangeLog initialEventId="a1" onClearEventId={onClearEventId} /></MemoryRouter>)

    await vi.waitFor(() => expect(lastChangesUrl(fetchMock)).toContain('event_id=a1'))
    expect(screen.getByText('Showing focused event')).toBeInTheDocument()

    fireEvent.click(screen.getByRole('button', { name: 'Daily signals' }))
    expect(onClearEventId).toHaveBeenCalledTimes(1)
    expect(screen.queryByText('Showing focused event')).not.toBeInTheDocument()
    await vi.waitFor(() => {
      expect(lastChangesUrl(fetchMock)).toContain('default_view=1')
      expect(lastChangesUrl(fetchMock)).not.toContain('event_id=')
    })
  })
})

describe('ChangeLog scope event renderer', () => {
  // A legacy scope_landed bell row carries an asset snapshot as JSON in both
  // value fields. The feed must render it as a readable scope event in the
  // card and in the Details drawer, never as serialized payload.
  const legacyLanded: ChangeEntry = {
    id: 'legacy-landed', source: 'notification', target_id: 't3', target_name: 'legacy.test',
    task_id: '', url: 'api.legacy.test', change_type: 'scope_landed',
    category: 'assets', severity: 'info', seen: false,
    old_value: '{}',
    new_value: JSON.stringify({ identifier: 'api.legacy.test', in_scope: true, asset_type: 'domain' }),
    metadata: { identifier: 'api.legacy.test', in_scope: true },
    program_id: 'Example Program',
    scope_status: 'approved',
    detected_at: '2026-01-05 10:00:00',
  }

  it('shows a readable summary in the card and Details drawer without raw JSON', async () => {
    installFetch({ rows: [legacyLanded] })
    render(<MemoryRouter><ChangeLog /></MemoryRouter>)

    const summary = 'api.legacy.test · Example Program · Host landed.'
    expect(await screen.findByText(summary)).toBeInTheDocument()
    expect(screen.getByText('Approved')).toBeInTheDocument()
    expect(document.body.textContent).not.toContain('"identifier"')
    expect(document.body.textContent).not.toContain('"in_scope"')

    fireEvent.click(screen.getByRole('button', { name: 'Details' }))
    // The drawer repeats the formatted summary and shows no serialized payload.
    expect(screen.getAllByText(summary).length).toBeGreaterThanOrEqual(1)
    expect(screen.getAllByText('In scope:').length).toBeGreaterThanOrEqual(1)
    expect(screen.getAllByText('yes').length).toBeGreaterThanOrEqual(1)
    expect(document.body.textContent).not.toContain('"identifier"')
    expect(document.body.textContent).not.toContain('"in_scope"')
  })

  it('renders scope_added bounty events cleanly alongside legacy scope_landed', async () => {
    const scopeAdded: ChangeEntry = {
      id: 'bounty-added', source: 'bounty', target_id: 't3', target_name: 'gamma.test',
      task_id: '', url: 'api.gamma.test', change_type: 'scope_added',
      category: 'assets', severity: 'info', seen: false,
      old_value: '{}',
      new_value: JSON.stringify({ identifier: 'api.gamma.test', in_scope: true, asset_type: 'domain' }),
      program_id: 'Example Program',
      scope_status: 'pending',
      detected_at: '2026-01-06 10:00:00',
    }
    installFetch({ rows: [scopeAdded, legacyLanded] })
    render(<MemoryRouter><ChangeLog /></MemoryRouter>)

    const addedSummary = 'api.gamma.test · Example Program · Added to program scope.'
    const landedSummary = 'api.legacy.test · Example Program · Host landed.'
    expect(await screen.findByText(addedSummary)).toBeInTheDocument()
    expect(screen.getByText(landedSummary)).toBeInTheDocument()
    expect(screen.getByText('Pending')).toBeInTheDocument()
    expect(screen.getByText('Approved')).toBeInTheDocument()
    expect(document.body.textContent).not.toContain('"identifier"')
    expect(document.body.textContent).not.toContain('"in_scope"')
  })

  it('renders the detail Drawer as a portal into document.body and closes on Escape', async () => {
    installFetch({ rows: [watchHost] })
    const { container } = render(<MemoryRouter><ChangeLog /></MemoryRouter>)
    expect(await screen.findByText('NEW HOSTS')).toBeInTheDocument()

    fireEvent.click(screen.getByRole('button', { name: 'Details' }))
    const dialog = screen.getByRole('dialog')
    expect(dialog).toBeInTheDocument()
    // Portaled into document.body rather than trapped inside the page subtree.
    expect(container.contains(dialog)).toBe(false)
    expect(document.body.contains(dialog)).toBe(true)
    expect(document.body.style.overflow).toBe('hidden')

    fireEvent.keyDown(document, { key: 'Escape' })
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
    expect(document.body.style.overflow).toBe('')
  })
})

describe('InlineChangeDiff title and status rendering', () => {
  it('renders a muted single status pill and inline title diff when status is unchanged', () => {
    const { container } = render(
      <InlineChangeDiff
        changeType="http_change"
        oldValue="status=200 title=Old Portal"
        newValue="status=200 title=New Portal"
      />,
    )
    expect(screen.getAllByText('200')).toHaveLength(1)
    expect(container.textContent).not.toContain('→')
    expect(container.textContent).toContain('Old')
    expect(container.textContent).toContain('New')
    expect(container.textContent).toContain('Portal')
  })

  it('renders both status pills and inline title diff when status and title both change', () => {
    const { container } = render(
      <InlineChangeDiff
        changeType="http_change"
        oldValue="status=403 title=Forbidden"
        newValue="status=200 title=Welcome"
      />,
    )
    expect(screen.getByText('403')).toBeInTheDocument()
    expect(screen.getByText('200')).toBeInTheDocument()
    expect(container.textContent).toContain('→')
    expect(container.textContent).toContain('Forbidden')
    expect(container.textContent).toContain('Welcome')
  })

  it('renders status pills only when formatted titles are unchanged', () => {
    const { container } = render(
      <InlineChangeDiff
        changeType="status_change"
        oldValue="status=403 title=Same"
        newValue="status=200 title=Same"
      />,
    )
    expect(screen.getByText('403')).toBeInTheDocument()
    expect(screen.getByText('200')).toBeInTheDocument()
    expect(container.textContent).not.toContain('Same')
  })

  it('falls through to inline title diff for raw watch/deep page_change rows', () => {
    const { container } = render(
      <InlineChangeDiff
        changeType="page_change"
        oldValue="Old Title"
        newValue="New Title"
        oldStatus={200}
        newStatus={200}
      />,
    )
    expect(container.textContent).not.toContain('200')
    expect(container.textContent).toContain('Old')
    expect(container.textContent).toContain('New')
  })
})

describe('ChangeLog per-item Diff buttons', () => {
  const cssItem: ChangeEntry = {
    id: 'css-1', source: 'monitor', target_id: 't1', target_name: 'alpha.test',
    task_id: '', url: 'https://alpha.test/app.css', change_type: 'css_change',
    category: 'scripts', severity: 'low', seen: false,
    old_value: 'oldcsshash', new_value: 'newcsshash',
    detected_at: '2026-01-06 10:00:00',
  }

  const jsItemSameCard: ChangeEntry = {
    id: 'js-1', source: 'monitor', target_id: 't1', target_name: 'alpha.test',
    task_id: '', url: 'https://alpha.test/app.css', change_type: 'js_change',
    category: 'scripts', severity: 'medium', seen: false,
    old_value: 'oldjshash', new_value: 'newjshash',
    detected_at: '2026-01-06 10:00:00',
  }

  it('renders exactly one Diff button on a single-item css_change card (no duplicate footer button)', async () => {
    installFetch({ rows: [cssItem] })
    render(<MemoryRouter><ChangeLog /></MemoryRouter>)

    expect(await screen.findByText('STYLESHEET')).toBeInTheDocument()
    expect(screen.getAllByRole('button', { name: 'Diff' })).toHaveLength(1)
  })

  it('renders one Diff button per diffable item in both card and Detail drawer', async () => {
    installFetch({ rows: [cssItem, jsItemSameCard] })
    render(<MemoryRouter><ChangeLog /></MemoryRouter>)

    expect(await screen.findByText('STYLESHEET')).toBeInTheDocument()
    expect(screen.getByText('JAVASCRIPT')).toBeInTheDocument()
    expect(screen.getAllByRole('button', { name: 'Diff' })).toHaveLength(2)

    fireEvent.click(screen.getByRole('button', { name: 'Details' }))
    const dialog = screen.getByRole('dialog')
    const drawerDiffBtns = Array.from(dialog.querySelectorAll('button')).filter(b => b.textContent === 'Diff')
    expect(drawerDiffBtns).toHaveLength(2)
  })
})

describe('ChangeLog consolidated New hosts cards', () => {
  it('merges legacy split new_subdomain rows for the same task_id into one card without in-scope badges', async () => {
    const legacyRowA: ChangeEntry = {
      id: 'nh-1', source: 'watch', target_id: 't1', target_name: 'watsons.com',
      task_id: 'round-9', url: 'https://admin.watsons.com', change_type: 'new_subdomain',
      category: 'assets', severity: 'medium', seen: false,
      old_value: '', new_value: '1 new subdomain(s)',
      metadata: {
        status: 200,
        in_scope: true,
        server: 'nginx',
        total: 1,
        hosts: ['admin.watsons.com'],
        members: [{ host: 'admin.watsons.com', in_scope: true }],
      },
      detected_at: '2026-01-08 10:00:00',
    }
    const legacyRowB: ChangeEntry = {
      id: 'nh-2', source: 'watch', target_id: 't1', target_name: 'watsons.com',
      task_id: 'round-9', url: 'https://fr.watsons.com', change_type: 'new_subdomain',
      category: 'assets', severity: 'low', seen: false,
      old_value: '', new_value: '2 new subdomain(s)',
      metadata: {
        status: 403,
        in_scope: true,
        server: 'cloudflare',
        total: 2,
        hosts: ['fr.watsons.com', 'h6.watsons.com'],
        members: [
          { host: 'fr.watsons.com', in_scope: true },
          { host: 'h6.watsons.com', in_scope: false },
        ],
      },
      detected_at: '2026-01-08 10:00:01',
    }
    installFetch({ rows: [legacyRowA, legacyRowB] })
    render(<MemoryRouter><ChangeLog /></MemoryRouter>)

    expect(await screen.findByText('NEW HOSTS')).toBeInTheDocument()
    // Merged into a single card (only one Details button and one (3) count).
    expect(screen.getAllByRole('button', { name: 'Details' })).toHaveLength(1)
    expect(screen.getByText('(3)')).toBeInTheDocument()
    expect(screen.getByText('admin.watsons.com').closest('a')).toHaveAttribute('href', 'https://admin.watsons.com')
    expect(screen.getByText('fr.watsons.com').closest('a')).toHaveAttribute('href', 'https://fr.watsons.com')
    expect(screen.getByText('h6.watsons.com').closest('a')).toBeNull()
    expect(screen.getByText('200')).toBeInTheDocument()
    expect(screen.getAllByText('403')).toHaveLength(2)
    // Status pill uses the same bordered mono style as the older status pills.
    const statusPill = screen.getByText('200')
    expect(statusPill).toHaveClass('rounded', 'border', 'border-border', 'px-1.5', 'py-0.5', 'font-mono', 'text-xs', 'tabular-nums')
    expect(statusPill.className).not.toContain('w-12')
    expect(statusPill.className).not.toContain('text-[10px]')
    // Status and severity sit inline with the host, not pinned to the far right.
    const hostRow = screen.getByText('admin.watsons.com').parentElement?.parentElement
    expect(hostRow).toHaveClass('flex', 'flex-wrap', 'items-center')
    expect(hostRow).toHaveTextContent('admin.watsons.com')
    expect(hostRow?.textContent).toBe('admin.watsons.com200medium')
    expect(document.body.innerHTML).not.toContain('grid-cols-[minmax(0,1fr)_auto_auto]')
    expect(document.body.innerHTML).not.toContain('w-16 justify-end')
    expect(document.body.textContent).not.toContain('in scope')
    expect(document.body.textContent).not.toContain('out of scope')

    fireEvent.click(screen.getByRole('button', { name: 'Details' }))
    const dialog = screen.getByRole('dialog')
    expect(dialog.textContent).toContain('3 new host(s)')
    expect(dialog.textContent).not.toContain('in scope')
    expect(dialog.textContent).not.toContain('out of scope')
  })

  it('renders vertical rows with DNS fallback, blocks unsafe URLs, and expands/collapses past 10 hosts', async () => {
    const entries = Array.from({ length: 12 }, (_, idx) => ({
      host: `h${idx + 1}.example.test`,
      url: idx === 0 ? 'https://h1.example.test' : idx === 1 ? 'javascript:alert(1)' : '',
      status: idx === 0 ? 200 : idx === 1 ? 0 : 403,
      severity: idx === 0 ? 'medium' : 'low',
    }))
    const consolidatedRow: ChangeEntry = {
      id: 'nh-big', source: 'watch', target_id: 't1', target_name: 'example.test',
      task_id: 'round-big', url: '', change_type: 'new_subdomain',
      category: 'assets', severity: 'medium', seen: false,
      old_value: '', new_value: '12 new host(s)',
      metadata: { total: 12, truncated: false, hosts: entries.map(e => e.host), entries },
      detected_at: '2026-01-09 10:00:00',
    }
    installFetch({ rows: [consolidatedRow] })
    render(<MemoryRouter><ChangeLog /></MemoryRouter>)

    expect(await screen.findByText('h1.example.test')).toBeInTheDocument()
    expect(screen.getByText('h1.example.test').closest('a')).toHaveAttribute('href', 'https://h1.example.test')
    expect(screen.getByText('h2.example.test').closest('a')).toBeNull()
    expect(document.querySelector('a[href^="javascript:"]')).toBeNull()
    expect(screen.getByText('DNS')).toBeInTheDocument()
    const dnsPill = screen.getByText('DNS')
    expect(dnsPill).toHaveClass('rounded', 'border', 'border-border', 'px-1.5', 'py-0.5', 'font-mono', 'text-xs', 'tabular-nums')
    expect(dnsPill.className).not.toContain('w-12')
    expect(dnsPill.className).not.toContain('text-[10px]')
    expect(screen.getByText('h10.example.test')).toBeInTheDocument()
    expect(screen.queryByText('h11.example.test')).not.toBeInTheDocument()

    fireEvent.click(screen.getByRole('button', { name: 'Show all 12 hosts' }))
    expect(screen.getByText('h11.example.test')).toBeInTheDocument()
    expect(screen.getByText('h12.example.test')).toBeInTheDocument()

    fireEvent.click(screen.getByRole('button', { name: 'Show fewer' }))
    expect(screen.queryByText('h11.example.test')).not.toBeInTheDocument()
  })
})
