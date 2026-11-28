import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { afterEach, describe, expect, it, vi } from 'vitest'
import TargetDetail from './TargetDetail'
import { ProgramLogo } from '../components/ui/ProgramLogo'
import { ws } from '../lib/websocket'
import type { Asset, Subdomain, Target, TargetBountyHistory } from '../types'
function ok(data: unknown) {
  return new Response(JSON.stringify({ success: true, data }), {
    status: 200,
    headers: { 'Content-Type': 'application/json' },
  })
}

function pageResp<T>(data: T[], total: number, page = 1, limit = 200) {
  return new Response(JSON.stringify({ data, total, page, limit }), {
    status: 200,
    headers: { 'Content-Type': 'application/json' },
  })
}

function makeTarget(overrides: Partial<Target> = {}): Target {
  return {
    id: 't1',
    domain: 'example.com',
    name: 'Acme Program',
    kind: 'web',
    description: '',
    tags: [],
    priority: 'medium',
    notes: '',
    status: 'active',
    scan_status: 'idle',
    enabled_modules: [],
    last_scan_at: null,
    created_at: '2026-11-26T00:00:00Z',
    updated_at: '2026-11-26T00:00:00Z',
    subdomain_count: 700,
    alive_host_count: 350,
    finding_count: 0,
    monitor_enabled: false,
    monitor_interval_hours: 12,
    monitor_last_run: null,
    program_logo_url: 'https://cdn.example.com/logo.png',
    ...overrides,
  }
}

function makeSubdomains(start: number, count: number): Subdomain[] {
  return Array.from({ length: count }, (_, idx) => {
    const n = start + idx
    return {
      id: `sub-${n}`,
      target_id: 't1',
      subdomain: `host-${n}.example.com`,
      ip: '192.0.2.1',
      is_alive: true,
      status_code: 200,
      page_title: `Title ${n}`,
      has_https: true,
      has_http: false,
      response_time_ms: 42,
      technologies: [],
      server: 'nginx',
      framework: '',
      cdn: '',
      waf: '',
      source: 'dns',
      last_seen: '2026-11-27T00:00:00Z',
      created_at: '2026-11-27T00:00:00Z',
    }
  })
}

function renderTargetDetail(initialPath = '/targets/t1') {
  return render(
    <MemoryRouter initialEntries={[initialPath]}>
      <Routes>
        <Route path="/targets/:id" element={<TargetDetail />} />
      </Routes>
    </MemoryRouter>,
  )
}

function mockBaseEndpoints(
  onSubdomains: (url: URL, init?: RequestInit) => Promise<Response> | Response,
  targetOverrides: Partial<Target> = {},
  options?: {
    assets?: Asset[]
    bountyHistory?: TargetBountyHistory
    onRequest?: (url: URL, init?: RequestInit) => Response | Promise<Response> | null
  },
) {
  let targetState = makeTarget(targetOverrides)
  return vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const raw = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url
    const url = new URL(raw, 'http://localhost')
    const custom = options?.onRequest ? await options.onRequest(url, init) : null
    if (custom) return custom
    if (url.pathname === '/api/targets/t1') {
      if (init?.method === 'PUT') {
        const body = JSON.parse(String(init.body || '{}')) as Partial<Target>
        targetState = { ...targetState, ...body }
        return ok(undefined)
      }
      return ok(targetState)
    }
    if (url.pathname === '/api/targets/t1/graph') return ok({ attack_paths: [] })
    if (url.pathname === '/api/targets/t1/assets') return ok(options?.assets ?? [])
    if (url.pathname === '/api/targets/t1/bounty-history') {
      return ok(options?.bountyHistory ?? { revisions: [], events: [], has_linked_program: false })
    }
    if (url.pathname === '/api/bounty/programs') return ok({ programs: [], total: 0, page: 1, limit: 50 })
    if (url.pathname === '/api/targets/t1/subdomains') return onSubdomains(url, init)
    throw new Error(`Unexpected fetch: ${url.pathname}${url.search}`)
  })
}
afterEach(() => {
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
  vi.useRealTimers()
})

describe('ProgramLogo', () => {
  it('validates http(s) URLs, cleans wildcard initials, and falls back on image error', () => {
    const { rerender, container } = render(
      <ProgramLogo src="javascript:alert(1)" name="https://*.example.com" size="sm" />,
    )
    expect(container.querySelector('img')).toBeNull()
    expect(screen.getByText('E')).toBeInTheDocument()

    rerender(<ProgramLogo src="https://cdn.example.com/logo.png" name="Acme" size="md" />)
    const img = container.querySelector('img')
    expect(img).not.toBeNull()
    expect(img).toHaveAttribute('src', 'https://cdn.example.com/logo.png')
    expect(img).toHaveAttribute('referrerpolicy', 'no-referrer')

    fireEvent.error(img!)
    expect(container.querySelector('img')).toBeNull()
    expect(screen.getByText('A')).toBeInTheDocument()

    // A new valid src must clear the failed state and render the new image.
    rerender(<ProgramLogo src="https://cdn.example.com/new-logo.png" name="Acme" size="md" />)
    const recovered = container.querySelector('img')
    expect(recovered).not.toBeNull()
    expect(recovered).toHaveAttribute('src', 'https://cdn.example.com/new-logo.png')
  })
})

describe('TargetDetail server-paged Hosts tab', () => {
  it('renders Page 1 immediately without fetching page 2+, and appends on Load more using offset', async () => {
    const subdomainQueries: string[] = []
    const fetchMock = mockBaseEndpoints((url) => {
      subdomainQueries.push(url.search)
      const limit = Number(url.searchParams.get('limit') || '200')
      const offset = Number(url.searchParams.get('offset') || '0')
      return pageResp(makeSubdomains(offset, limit), 700, 1, limit)
    })
    vi.stubGlobal('fetch', fetchMock)

    const { container } = renderTargetDetail()

    await screen.findByText('Showing 200 of 700')
    expect(screen.getByText('host-0.example.com')).toBeInTheDocument()
    expect(screen.getByText('host-199.example.com')).toBeInTheDocument()
    expect(screen.queryByText('host-200.example.com')).not.toBeInTheDocument()
    expect(subdomainQueries).toEqual(['?limit=200&page=1'])

    const heroImg = container.querySelector('img[src="https://cdn.example.com/logo.png"]')
    expect(heroImg).not.toBeNull()

    fireEvent.click(screen.getByRole('button', { name: 'Load 200 more' }))
    await screen.findByText('Showing 400 of 700')
    expect(screen.getByText('host-200.example.com')).toBeInTheDocument()
    expect(screen.getByText('host-399.example.com')).toBeInTheDocument()
    expect(subdomainQueries).toEqual(['?limit=200&page=1', '?limit=200&offset=200'])
  }, 15000)

  it('streams Load all in 500-row chunks and aborts cleanly on Stop while keeping loaded rows', async () => {
    const subdomainQueries: string[] = []
    let abortedSecondChunk = false
    let resolvePendingChunk: (() => void) | null = null

    const fetchMock = mockBaseEndpoints((url, init) => {
      subdomainQueries.push(url.search)
      const limit = Number(url.searchParams.get('limit') || '200')
      const offset = Number(url.searchParams.get('offset') || '0')
      if (offset === 0) {
        return pageResp(makeSubdomains(0, 200), 1700, 1, limit)
      }
      if (offset === 200) {
        return pageResp(makeSubdomains(200, 500), 1700, 1, limit)
      }
      return new Promise<Response>((resolve, reject) => {
        const sig = init?.signal
        if (sig) {
          sig.addEventListener('abort', () => {
            abortedSecondChunk = true
            reject(new DOMException('Aborted', 'AbortError'))
          })
        }
        resolvePendingChunk = () => resolve(pageResp(makeSubdomains(700, 500), 1700, 1, limit))
      })
    })
    vi.stubGlobal('fetch', fetchMock)

    renderTargetDetail()

    await screen.findByText('Showing 200 of 1,700')
    fireEvent.click(screen.getByRole('button', { name: 'Load all' }))

    await screen.findByText('Loading all… 700 / 1,700')
    expect(subdomainQueries).toEqual([
      '?limit=200&page=1',
      '?limit=500&offset=200',
      '?limit=500&offset=700',
    ])

    fireEvent.click(screen.getByRole('button', { name: 'Stop' }))

    await waitFor(() => expect(abortedSecondChunk).toBe(true))
    await screen.findByText('Showing 700 of 1,700')
    expect(screen.getByText('host-699.example.com')).toBeInTheDocument()
    expect(resolvePendingChunk).not.toBeNull()
  }, 15000)

  it('preserves loaded rows (>200) on WS task_progress and shows non-destructive Refresh banner', async () => {
    const wsHandlers = new Map<string, Set<(payload: unknown) => void>>()
    vi.spyOn(ws, 'on').mockImplementation((type, handler) => {
      if (!wsHandlers.has(type)) wsHandlers.set(type, new Set())
      wsHandlers.get(type)!.add(handler)
      return () => wsHandlers.get(type)?.delete(handler)
    })

    const subdomainQueries: string[] = []
    const fetchMock = mockBaseEndpoints((url) => {
      subdomainQueries.push(url.search)
      const limit = Number(url.searchParams.get('limit') || '200')
      const offset = Number(url.searchParams.get('offset') || '0')
      return pageResp(makeSubdomains(offset, limit), 700, 1, limit)
    })
    vi.stubGlobal('fetch', fetchMock)

    renderTargetDetail()
    await screen.findByText('Showing 200 of 700')

    fireEvent.click(screen.getByRole('button', { name: 'Load 200 more' }))
    await screen.findByText('Showing 400 of 700')
    expect(subdomainQueries).toHaveLength(2)

    vi.useFakeTimers()
    act(() => {
      wsHandlers.get('task_progress')?.forEach(h =>
        h({ target_id: 't1', current_module: 'subdomain_enum' }),
      )
    })

    await act(async () => {
      await vi.advanceTimersByTimeAsync(3100)
    })

    expect(screen.getByText('Showing 400 of 700')).toBeInTheDocument()
    expect(screen.getByText('host-399.example.com')).toBeInTheDocument()
    expect(screen.getByText('New results available')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Refresh' })).toBeInTheDocument()
    expect(subdomainQueries).toHaveLength(2)
  }, 15000)

  it('skips a WS refresh while Load more is in flight so appended rows are not overwritten', async () => {
    const wsHandlers = new Map<string, Set<(payload: unknown) => void>>()
    vi.spyOn(ws, 'on').mockImplementation((type, handler) => {
      if (!wsHandlers.has(type)) wsHandlers.set(type, new Set())
      wsHandlers.get(type)!.add(handler)
      return () => wsHandlers.get(type)?.delete(handler)
    })

    let calls = 0
    let refreshFetches = 0
    let resolveLoadMore: ((res: Response) => void) | null = null
    const fetchMock = mockBaseEndpoints((url) => {
      calls += 1
      const limit = Number(url.searchParams.get('limit') || '200')
      if (calls === 1) return pageResp(makeSubdomains(0, 200), 700, 1, 200)
      if (calls > 1 && url.searchParams.has('page')) {
        refreshFetches += 1
        return pageResp(makeSubdomains(0, 200), 700, 1, limit)
      }
      return new Promise<Response>(resolve => {
        resolveLoadMore = resolve
      })
    })
    vi.stubGlobal('fetch', fetchMock)

    renderTargetDetail()
    await screen.findByText('Showing 200 of 700')

    fireEvent.click(screen.getByRole('button', { name: 'Load 200 more' }))
    expect(resolveLoadMore).not.toBeNull()

    vi.useFakeTimers()
    act(() => {
      wsHandlers.get('task_progress')?.forEach(h =>
        h({ target_id: 't1', current_module: 'subdomain_enum' }),
      )
    })
    await act(async () => {
      await vi.advanceTimersByTimeAsync(3100)
    })
    // With an append in flight the refresh must not fetch page 1 at all.
    expect(refreshFetches).toBe(0)

    await act(async () => {
      resolveLoadMore!(pageResp(makeSubdomains(200, 200), 700, 1, 200))
    })
    expect(screen.getByText('Showing 400 of 700')).toBeInTheDocument()
    expect(screen.getByText('host-399.example.com')).toBeInTheDocument()
  }, 15000)

  it('asks for confirmation before loading all when the server total exceeds 5,000', async () => {
    const fetchMock = mockBaseEndpoints((url) => {
      const limit = Number(url.searchParams.get('limit') || '200')
      const offset = Number(url.searchParams.get('offset') || '0')
      return pageResp(makeSubdomains(offset, limit), 6000, 1, limit)
    })
    vi.stubGlobal('fetch', fetchMock)

    renderTargetDetail()
    await screen.findByText('Showing 200 of 6,000')

    fireEvent.click(screen.getByRole('button', { name: 'Load all' }))
    expect(await screen.findByText(/5,000 rows/)).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Continue' })).toBeInTheDocument()

    fireEvent.click(screen.getByRole('button', { name: 'Cancel' }))
    expect(screen.getByRole('button', { name: 'Load all' })).toBeInTheDocument()
  }, 15000)

  it('clears a stale data error when a task_finished WS refresh recovers the tab', async () => {
    const wsHandlers = new Map<string, Set<(payload: unknown) => void>>()
    vi.spyOn(ws, 'on').mockImplementation((type, handler) => {
      if (!wsHandlers.has(type)) wsHandlers.set(type, new Set())
      wsHandlers.get(type)!.add(handler)
      return () => wsHandlers.get(type)?.delete(handler)
    })

    let subCalls = 0
    const fetchMock = mockBaseEndpoints(() => {
      subCalls += 1
      if (subCalls === 1) {
        return new Response(JSON.stringify({ error: 'transient failure' }), {
          status: 500,
          headers: { 'Content-Type': 'application/json' },
        })
      }
      return pageResp(makeSubdomains(0, 200), 700, 1, 200)
    })
    vi.stubGlobal('fetch', fetchMock)

    renderTargetDetail()
    await screen.findByRole('alert')
    expect(screen.getByText('transient failure')).toBeInTheDocument()

    await act(async () => {
      wsHandlers.get('task_finished')?.forEach(h => h({ target_id: 't1' }))
    })

    await screen.findByText('Showing 200 of 700')
    expect(screen.queryByRole('alert')).toBeNull()
  }, 15000)
})

describe('TargetDetail Assets NEW badge, Out-of-scope, and ProgramHistory', () => {
  const daysAgo = (d: number) => new Date(Date.now() - d * 24 * 60 * 60 * 1000).toISOString()

  function makeAsset(overrides: Partial<Asset> = {}): Asset {
    return {
      id: 'a1',
      target_id: 't1',
      name: '',
      value: 'app.example.com',
      kind: 'web',
      asset_type: 'domain',
      source: 'bounty:prog1',
      source_id: 'pa1',
      approval_status: 'approved',
      monitor_enabled: true,
      metadata: '',
      created_at: daysAgo(45),
      updated_at: daysAgo(45),
      ...overrides,
    }
  }

  it('shows 30-day NEW badge only for non-baseline Assets and hides Watch scope', async () => {
    const targetCreatedAt = daysAgo(45)
    const initialImportAsset = makeAsset({
      id: 'a-initial',
      value: 'initial.example.com',
      // Baseline rows are flagged by the backend at import time, regardless of
      // how long that import took. created_at alone must not trigger a badge.
      initial_import: 1,
      created_at: daysAgo(5),
    })
    const recentAsset = makeAsset({
      id: 'a-recent',
      value: 'recent.example.com',
      initial_import: 0,
      created_at: daysAgo(5),
    })
    const expiredAsset = makeAsset({
      id: 'a-expired',
      value: 'expired.example.com',
      initial_import: 0,
      created_at: daysAgo(31),
    })
    const pendingAsset = makeAsset({
      id: 'a-pending',
      value: 'pending.example.com',
      initial_import: 0,
      approval_status: 'pending',
      created_at: daysAgo(1),
    })

    const fetchMock = mockBaseEndpoints(
      () => pageResp([], 0),
      { created_at: targetCreatedAt, watch_only: true },
      { assets: [initialImportAsset, recentAsset, expiredAsset, pendingAsset] },
    )
    vi.stubGlobal('fetch', fetchMock)

    renderTargetDetail()

    await screen.findByText('initial.example.com')
    expect(screen.queryByText('Watch scope')).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Promote to Deep seed' })).not.toBeInTheDocument()

    const initialRow = screen.getByText('initial.example.com').closest('div')!.parentElement!
    const recentRow = screen.getByText('recent.example.com').closest('div')!.parentElement!
    const expiredRow = screen.getByText('expired.example.com').closest('div')!.parentElement!
    const pendingRow = screen.getByText('pending.example.com').closest('div')!.parentElement!

    expect(within(initialRow).queryByText('NEW')).not.toBeInTheDocument()
    expect(within(recentRow).getByText('NEW')).toBeInTheDocument()
    expect(within(expiredRow).queryByText('NEW')).not.toBeInTheDocument()
    expect(within(pendingRow).queryByText('NEW')).not.toBeInTheDocument()
  })

  it('renders Out-of-scope box with Program and Manual rules, add/delete, and no Scan button', async () => {
    const target = makeTarget({
      managed_exclusions: [{ program_id: 'prog1', pattern: '*.dev.example.com' }],
      exclude_scope: 'legacy.example.com',
    })
    const fetchMock = mockBaseEndpoints(
      () => pageResp([], 0),
      {},
      {
        onRequest: (url, init) => {
          if (url.pathname === '/api/targets/t1' && (!init?.method || init.method === 'GET')) {
            return ok(target)
          }
          if (url.pathname === '/api/targets/t1/exclude-scope') {
            const patterns = () => (target.exclude_scope || '').split(/[\n,]+/).map(s => s.trim()).filter(Boolean)
            if (init?.method === 'POST') {
              const { pattern } = JSON.parse(String(init.body || '{}')) as { pattern: string }
              const next = patterns()
              if (!next.some(p => p.toLowerCase() === pattern.toLowerCase())) next.push(pattern)
              target.exclude_scope = next.join('\n')
              return ok({ exclude_scope: target.exclude_scope, changed: true })
            }
            if (init?.method === 'DELETE') {
              const pattern = url.searchParams.get('pattern') || ''
              target.exclude_scope = patterns().filter(p => p.toLowerCase() !== pattern.toLowerCase()).join('\n')
              return ok({ exclude_scope: target.exclude_scope, changed: true })
            }
          }
          return null
        },
      },
    )
    vi.stubGlobal('fetch', fetchMock)

    renderTargetDetail()

    await screen.findByText('Out-of-scope')
    const oosCard = screen.getByText('Out-of-scope').closest('.card')! as HTMLElement
    expect(within(oosCard).getByText('*.dev.example.com')).toBeInTheDocument()
    expect(within(oosCard).getByText('Program')).toBeInTheDocument()
    expect(within(oosCard).getByText('legacy.example.com')).toBeInTheDocument()
    expect(within(oosCard).getByText('Manual')).toBeInTheDocument()
    expect(within(oosCard).queryByRole('button', { name: /scan/i })).not.toBeInTheDocument()

    fireEvent.change(within(oosCard).getByLabelText('Out-of-scope pattern'), {
      target: { value: 'staging.example.com' },
    })
    fireEvent.click(within(oosCard).getByRole('button', { name: 'Add' }))

    await waitFor(() => expect(within(oosCard).getByText('staging.example.com')).toBeInTheDocument())
    expect(fetchMock).toHaveBeenCalledWith(
      '/api/targets/t1/exclude-scope',
      expect.objectContaining({
        method: 'POST',
        body: JSON.stringify({ pattern: 'staging.example.com' }),
      }),
    )

    fireEvent.click(within(oosCard).getByRole('button', { name: 'Remove out-of-scope legacy.example.com' }))
    await waitFor(() => expect(within(oosCard).queryByText('legacy.example.com')).not.toBeInTheDocument())
  })

  it('renders ProgramHistory diff timeline, ignores rule events, and handles approval', async () => {
    const resolveMock = vi.fn(() => ok({ status: 'approved' }))
    const history: TargetBountyHistory = {
      has_linked_program: true,
      revisions: [
        {
          id: 'rev-1',
          program_id: 'prog1',
          program_name: 'Acme Bounty',
          provider: 'yeswehack',
          scope_hash: 'h2',
          prev_scope_hash: 'h1',
          added_count: 1,
          removed_count: 1,
          modified_count: 1,
          recorded_at: daysAgo(1),
          items: [
            {
              kind: 'added',
              identifier: 'new.example.com',
              asset_type: 'domain',
              in_scope: true,
              eligible_submission: true,
              eligible_bounty: true,
            },
            {
              kind: 'removed',
              identifier: 'old.example.com',
              asset_type: 'domain',
              in_scope: false,
              eligible_submission: false,
              eligible_bounty: false,
            },
            {
              kind: 'modified',
              identifier: 'api.example.com',
              asset_type: 'api',
              in_scope: true,
              eligible_submission: true,
              eligible_bounty: true,
              fields: [{ field: 'eligible_bounty', before: 'false', after: 'true' }],
            },
          ],
        },
      ],
      events: [
        {
          id: 'ev-1',
          target_id: 't1',
          program_id: 'prog1',
          program_asset_id: 'pa-new',
          event_type: 'added',
          identifier: 'new.example.com',
          old_json: '{}',
          new_json: '{}',
          status: 'pending',
          detected_at: daysAgo(1),
          resolved_at: null,
        },
        {
          id: 'ev-rule',
          target_id: 't1',
          program_id: 'prog1',
          program_asset_id: 'pa-rule',
          event_type: 'rule_added',
          identifier: '*.ignored-rule.example.com',
          old_json: '{}',
          new_json: '{}',
          status: 'pending',
          detected_at: daysAgo(1),
          resolved_at: null,
        },
      ],
    }

    const fetchMock = mockBaseEndpoints(
      () => pageResp([], 0),
      { watch_only: false },
      {
        bountyHistory: history,
        onRequest: (url, init) => {
          if (url.pathname === '/api/targets/t1/bounty-events/ev-1' && init?.method === 'POST') {
            return resolveMock()
          }
          return null
        },
      },
    )
    vi.stubGlobal('fetch', fetchMock)

    renderTargetDetail()

    await screen.findByText('Program history')
    expect(screen.getByText('+1 added')).toBeInTheDocument()
    expect(screen.getByText('-1 removed')).toBeInTheDocument()
    expect(screen.getByText('~1 modified')).toBeInTheDocument()
    expect(screen.getByText('new.example.com')).toBeInTheDocument()
    expect(screen.getByText('old.example.com')).toBeInTheDocument()
    expect(screen.getByText('api.example.com')).toBeInTheDocument()
    expect(screen.getByText('eligible_bounty:')).toBeInTheDocument()
    expect(screen.queryByText('*.ignored-rule.example.com')).not.toBeInTheDocument()

    fireEvent.click(screen.getByRole('button', { name: 'Approve' }))
    await waitFor(() => expect(resolveMock).toHaveBeenCalledTimes(1))
    expect(fetchMock).toHaveBeenCalledWith(
      '/api/targets/t1/bounty-events/ev-1',
      expect.objectContaining({
        method: 'POST',
        body: JSON.stringify({ decision: 'approve' }),
      }),
    )
  })

  it('shows Auto-approved badge in ProgramHistory for approved breadth additions', async () => {
    const history: TargetBountyHistory = {
      has_linked_program: true,
      revisions: [
        {
          id: 'rev-b1',
          program_id: 'prog1',
          program_name: 'Breadth Program',
          provider: 'hackerone',
          scope_hash: 'hb2',
          prev_scope_hash: 'hb1',
          added_count: 1,
          removed_count: 0,
          modified_count: 0,
          recorded_at: daysAgo(1),
          items: [
            {
              kind: 'added',
              identifier: 'auto.example.com',
              asset_type: 'domain',
              in_scope: true,
              eligible_submission: true,
              eligible_bounty: true,
            },
          ],
        },
      ],
      events: [
        {
          id: 'ev-b1',
          target_id: 't1',
          program_id: 'prog1',
          program_asset_id: 'pa-auto',
          event_type: 'added',
          identifier: 'auto.example.com',
          old_json: '{}',
          new_json: '{}',
          status: 'approved',
          detected_at: daysAgo(1),
          resolved_at: daysAgo(1),
        },
      ],
    }

    const fetchMock = mockBaseEndpoints(
      () => pageResp([], 0),
      { watch_only: true },
      { bountyHistory: history },
    )
    vi.stubGlobal('fetch', fetchMock)

    renderTargetDetail()

    await screen.findByText('Program history')
    expect(screen.getByText('auto.example.com')).toBeInTheDocument()
    // Approval source is not stored on scope events, so the UI must not claim
    // an event was auto-approved when an operator may have approved it manually.
    expect(screen.queryByText('Auto-approved')).not.toBeInTheDocument()
    expect(screen.getByText('Approved')).toBeInTheDocument()
  })
})
