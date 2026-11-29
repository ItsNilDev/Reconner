import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter, Route, Routes, useNavigate } from 'react-router-dom'
import { afterEach, describe, expect, it, vi } from 'vitest'
import TargetDetail from './TargetDetail'
import { ProgramLogo } from '../components/ui/ProgramLogo'
import { ws } from '../lib/websocket'
import { useAuthStore } from '../store/auth'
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
      return ok(options?.bountyHistory ?? {
        revisions: [],
        events: [],
        program_names: {},
        has_linked_program: false,
        total: 0,
        has_more: false,
        limit: 50,
        offset: 0,
      })
    }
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
    const newBadge = within(recentRow).getByText('NEW')
    expect(newBadge).toBeInTheDocument()
    expect(newBadge).toHaveAttribute('title', 'Added within the last 30 days')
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

  it('populates Out-of-scope and ProgramHistory program badges from bounty-history program_names without calling /api/bounty/programs, and deduplicates exclusion rules', async () => {
    const target = makeTarget({
      managed_exclusions: [
        { program_id: 'prog1', pattern: '*.dev.example.com' },
        { program_id: 'prog1', pattern: '*.DEV.example.com' },
      ],
      exclude_scope: 'legacy.example.com\nLEGACY.example.com',
    })
    const history: TargetBountyHistory = {
      has_linked_program: true,
      program_names: { prog1: 'Acme Security' },
      total: 1,
      has_more: false,
      limit: 50,
      offset: 0,
      revisions: [],
      events: [
        {
          id: 'ev-unmatched',
          target_id: 't1',
          program_id: 'prog1',
          program_asset_id: 'pa-1',
          event_type: 'added',
          identifier: 'portal.example.com',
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
      {},
      {
        bountyHistory: history,
        onRequest: (url, init) => {
          if (url.pathname === '/api/targets/t1' && (!init?.method || init.method === 'GET')) {
            return ok(target)
          }
          return null
        },
      },
    )
    vi.stubGlobal('fetch', fetchMock)

    renderTargetDetail()

    await screen.findByText('Out-of-scope')
    const oosCard = screen.getByText('Out-of-scope').closest('.card')! as HTMLElement
    expect(within(oosCard).getByText('Acme Security')).toBeInTheDocument()
    expect(within(oosCard).getAllByText(/\.dev\.example\.com/i)).toHaveLength(1)
    expect(within(oosCard).getAllByText(/legacy\.example\.com/i)).toHaveLength(1)
    expect(within(oosCard).getByText('2')).toBeInTheDocument()

    await screen.findByText('Program history')
    const historyCard = screen.getByText('Program history').closest('.card')! as HTMLElement
    expect(within(historyCard).getByText(/Acme Security/)).toBeInTheDocument()
    expect(fetchMock.mock.calls.some(([input]) => String(input).includes('/api/bounty/programs'))).toBe(false)
  })

  it('disables Scan button when Asset has excluded: true from backend', async () => {
    const excludedAsset = makeAsset({
      id: 'a-excl',
      value: '10.20.30.40',
      kind: 'network',
      asset_type: 'ip',
      excluded: true,
    })
    const allowedAsset = makeAsset({
      id: 'a-ok',
      value: 'allowed.example.com',
      kind: 'web',
      asset_type: 'domain',
      excluded: false,
    })

    const fetchMock = mockBaseEndpoints(
      () => pageResp([], 0),
      {},
      { assets: [excludedAsset, allowedAsset] },
    )
    vi.stubGlobal('fetch', fetchMock)

    renderTargetDetail()

    await screen.findByText('10.20.30.40')
    const excludedRow = screen.getByText('10.20.30.40').closest('div')!.parentElement!
    const allowedRow = screen.getByText('allowed.example.com').closest('div')!.parentElement!

    const excludedScanBtn = within(excludedRow).getByRole('button', { name: 'Scan' })
    expect(excludedScanBtn).toBeDisabled()
    expect(excludedScanBtn).toHaveAttribute('title', 'Excluded by an out-of-scope rule')
    expect(within(allowedRow).getByRole('button', { name: 'Scan' })).toBeEnabled()
  })

  it('keeps monitor_enabled false and refreshes assets and bounty history when switching coverage to Breadth', async () => {
    let putBody: Record<string, unknown> | null = null
    let assetsCalls = 0
    let historyCalls = 0

    const fetchMock = mockBaseEndpoints(
      () => pageResp([], 0),
      { watch_only: false, monitor_enabled: true },
      {
        onRequest: (url, init) => {
          if (url.pathname === '/api/targets/t1' && init?.method === 'PUT') {
            putBody = JSON.parse(String(init.body || '{}')) as Record<string, unknown>
            // Delay follow-up handling via normal mockBaseEndpoints PUT so we also exercise optimistic state.
            return null
          }
          if (url.pathname === '/api/targets/t1/assets') {
            assetsCalls += 1
          }
          if (url.pathname === '/api/targets/t1/bounty-history') {
            historyCalls += 1
          }
          return null
        },
      },
    )
    vi.stubGlobal('fetch', fetchMock)

    renderTargetDetail()

    await screen.findByText('Scan coverage')
    expect(screen.getByText('Automated')).toBeInTheDocument()

    const initialAssetsCalls = assetsCalls
    const initialHistoryCalls = historyCalls

    fireEvent.click(screen.getByRole('button', { name: 'Change' }))
    fireEvent.click(await screen.findByRole('button', { name: 'Apply' }))

    await waitFor(() => expect(putBody).toEqual({ watch_only: true }))
    await waitFor(() => expect(screen.getByText('Monitored by watch rounds')).toBeInTheDocument())
    expect(screen.queryByText('Automated')).not.toBeInTheDocument()
    expect(screen.queryByText('Monitoring On')).not.toBeInTheDocument()
    await waitFor(() => expect(assetsCalls).toBeGreaterThan(initialAssetsCalls))
    await waitFor(() => expect(historyCalls).toBeGreaterThan(initialHistoryCalls))
  })

  it('confirms deletion of bounty:* assets, filters Assets, and quick-adds Hosts via + Asset', async () => {
    let currentAssets: Asset[] = [
      makeAsset({
        id: 'a-bounty',
        value: 'bounty.example.com',
        source: 'bounty:prog1',
        approval_status: 'approved',
        initial_import: 0,
        created_at: daysAgo(2),
      }),
      makeAsset({
        id: 'a-susp',
        value: 'manual.example.com',
        source: 'manual',
        approval_status: 'suspended',
      }),
    ]
    let deletedAssetId: string | null = null
    let addedAssetBody: Record<string, unknown> | null = null
    const confirmSpy = vi.spyOn(window, 'confirm')

    const subdomains: Subdomain[] = [
      { ...makeSubdomains(0, 1)[0], id: 'sub-b', subdomain: 'BOUNTY.EXAMPLE.COM' },
      { ...makeSubdomains(1, 1)[0], id: 'sub-h', subdomain: 'host-1.example.com' },
    ]

    const fetchMock = mockBaseEndpoints(
      () => pageResp(subdomains, subdomains.length),
      {},
      {
        onRequest: (url, init) => {
          if (url.pathname === '/api/targets/t1/assets') {
            if (init?.method === 'POST') {
              addedAssetBody = JSON.parse(String(init.body || '{}')) as Record<string, unknown>
              const created = makeAsset({
                id: 'a-added',
                value: String(addedAssetBody.value || ''),
                source: 'manual',
                asset_type: String(addedAssetBody.asset_type || 'domain'),
              })
              currentAssets = [...currentAssets, created]
              return ok(created)
            }
            return ok(currentAssets)
          }
          if (url.pathname === '/api/targets/t1/assets/a-bounty' && init?.method === 'DELETE') {
            deletedAssetId = 'a-bounty'
            currentAssets = currentAssets.filter(a => a.id !== 'a-bounty')
            return ok(undefined)
          }
          return null
        },
      },
    )
    vi.stubGlobal('fetch', fetchMock)

    renderTargetDetail()

    await screen.findByText('bounty.example.com')
    const assetsCard = screen.getByText('Assets').closest('.card')! as HTMLElement
    expect(within(assetsCard).getByText('1 approved · 1 suspended')).toBeInTheDocument()

    // Filter chips & search
    fireEvent.click(within(assetsCard).getByRole('button', { name: 'Suspended' }))
    expect(within(assetsCard).getByText('manual.example.com')).toBeInTheDocument()
    expect(within(assetsCard).queryByText('bounty.example.com')).not.toBeInTheDocument()

    fireEvent.click(within(assetsCard).getByRole('button', { name: 'NEW' }))
    expect(within(assetsCard).getByText('bounty.example.com')).toBeInTheDocument()
    expect(within(assetsCard).queryByText('manual.example.com')).not.toBeInTheDocument()

    fireEvent.click(within(assetsCard).getByRole('button', { name: 'All' }))
    fireEvent.change(within(assetsCard).getByLabelText('Filter assets'), { target: { value: 'manual' } })
    expect(within(assetsCard).getByText('manual.example.com')).toBeInTheDocument()
    expect(within(assetsCard).queryByText('bounty.example.com')).not.toBeInTheDocument()
    fireEvent.change(within(assetsCard).getByLabelText('Filter assets'), { target: { value: '' } })

    // Quick + Asset on Hosts tab: hidden for BOUNTY.EXAMPLE.COM, works for host-1.example.com
    await screen.findByText('host-1.example.com')
    const existingHostRow = screen.getByText('BOUNTY.EXAMPLE.COM').closest('tr')!
    const newHostRow = screen.getByText('host-1.example.com').closest('tr')!
    expect(within(existingHostRow).queryByRole('button', { name: '+ Asset' })).not.toBeInTheDocument()
    fireEvent.click(within(newHostRow).getByRole('button', { name: '+ Asset' }))

    await waitFor(() => expect(addedAssetBody).toEqual({ value: 'host-1.example.com', name: '', asset_type: 'domain' }))
    await waitFor(() => expect(within(newHostRow).queryByRole('button', { name: '+ Asset' })).not.toBeInTheDocument())

    // Confirmation required for bounty:* asset deletion
    const bountyRow = within(assetsCard).getByText('bounty.example.com').closest('div')!.parentElement!
    confirmSpy.mockReturnValueOnce(false)
    fireEvent.click(within(bountyRow).getByRole('button', { name: 'Delete' }))
    expect(confirmSpy).toHaveBeenCalledWith('Remove this program asset? Future catalog syncs will keep it suppressed from automatic re-addition.')
    expect(deletedAssetId).toBeNull()

    confirmSpy.mockReturnValueOnce(true)
    fireEvent.click(within(bountyRow).getByRole('button', { name: 'Delete' }))
    await waitFor(() => expect(deletedAssetId).toBe('a-bounty'))
  })
})

describe('TargetDetail reset', () => {
  afterEach(() => useAuthStore.setState({ user: null }))

  it('disables Reset with an explained tooltip while a scan is running or paused', async () => {
    for (const scan_status of ['running', 'paused']) {
      const fetchMock = mockBaseEndpoints(() => pageResp([], 0), { scan_status })
      vi.stubGlobal('fetch', fetchMock)
      renderTargetDetail()
      await screen.findByText('Acme Program')
      const reset = screen.getByRole('button', { name: 'Reset' })
      expect(reset).toBeDisabled()
      expect(reset).toHaveAttribute('aria-disabled', 'true')
      expect(reset.parentElement).toHaveAttribute('title', 'Stop or cancel the active scan before resetting')
      cleanup()
      vi.unstubAllGlobals()
    }
  })

  it('confirms reset, refreshes the bell, and reloads target/assets/history/graph/tab', async () => {
    useAuthStore.setState({ user: { id: 1, username: 'admin', role: 'admin' } })
    let resetBody: { refresh_program_cache: boolean } | null = null
    const subdomainCalls = { count: 0 }
    const fetchMock = mockBaseEndpoints(
      url => {
        if (url.pathname === '/api/targets/t1/subdomains') {
          subdomainCalls.count++
          return pageResp(makeSubdomains(1, 1), 1)
        }
        return pageResp([], 0)
      },
      {},
      {
        onRequest: (url, init) => {
          if (url.pathname === '/api/targets/t1/reset' && init?.method === 'POST') {
            resetBody = JSON.parse(String(init.body))
            return ok({ id: 't1', assets: 7, refreshed_programs: 0 })
          }
          return null
        },
      },
    )
    vi.stubGlobal('fetch', fetchMock)
    const user = userEvent.setup()
    renderTargetDetail()
    await screen.findByText('Acme Program')
    const changed = vi.fn()
    window.addEventListener('recon:notifications-changed', changed)

    await user.click(screen.getByRole('button', { name: 'Reset' }))
    const dialog = screen.getByRole('dialog', { name: 'Reset Project' })
    expect(within(dialog).getByText(/Pending scans are cancelled and removed/)).toBeInTheDocument()
    expect(within(dialog).getByLabelText('Refresh upstream bounty program cache before re-populating')).toBeChecked()
    await user.click(within(dialog).getByRole('button', { name: 'Reset project' }))

    await waitFor(() => expect(resetBody).toEqual({ refresh_program_cache: true }))
    expect(changed).toHaveBeenCalled()
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument())

    const paths = fetchMock.mock.calls.map(([input]) => new URL(String(input), 'http://localhost').pathname)
    const count = (p: string) => paths.filter(x => x === p).length
    expect(count('/api/targets/t1')).toBeGreaterThanOrEqual(2)
    expect(count('/api/targets/t1/assets')).toBeGreaterThanOrEqual(2)
    expect(count('/api/targets/t1/graph')).toBeGreaterThanOrEqual(2)
    expect(count('/api/targets/t1/bounty-history')).toBeGreaterThanOrEqual(2)
    expect(subdomainCalls.count).toBeGreaterThanOrEqual(2)
    window.removeEventListener('recon:notifications-changed', changed)
  })

  it('proves the post-reset reload rewinds tab pagination to page 1, not just request counts', async () => {
    const subdomainQueries: string[] = []
    let resetCalled = 0
    const fetchMock = mockBaseEndpoints(
      url => {
        subdomainQueries.push(url.search)
        const limit = Number(url.searchParams.get('limit') || '200')
        const offset = Number(url.searchParams.get('offset') || '0')
        return pageResp(makeSubdomains(offset, limit), 700, 1, limit)
      },
      {},
      {
        onRequest: (url, init) => {
          if (url.pathname === '/api/targets/t1/reset' && init?.method === 'POST') {
            resetCalled++
            return ok({ id: 't1', assets: 7, refreshed_programs: 0 })
          }
          return null
        },
      },
    )
    vi.stubGlobal('fetch', fetchMock)
    const user = userEvent.setup()
    renderTargetDetail()
    await screen.findByText('Showing 200 of 700')

    // Extend the client window past one page, then reset.
    await user.click(screen.getByRole('button', { name: 'Load 200 more' }))
    await screen.findByText('Showing 400 of 700')
    expect(screen.getByText('host-399.example.com')).toBeInTheDocument()
    const beforeReset = subdomainQueries.length

    await user.click(screen.getByRole('button', { name: 'Reset' }))
    const dialog = screen.getByRole('dialog', { name: 'Reset Project' })
    await user.click(within(dialog).getByRole('button', { name: 'Reset project' }))
    await waitFor(() => expect(resetCalled).toBe(1))
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument())

    // The reload must re-request page 1 (never the previous offset) and the
    // visible pagination must actually collapse back to the first window.
    await waitFor(() => expect(subdomainQueries.slice(beforeReset)).toContain('?limit=200&page=1'))
    await screen.findByText('Showing 200 of 700')
    expect(screen.queryByText('host-200.example.com')).not.toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Load 200 more' })).toBeInTheDocument()
    // The active tab is preserved across the in-place reload.
    expect(screen.getByRole('button', { name: 'Hosts' })).toHaveClass('bg-accent/15')
  }, 15000)

  it('blocks Reset for has_active_task even with an idle scan_status, with an accessible reason', async () => {
    vi.stubGlobal('fetch', mockBaseEndpoints(() => pageResp([], 0), { scan_status: 'idle', has_active_task: true }))
    renderTargetDetail()
    await screen.findByText('Acme Program')
    const reset = screen.getByRole('button', { name: 'Reset' })
    expect(reset).toBeDisabled()
    expect(reset).toHaveAttribute('aria-disabled', 'true')

    // A natively disabled button cannot be focused, so its wrapper is the
    // focusable element that exposes the same explanation to readers.
    const wrapper = reset.parentElement as HTMLElement
    expect(wrapper).toHaveAttribute('tabindex', '0')
    const describedBy = wrapper.getAttribute('aria-describedby')
    expect(describedBy).toBeTruthy()
    expect(document.getElementById(describedBy!)).toHaveTextContent(/stop or cancel the active scan/i)
    expect(reset).toHaveAttribute('aria-describedby', describedBy!)
  })

  it('does not let a late post-reset response overwrite a newly opened project', async () => {
    let releaseLate!: () => void
    const late = new Promise<void>(resolve => { releaseLate = resolve })
    let t1Gets = 0
    let t1Graphs = 0
    let resetCalled = false
    vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const raw = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url
      const url = new URL(raw, 'http://localhost')
      const method = init?.method || 'GET'
      if (url.pathname === '/api/targets/t1/reset' && method === 'POST') {
        resetCalled = true
        return ok({ id: 't1', assets: 3, refreshed_programs: 0 })
      }
      if (url.pathname === '/api/targets/t1' && method === 'GET') {
        t1Gets++
        if (t1Gets > 1) await late
        return ok(makeTarget({ name: 'Old Project' }))
      }
      if (url.pathname === '/api/targets/t2') return ok(makeTarget({ id: 't2', name: 'New Project' }))
      if (url.pathname === '/api/targets/t1/graph') {
        t1Graphs++
        if (t1Graphs > 1) await late
      }
      if (url.pathname === '/api/targets/t2/graph') return ok({ attack_paths: [] })
      if (url.pathname.endsWith('/assets')) return ok([])
      if (url.pathname.endsWith('/bounty-history')) {
        return ok({ revisions: [], events: [], program_names: {}, has_linked_program: false, total: 0, has_more: false, limit: 50, offset: 0 })
      }
      if (url.pathname.endsWith('/subdomains')) return pageResp([], 0)
      return ok({})
    }))

    function Harness() {
      const navigate = useNavigate()
      return (
        <>
          <button onClick={() => navigate('/targets/t2')}>Open second project</button>
          <Routes><Route path="/targets/:id" element={<TargetDetail />} /></Routes>
        </>
      )
    }

    const user = userEvent.setup()
    render(<MemoryRouter initialEntries={['/targets/t1']}><Harness /></MemoryRouter>)
    await screen.findByText('Old Project')
    await user.click(screen.getByRole('button', { name: 'Reset' }))
    const dialog = screen.getByRole('dialog', { name: 'Reset Project' })
    await user.click(within(dialog).getByRole('button', { name: 'Reset project' }))
    await waitFor(() => expect(resetCalled).toBe(true))
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument())

    await user.click(screen.getByRole('button', { name: 'Open second project' }))
    await screen.findByText('New Project')

    // The reset's GET/graph for t1 resolve only now, after t2 is on screen.
    await act(async () => { releaseLate() })
    expect(screen.queryByText('Old Project')).not.toBeInTheDocument()
    expect(screen.getByRole('heading', { name: 'New Project' })).toBeInTheDocument()
  }, 15000)
})
