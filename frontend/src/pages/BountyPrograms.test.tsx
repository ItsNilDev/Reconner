import { fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, describe, expect, it, vi } from 'vitest'
import BountyPrograms from './BountyPrograms'

function ok(data: unknown) {
  return new Response(JSON.stringify({ success: true, data }), {
    status: 200,
    headers: { 'Content-Type': 'application/json' },
  })
}

const program = {
  id: 'prog-1', provider: 'hackerone', external_id: 'e1', handle: 'acme', name: 'Acme Corp',
  url: 'https://hackerone.com/acme', logo_url: '', description: 'A test program.', status: 'live',
  program_type: 'bug_bounty', industry: 'tech', offers_bounties: true, open_scope: false, safe_harbor: 'full',
  asset_count: 5, in_scope_count: 5, wildcard_count: 1, scope_rank: 1, min_reward_cents: 10000, max_reward_cents: 500000,
  currency: 'USD', started_at: null, published_at: null, provider_updated_at: null, last_synced_at: null,
  detail_synced_at: null, details_loaded: true,
}
const program2 = { ...program, id: 'prog-2', external_id: 'e2', handle: 'beta', name: 'Beta Labs', url: 'https://hackerone.com/beta' }
const program3 = { ...program, id: 'prog-3', external_id: 'e3', handle: 'gamma', name: 'Gamma Program', url: 'https://hackerone.com/gamma' }

// Favoriting is the user-facing entry point for "watch this program"; the
// star must reflect real backend state (not just local optimism) and must
// send the right policy on toggle/change.
describe('BountyPrograms favoriting', () => {
  it('favorites a program, shows the policy selector, and updates the policy', async () => {
    let favorited = false
    let lastPolicy = ''
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input)
      const method = init?.method || 'GET'
      if (url.includes('/bounty/programs') && url.endsWith('/favorite') && method === 'POST') {
        const body = JSON.parse(String(init?.body))
        lastPolicy = body.auto_scan_policy
        favorited = true
        return ok({ status: 'favorited' })
      }
      if (url.includes('/bounty/favorites')) {
        return ok(favorited ? { 'prog-1': { program_id: 'prog-1', auto_scan_policy: lastPolicy || 'notify', watch_interval_hours: 12, created_at: '' } } : {})
      }
      if (url.includes('/bounty/status')) return ok([])
      if (url.includes('/bounty/programs')) return ok({ programs: [program], total: 1, page: 1, limit: 30 })
      return ok({})
    })
    vi.stubGlobal('fetch', fetchMock)
    const user = userEvent.setup()

    render(<MemoryRouter><BountyPrograms /></MemoryRouter>)
    await screen.findByText('Acme Corp')
    expect(screen.getByTitle(/Favorite —/)).toHaveTextContent('☆')

    await user.click(screen.getByTitle(/Favorite —/))
    await waitFor(() => expect(lastPolicy).toBe('notify'))

    await waitFor(() => expect(screen.getByText('★ watching')).toBeInTheDocument())
    expect(screen.getByTitle('Remove from favorites')).toHaveTextContent('★')

    const policySelect = screen.getByDisplayValue('Notify only')
    await user.selectOptions(policySelect, 'full_scan')
    await waitFor(() => expect(lastPolicy).toBe('full_scan'))
  })
})

describe('BountyPrograms card navigation and unified selection', () => {
  function getCard(name: string): HTMLElement {
    const card = screen.getByRole('heading', { name }).closest('.card-hover')
    expect(card).not.toBeNull()
    return card as HTMLElement
  }

  function expectCardRootNotButton(card: HTMLElement) {
    expect(card).not.toHaveAttribute('role')
    expect(card).not.toHaveAttribute('tabindex')
    expect(card).not.toHaveAttribute('aria-pressed')
  }

  function mockCatalog(favorited = true, programs = [program]) {
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input)
      if (url.includes('/bounty/favorites')) {
        return ok(favorited ? {
          'prog-1': { program_id: 'prog-1', auto_scan_policy: 'notify', watch_interval_hours: 12, created_at: '' },
        } : {})
      }
      if (url.includes('/bounty/status')) return ok([])
      if (url.includes('/bounty/programs/prog-')) {
        const id = url.split('/bounty/programs/')[1].split('?')[0]
        const match = programs.find(p => p.id === id) || programs[0]
        return ok({ ...match, assets: [] })
      }
      if (url.includes('/bounty/programs')) return ok({ programs, total: programs.length, page: 1, limit: 30 })
      return ok({})
    })
    vi.stubGlobal('fetch', fetchMock)
    return fetchMock
  }

  it('opens program detail by clicking anywhere on the card while keeping inner controls isolated', async () => {
    let policy = 'notify'
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input)
      if (url.includes('/bounty/favorites')) {
        return ok({ 'prog-1': { program_id: 'prog-1', auto_scan_policy: policy, watch_interval_hours: 12, created_at: '' } })
      }
      if (url.includes('/favorite')) {
        if (init?.method === 'POST') policy = JSON.parse(String(init.body)).auto_scan_policy || policy
        else policy = 'notify'
        return ok({ status: 'favorited' })
      }
      if (url.includes('/bounty/status')) return ok([])
      if (url.includes('/bounty/programs/prog-1')) return ok({ ...program, assets: [] })
      if (url.includes('/bounty/programs')) return ok({ programs: [program], total: 1, page: 1, limit: 30 })
      return ok({})
    })
    vi.stubGlobal('fetch', fetchMock)
    const user = userEvent.setup()
    render(<MemoryRouter><BountyPrograms /></MemoryRouter>)
    await screen.findByText('Acme Corp')

    const card = getCard('Acme Corp')
    expectCardRootNotButton(card)
    expect(card.textContent).not.toMatch(/\bSelect\b/)

    // Inner controls act on their own without opening the modal.
    await user.selectOptions(screen.getByDisplayValue('Notify only'), 'full_scan')
    await waitFor(() => expect(policy).toBe('full_scan'))
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()

    await user.click(screen.getByLabelText('Select Acme Corp'))
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
    expect(card).toHaveClass('ring-1', 'ring-accent')
    // Favorite and watching policy controls stay visible while selected.
    expect(screen.getByTitle('Remove from favorites')).toBeInTheDocument()
    expect(screen.getByText('★ watching')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Done' })).not.toBeInTheDocument()

    // Clicking the favorite button does not open the modal.
    await user.click(screen.getByTitle('Remove from favorites'))
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()

    // In selection mode, clicking the card body or title toggles selection instead of opening.
    await user.click(screen.getByText('A test program.'))
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
    expect(screen.queryByText('1 selected')).not.toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Select page' })).toBeInTheDocument()

    await user.click(screen.getByLabelText('Select Acme Corp'))
    await user.click(screen.getByText('Acme Corp'))
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
    expect(screen.queryByText('1 selected')).not.toBeInTheDocument()

    // Exiting selection mode restores click-to-open on the card body.
    await user.click(screen.getByLabelText('Select Acme Corp'))
    const bar = screen.getByRole('region', { name: 'Bulk actions' })
    await user.click(within(bar).getByRole('button', { name: 'Clear' }))
    await user.click(screen.getByText('A test program.'))
    await waitFor(() => expect(screen.getByRole('dialog', { name: 'Acme Corp' })).toBeInTheDocument())
  })

  it('supports Ctrl/Cmd+Click toggle, Shift+Click range select, Select page, Escape, Clear focus restore, and md logo', async () => {
    mockCatalog(false, [program, program2, program3])
    const user = userEvent.setup()
    render(<MemoryRouter><BountyPrograms /></MemoryRouter>)
    await screen.findByText('Acme Corp')

    const acmeCard = getCard('Acme Corp')
    const betaCard = getCard('Beta Labs')
    const gammaCard = getCard('Gamma Program')

    // md logo parity with project cards.
    const logo = acmeCard.querySelector('.w-10.h-10.rounded-xl')
    expect(logo).not.toBeNull()
    expect(logo).toHaveTextContent('A')

    // Ctrl+Click toggles selection without opening the program.
    fireEvent.click(acmeCard, { ctrlKey: true })
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
    expect(screen.getByText('1 selected')).toBeInTheDocument()
    expect(acmeCard).toHaveClass('ring-1', 'ring-accent')

    // Shift+Click selects range [Acme, Beta, Gamma].
    fireEvent.click(screen.getByLabelText('Select Gamma Program'), { shiftKey: true })
    expect(screen.getByText('3 selected')).toBeInTheDocument()
    expect(screen.getByLabelText('Select Beta Labs')).toBeChecked()
    expect(betaCard).toHaveClass('ring-1', 'ring-accent')
    expect(gammaCard).toHaveClass('ring-1', 'ring-accent')

    // Escape does not clear selection while bulk modal is open.
    await user.click(screen.getByRole('button', { name: 'Create projects' }))
    expect(screen.getByRole('dialog', { name: 'Create projects from selected programs' })).toBeInTheDocument()
    fireEvent.keyDown(document, { key: 'Escape' })
    expect(screen.queryByRole('dialog', { name: 'Create projects from selected programs' })).not.toBeInTheDocument()
    expect(screen.getByText('3 selected')).toBeInTheDocument()

    // Escape clears selection when no modal is open.
    fireEvent.keyDown(document, { key: 'Escape' })
    expect(screen.queryByRole('region', { name: 'Bulk actions' })).not.toBeInTheDocument()

    // Clicking a card body in selection mode toggles it; Shift+Click selects a range.
    fireEvent.click(acmeCard, { ctrlKey: true })
    expect(screen.getByText('1 selected')).toBeInTheDocument()
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
    fireEvent.click(within(gammaCard).getByText('A test program.'), { shiftKey: true })
    expect(screen.getByText('3 selected')).toBeInTheDocument()
    expect(screen.getByLabelText('Select Beta Labs')).toBeChecked()
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
    fireEvent.click(within(acmeCard).getByText('A test program.'))
    expect(screen.getByText('2 selected')).toBeInTheDocument()
    fireEvent.keyDown(document, { key: 'Escape' })

    // Select page selects all visible programs and Clear restores focus to Select page.
    await user.click(screen.getByRole('button', { name: 'Select page' }))
    expect(screen.getByText('3 selected')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Select page' })).not.toBeInTheDocument()

    await user.click(screen.getByRole('button', { name: 'Clear' }))
    expect(screen.queryByRole('region', { name: 'Bulk actions' })).not.toBeInTheDocument()
    await waitFor(() => expect(screen.getByRole('button', { name: 'Select page' })).toHaveFocus())
  })
})

describe('BountyPrograms bulk import selection', () => {
  afterEach(() => vi.useRealTimers())

  it('submits only the current page set, warns about hidden picks, and announces results', async () => {
    let bulkBody: { program_ids: string[] } | null = null
    vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const raw = String(input)
      const url = new URL(raw, 'http://localhost')
      if (url.pathname.includes('/bounty/favorites')) return ok({})
      if (url.pathname.includes('/bounty/status')) return ok([])
      if (url.pathname.includes('/bounty/projects/bulk')) {
        bulkBody = JSON.parse(String(init?.body))
        return ok({
          results: [
            { program_id: 'prog-3', program_name: 'Gamma Program', ok: true, assets: 3, skipped_network: 0, skipped_app_store: 0, skipped_invalid: 0 },
          ],
          created: 1, failed: 0, requested: 1,
        })
      }
      if (url.pathname.includes('/bounty/programs')) {
        const page = Number(url.searchParams.get('page') || '1')
        return ok({
          programs: page === 1 ? [program, program2] : [program3], total: 60, page, limit: 30,
          detail_index: { running: true, completed: 1, total: 2, pending: 1 },
        })
      }
      return ok({})
    }))
    const user = userEvent.setup()
    render(<MemoryRouter><BountyPrograms /></MemoryRouter>)
    await screen.findByText('Acme Corp')

    // Pick Acme on page 1, then move to page 2 without clearing the pick.
    await user.click(screen.getByLabelText('Select Acme Corp'))
    await user.click(screen.getByRole('button', { name: 'Next' }))
    await screen.findByText('Gamma Program')
    // The hidden pick is reported separately and excluded from the visible
    // count used by the bulk action.
    expect(screen.getByText('0 selected')).toBeInTheDocument()
    expect(screen.getByText(/1 selected program is hidden or stale/)).toBeInTheDocument()

    // Background polling prunes the hidden pick.
    await waitFor(() => expect(screen.queryByText(/hidden or stale/)).not.toBeInTheDocument(), { timeout: 6000 })

    // Only the visible page-2 program is submitted.
    await user.click(screen.getByLabelText('Select Gamma Program'))
    await user.click(screen.getByRole('button', { name: 'Create projects' }))
    await user.click(screen.getByRole('button', { name: 'Create 1 project(s)' }))
    await waitFor(() => expect(bulkBody?.program_ids).toEqual(['prog-3']))

    const heading = screen.getByRole('heading', { name: 'Import results' })
    expect(heading).toHaveAttribute('aria-live', 'polite')
    expect(heading).toHaveFocus()

    // Back clears the picks so the same import cannot run twice by accident.
    await user.click(screen.getByRole('button', { name: 'Back' }))
    expect(screen.queryByRole('region', { name: 'Bulk actions' })).not.toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Create 0 project(s)' })).toBeDisabled()
  }, 15000)
})

describe('BountyPrograms canonical selection across filter and page changes', () => {
  it('clears picks on a filter change but keeps them (hidden) on a page change, submitting only the current page', async () => {
    const bugcrowdGamma = { ...program3, provider: 'bugcrowd' }
    const bugcrowdDelta = { ...program, id: 'prog-4', external_id: 'e4', handle: 'delta', name: 'Delta Labs', provider: 'bugcrowd' }
    let bulkBody: { program_ids: string[] } | null = null
    vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = new URL(String(input), 'http://localhost')
      if (url.pathname.includes('/bounty/favorites')) return ok({})
      if (url.pathname.includes('/bounty/status')) return ok([])
      if (url.pathname.includes('/bounty/projects/bulk')) {
        bulkBody = JSON.parse(String(init?.body))
        return ok({ results: [{ program_id: 'prog-4', program_name: 'Delta Labs', ok: true, assets: 2 }], created: 1, failed: 0, requested: 1 })
      }
      if (url.pathname.includes('/bounty/programs')) {
        const page = Number(url.searchParams.get('page') || '1')
        const provider = url.searchParams.get('provider')
        const programs = provider === 'bugcrowd'
          ? (page === 1 ? [bugcrowdGamma] : [bugcrowdDelta])
          : (page === 1 ? [program, program2] : [bugcrowdGamma])
        return ok({ programs, total: 60, page, limit: 30 })
      }
      return ok({})
    }))
    const user = userEvent.setup()
    render(<MemoryRouter><BountyPrograms /></MemoryRouter>)
    await screen.findByText('Acme Corp')

    await user.click(screen.getByLabelText('Select Acme Corp'))
    expect(screen.getByText('1 selected')).toBeInTheDocument()

    // A filter change resets to page 1 and drops picks: the banner disappears.
    await user.selectOptions(screen.getByDisplayValue('All platforms'), 'bugcrowd')
    await screen.findByText('Gamma Program')
    await waitFor(() => expect(screen.queryByRole('region', { name: 'Bulk actions' })).not.toBeInTheDocument())

    // A page change keeps the pick for review, warns that it is hidden, and
    // excludes it from the visible canonical set that gets submitted.
    await user.click(screen.getByLabelText('Select Gamma Program'))
    expect(screen.getByText('1 selected')).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Next' }))
    await screen.findByText('Delta Labs')
    expect(screen.getByText(/1 selected program is hidden or stale/)).toBeInTheDocument()
    expect(screen.getByText('0 selected')).toBeInTheDocument()
    await user.click(screen.getByLabelText('Select Delta Labs'))
    await user.click(screen.getByRole('button', { name: 'Create projects' }))
    await user.click(screen.getByRole('button', { name: 'Create 1 project(s)' }))
    await waitFor(() => expect(bulkBody?.program_ids).toEqual(['prog-4']))
  }, 15000)
})

describe('BountyPrograms collapsible filters and detail patching', () => {
  afterEach(() => vi.unstubAllGlobals())
  it('collapses secondary filters by default, shows active badge, and patches opened program without refetching list', async () => {
    let listCalls = 0
    let detailCalls = 0
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input)
      if (url.includes('/bounty/favorites')) return ok({})
      if (url.includes('/bounty/status')) return ok([])
      if (url.includes('/bounty/programs/prog-1')) {
        detailCalls++
        return ok({ ...program, in_scope_count: 9, assets: [] })
      }
      if (url.includes('/bounty/programs')) {
        listCalls++
        return ok({ programs: [program], total: 1, page: 1, limit: 30 })
      }
      return ok({})
    })
    vi.stubGlobal('fetch', fetchMock)
    const user = userEvent.setup()

    render(<MemoryRouter><BountyPrograms /></MemoryRouter>)
    await screen.findByText('Acme Corp')

    // Secondary filter is collapsed initially.
    expect(screen.queryByPlaceholderText('Min assets')).not.toBeInTheDocument()

    // Opening More filters reveals secondary inputs and tracks active count.
    await user.click(screen.getByRole('button', { name: /More filters/ }))
    const minAssets = screen.getByPlaceholderText('Min assets')
    await user.type(minAssets, '3')
    expect(screen.getByRole('button', { name: /More filters/ })).toHaveTextContent('1')

    // Wait for debounced list reload from filter change, then open program detail.
    await waitFor(() => expect(listCalls).toBeGreaterThanOrEqual(2))
    const callsBeforeOpen = listCalls
    await user.click(screen.getByText('Acme Corp'))
    await waitFor(() => expect(detailCalls).toBe(1))
    expect(listCalls).toBe(callsBeforeOpen)
  })
})
