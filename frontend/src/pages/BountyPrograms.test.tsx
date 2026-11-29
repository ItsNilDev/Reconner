import { fireEvent, render, screen, waitFor } from '@testing-library/react'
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

describe('BountyPrograms selection mode', () => {
  // The card root is a button only while selecting, so find it structurally
  // when asserting its normal-mode state.
  function getCard(name: string): HTMLElement {
    const card = screen.getByRole('heading', { name }).closest('.card-hover')
    expect(card).not.toBeNull()
    return card as HTMLElement
  }

  function expectNormalCard(card: HTMLElement) {
    expect(card).not.toHaveAttribute('role')
    expect(card).not.toHaveAttribute('tabindex')
    expect(card).not.toHaveAttribute('aria-pressed')
  }

  function expectSelectableCard(card: HTMLElement, pressed: boolean) {
    expect(card).toHaveAttribute('role', 'button')
    expect(card).toHaveAttribute('tabindex', '0')
    expect(card).toHaveAttribute('aria-pressed', pressed ? 'true' : 'false')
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
      if (url.includes('/bounty/programs')) return ok({ programs, total: programs.length, page: 1, limit: 30 })
      return ok({})
    })
    vi.stubGlobal('fetch', fetchMock)
    return fetchMock
  }

  it('enters mode from the checkbox, toggles the whole card, and exits on last-card reclick', async () => {
    mockCatalog()
    const user = userEvent.setup()
    render(<MemoryRouter><BountyPrograms /></MemoryRouter>)
    await screen.findByText('Acme Corp')

    const card = getCard('Acme Corp')
    expectNormalCard(card)
    // Normal mode keeps a real open button as the keyboard navigation control.
    expect(screen.getByText('View scope →').closest('button')).toBeInTheDocument()

    await user.click(screen.getByLabelText('Select Acme Corp'))
    expect(screen.getByText('program selected for bulk import')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Acme Corp program card' })).toBe(card)
    expectSelectableCard(card, true)
    // A single toggle from the checkbox/label; the card must not also toggle.
    expect(screen.queryByText('0 program selected for bulk import')).not.toBeInTheDocument()

    // In selection mode secondary actions are suppressed and the open target
    // is a plain element — a click toggles rather than opening the program.
    expect(screen.queryByTitle(/Favorite —/)).not.toBeInTheDocument()
    expect(screen.getByText('View scope →').closest('button')).toBeNull()
    await user.click(card)
    expect(screen.queryByText(/program(s)? selected for bulk import/)).not.toBeInTheDocument()
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
    expectNormalCard(card)

    // Select page is another entry point into whole-card mode.
    await user.click(screen.getByRole('button', { name: 'Select page' }))
    expectSelectableCard(card, true)
    await user.click(screen.getByRole('button', { name: 'Deselect visible' }))
    expectSelectableCard(card, false)
  })

  it('handles both Enter and Space on the card root only while selecting', async () => {
    mockCatalog(false, [program, program2])
    const user = userEvent.setup()
    render(<MemoryRouter><BountyPrograms /></MemoryRouter>)
    await screen.findByText('Acme Corp')
    const card = getCard('Acme Corp')

    // Normal mode: no button semantics, no click/keyboard navigation on the
    // root; the inner open button is the only navigation control.
    expectNormalCard(card)
    const openButton = screen.getAllByText('View scope →')[0].closest('button') as HTMLElement
    expect(openButton.tagName).toBe('BUTTON')
    fireEvent.keyDown(card, { key: 'Enter' })
    fireEvent.keyDown(card, { key: ' ' })
    await user.click(card)
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()

    await user.click(screen.getByLabelText('Select Acme Corp'))
    await user.click(screen.getByLabelText('Select Beta Labs'))
    expectSelectableCard(card, true)
    card.focus()
    fireEvent.keyDown(card, { key: 'Enter' })
    // With two picked, Enter only unpicks this card and stays in picking mode.
    expect(screen.getByText('program selected for bulk import')).toBeInTheDocument()
    expectSelectableCard(card, false)

    const betaCard = getCard('Beta Labs')
    betaCard.focus()
    fireEvent.keyDown(betaCard, { key: ' ' })
    // Space unpicked the final program and exited picking mode.
    expect(screen.queryByText(/program(s)? selected for bulk import/)).not.toBeInTheDocument()
    expectNormalCard(betaCard)
  })

  it('keeps Done reachable with an empty selection and stops propagation on inner controls', async () => {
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
      if (url.includes('/bounty/programs')) return ok({ programs: [program], total: 1, page: 1, limit: 30 })
      return ok({})
    })
    vi.stubGlobal('fetch', fetchMock)
    const user = userEvent.setup()
    render(<MemoryRouter><BountyPrograms /></MemoryRouter>)
    await screen.findByText('Acme Corp')

    // Favorite button and policy select act on their own, without opening the
    // program detail modal (stopPropagation on every inner control).
    await user.selectOptions(screen.getByDisplayValue('Notify only'), 'full_scan')
    await waitFor(() => expect(policy).toBe('full_scan'))
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
    await user.click(screen.getByTitle('Remove from favorites'))
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()

    await user.click(screen.getByRole('button', { name: 'Select page' }))
    await user.click(screen.getByRole('button', { name: 'Deselect visible' }))
    // The mode bar survives an empty selection so Done is never unreachable.
    expect(screen.getByRole('button', { name: 'Done' })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Clear selection' })).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Done' }))
    expect(screen.queryByRole('button', { name: 'Done' })).not.toBeInTheDocument()

    // Enlarged checkbox and md logo parity with the project card. Scope both
    // to the program's own card so a differently-purposed md chip cannot
    // satisfy the logo assertion.
    const card = getCard('Acme Corp')
    expect(card.querySelector('input.w-5.h-5')).not.toBeNull()
    const logo = card.querySelector('.w-10.h-10.rounded-xl')
    expect(logo).not.toBeNull()
    expect(logo).toHaveTextContent('A')
  })

  it('Done exits picking mode while Clear selection unpicks and restores focus', async () => {
    mockCatalog(false, [program, program2])
    const user = userEvent.setup()
    render(<MemoryRouter><BountyPrograms /></MemoryRouter>)
    await screen.findByText('Acme Corp')
    const card = getCard('Acme Corp')

    await user.click(screen.getByLabelText('Select Acme Corp'))
    expectSelectableCard(card, true)
    await user.click(screen.getByRole('button', { name: 'Done' }))
    // The pick stays, but whole-card picking is over and Done is no longer useful.
    expect(screen.getByText('program selected for bulk import')).toBeInTheDocument()
    expectNormalCard(card)
    expect(screen.queryByRole('button', { name: 'Done' })).not.toBeInTheDocument()

    await user.click(screen.getByRole('button', { name: 'Clear selection' }))
    expect(screen.queryByText(/program(s)? selected for bulk import/)).not.toBeInTheDocument()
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
    expect(screen.getByText('programs selected for bulk import')).toBeInTheDocument()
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
    expect(screen.queryByText(/program(s)? selected for bulk import/)).not.toBeInTheDocument()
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
    expect(screen.getByText('program selected for bulk import')).toBeInTheDocument()

    // A filter change resets to page 1 and drops picks: the banner disappears.
    await user.selectOptions(screen.getByDisplayValue('All platforms'), 'bugcrowd')
    await screen.findByText('Gamma Program')
    await waitFor(() => expect(screen.queryByText(/program(s)? selected for bulk import/)).not.toBeInTheDocument())

    // A page change keeps the pick for review, warns that it is hidden, and
    // excludes it from the visible canonical set that gets submitted.
    await user.click(screen.getByLabelText('Select Gamma Program'))
    expect(screen.getByText('program selected for bulk import')).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Next' }))
    await screen.findByText('Delta Labs')
    expect(screen.getByText(/1 selected program is hidden or stale/)).toBeInTheDocument()
    expect(screen.getByText('programs selected for bulk import')).toBeInTheDocument()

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
