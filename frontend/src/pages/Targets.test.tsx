import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import Targets from './Targets'
import { useAuthStore } from '../store/auth'
import { useUIStore } from '../store/ui'
import type { Target } from '../types'

function ok(data: unknown) {
  return new Response(JSON.stringify({ success: true, data }), {
    status: 200,
    headers: { 'Content-Type': 'application/json' },
  })
}

function makeTarget(id: string, name: string, overrides: Partial<Target> = {}): Target {
  return {
    id,
    domain: `${name.toLowerCase()}.example.com`,
    name,
    kind: 'web',
    description: '',
    tags: [],
    priority: 'medium',
    notes: '',
    status: 'active',
    scan_status: 'idle',
    enabled_modules: [],
    last_scan_at: null,
    created_at: '2026-01-01T00:00:00Z',
    updated_at: '2026-01-01T00:00:00Z',
    subdomain_count: 3,
    alive_host_count: 2,
    finding_count: 1,
    monitor_enabled: false,
    monitor_interval_hours: 12,
    monitor_last_run: null,
    ...overrides,
  }
}

const ALPHA = makeTarget('t1', 'Alpha', { scan_status: 'idle' })
const BETA = makeTarget('t2', 'Beta', { watch_only: true, scan_status: 'running' })
const GAMMA = makeTarget('t3', 'Gamma', { scan_status: 'idle' })
function renderTargets(filterKind?: 'web' | 'network') {
  return render(
    <MemoryRouter initialEntries={['/']}>
      <Routes>
        <Route path="/" element={<Targets filterKind={filterKind} />} />
        <Route path="/targets/:id" element={<div>Detail page opened</div>} />
      </Routes>
    </MemoryRouter>,
  )
}

function getCard(name: string): HTMLElement {
  const card = screen.getByText(name).closest('.card-hover')
  expect(card).not.toBeNull()
  return card as HTMLElement
}

function expectCardRootNotButton(card: HTMLElement) {
  expect(card).not.toHaveAttribute('role')
  expect(card).not.toHaveAttribute('tabindex')
  expect(card).not.toHaveAttribute('aria-pressed')
}

beforeEach(() => {
  useAuthStore.setState({ user: { id: 1, username: 'member', role: 'member' } })
  useUIStore.setState({ toasts: [] })
})
afterEach(() => {
  useAuthStore.setState({ user: null })
})

describe('Targets card navigation and unified selection', () => {
  it('opens a project by clicking anywhere on the card or title link, while isolating inner controls and text drags', async () => {
    vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input)
      if (url.includes('/api/targets?') || url.endsWith('/api/targets')) return ok([ALPHA, BETA])
      return ok({})
    }))
    const user = userEvent.setup()
    renderTargets()
    await screen.findByText('Alpha')

    const alphaCard = getCard('Alpha')
    expectCardRootNotButton(alphaCard)
    expect(screen.queryByRole('button', { name: 'Select' })).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Done' })).not.toBeInTheDocument()

    // Inner controls never navigate the card.
    await user.click(within(alphaCard).getByTitle('Edit target'))
    expect(screen.getByText('Edit Project')).toBeInTheDocument()
    expect(screen.queryByText('Detail page opened')).not.toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Cancel' }))

    // Dragged text selection does not navigate.
    const selSpy = vi.spyOn(window, 'getSelection').mockReturnValue({ toString: () => 'Alpha' } as Selection)
    await user.click(alphaCard)
    expect(screen.queryByText('Detail page opened')).not.toBeInTheDocument()
    selSpy.mockRestore()

    // Clicking the card body navigates directly to the project detail page.
    await user.click(within(alphaCard).getByText('Subdomains'))
    expect(screen.getByText('Detail page opened')).toBeInTheDocument()

    // Title link also remains keyboard-accessible and navigates directly.
    cleanup()
    renderTargets()
    await screen.findByText('Alpha')
    const titleLink = screen.getByRole('link', { name: 'Alpha' })
    expect(titleLink).toHaveAttribute('href', '/targets/t1')
    await user.click(titleLink)
    expect(screen.getByText('Detail page opened')).toBeInTheDocument()
  })

  it('supports checkbox, Ctrl/Cmd+Click, Shift+Click range select, persistent ring, kept card controls, Clear, and Escape', async () => {
    vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input)
      if (url.includes('/api/targets?') || url.endsWith('/api/targets')) return ok([ALPHA, BETA, GAMMA])
      return ok({})
    }))
    const user = userEvent.setup()
    renderTargets()
    await screen.findByText('Alpha')

    const alphaCard = getCard('Alpha')
    const betaCard = getCard('Beta')
    const gammaCard = getCard('Gamma')

    // No repetitive "Select" text label inside cards.
    expect(within(alphaCard).queryByText('Select')).not.toBeInTheDocument()

    // Select via checkbox: ring stays visible, card controls stay visible.
    await user.click(screen.getByLabelText('Select Alpha'))
    expect(alphaCard).toHaveClass('ring-1', 'ring-accent')
    expect(within(alphaCard).getByRole('button', { name: 'Scan' })).toBeInTheDocument()
    expect(within(alphaCard).getByTitle('Edit target')).toBeInTheDocument()
    expect(within(alphaCard).getByTitle('Delete target')).toBeInTheDocument()
    expect(screen.getByText('1 selected')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Done' })).not.toBeInTheDocument()

    // Shift+Click on Gamma selects the full visible range [Alpha, Beta, Gamma].
    fireEvent.click(screen.getByLabelText('Select Gamma'), { shiftKey: true })
    expect(screen.getByText('3 selected')).toBeInTheDocument()
    expect(screen.getByLabelText('Select Alpha')).toBeChecked()
    expect(screen.getByLabelText('Select Beta')).toBeChecked()
    expect(screen.getByLabelText('Select Gamma')).toBeChecked()
    expect(betaCard).toHaveClass('ring-1', 'ring-accent')
    expect(gammaCard).toHaveClass('ring-1', 'ring-accent')

    // Ctrl+Click on Beta toggles it off without opening the project.
    fireEvent.click(betaCard, { ctrlKey: true })
    expect(screen.queryByText('Detail page opened')).not.toBeInTheDocument()
    expect(screen.getByText('2 selected')).toBeInTheDocument()
    expect(screen.getByLabelText('Select Beta')).not.toBeChecked()
    expect(betaCard).not.toHaveClass('ring-1')

    // In selection mode, clicking a card body or title toggles selection instead of navigating.
    fireEvent.click(within(betaCard).getByText('Subdomains'))
    expect(screen.getByText('3 selected')).toBeInTheDocument()
    expect(screen.queryByText('Detail page opened')).not.toBeInTheDocument()
    expect(screen.queryByRole('link', { name: 'Alpha' })).not.toBeInTheDocument()
    await user.click(within(betaCard).getByText('Beta'))

    // Shift+Click on a card body selects the full range.
    fireEvent.keyDown(document, { key: 'Escape' })
    await user.click(screen.getByLabelText('Select Alpha'))
    fireEvent.click(gammaCard, { shiftKey: true })
    expect(screen.getByText('3 selected')).toBeInTheDocument()
    expect(screen.getByLabelText('Select Beta')).toBeChecked()
    expect(screen.queryByText('Detail page opened')).not.toBeInTheDocument()
    await user.click(within(betaCard).getByText('Beta'))

    // Escape does not clear selection while a modal is open.
    await user.click(screen.getByRole('button', { name: 'Delete selected' }))
    expect(screen.getByRole('dialog', { name: 'Delete Selected Projects' })).toBeInTheDocument()
    fireEvent.keyDown(document, { key: 'Escape' })
    expect(screen.queryByRole('dialog', { name: 'Delete Selected Projects' })).not.toBeInTheDocument()
    expect(screen.getByText('2 selected')).toBeInTheDocument()

    // Escape clears selection when no modal is open.
    fireEvent.keyDown(document, { key: 'Escape' })
    expect(screen.queryByRole('region', { name: 'Bulk actions' })).not.toBeInTheDocument()

    // Select visible button on filter bar selects all, and Clear restores focus to it.
    await user.click(screen.getByRole('button', { name: 'Select visible' }))
    expect(screen.getByText('3 selected')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Select visible' })).not.toBeInTheDocument()

    const bar = screen.getByRole('region', { name: 'Bulk actions' })
    await user.click(within(bar).getByRole('button', { name: 'Clear' }))
    expect(screen.queryByRole('region', { name: 'Bulk actions' })).not.toBeInTheDocument()
    const selectVisibleBtn = screen.getByRole('button', { name: 'Select visible' })
    await waitFor(() => expect(selectVisibleBtn).toHaveFocus())

    // Exiting selection mode restores full-card click-to-open.
    await user.click(within(gammaCard).getByText('Subdomains'))
    expect(screen.getByText('Detail page opened')).toBeInTheDocument()
  })

  it('warns that coverage-hidden selected projects are not included in Reset', async () => {
    let loadCount = 0
    vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input)
      if (url.includes('/api/targets?') || url.endsWith('/api/targets')) {
        loadCount++
        // After the reload Beta is a deep project, so it becomes hidden while
        // the breadth coverage filter is active — but remains selected.
        return ok(loadCount > 1 ? [ALPHA, { ...BETA, watch_only: false }] : [ALPHA, BETA])
      }
      return ok({})
    }))
    const user = userEvent.setup()
    renderTargets()
    await screen.findByText('Alpha')

    await user.click(screen.getByRole('button', { name: 'Breadth watches' }))
    await user.click(screen.getByLabelText('Select Beta'))
    await user.type(screen.getByPlaceholderText('Search…'), 'x')
    await waitFor(() => expect(screen.getByText(/hidden by the coverage\/filter are not included in Reset/)).toBeInTheDocument())
  })

  it('hides Set coverage in the Network view and renders a single bulk action bar in the combined view', async () => {
    const legacy = makeTarget('n1', 'Legacy', { kind: 'network' })
    vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input)
      if (url.includes('/api/targets?') || url.endsWith('/api/targets')) return ok([legacy])
      return ok({})
    }))
    const user = userEvent.setup()
    renderTargets('network')
    await screen.findByText('Legacy')
    await user.click(screen.getByLabelText('Select Legacy'))
    expect(screen.queryByRole('button', { name: 'Set coverage' })).not.toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Reset projects' })).toBeInTheDocument()

    // Combined view renders exactly one Set coverage and one Delete selected button.
    cleanup()
    renderTargets()
    await screen.findByText('Legacy')
    await user.click(screen.getByLabelText('Select Legacy'))
    expect(screen.getAllByRole('button', { name: 'Set coverage' })).toHaveLength(1)
    expect(screen.getAllByRole('button', { name: 'Delete selected' })).toHaveLength(1)
  })

  it('renders project logos at md size (40x40) like program cards', async () => {
    vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input)
      if (url.includes('/api/targets?') || url.endsWith('/api/targets')) return ok([ALPHA])
      return ok({})
    }))
    renderTargets()
    await screen.findByText('Alpha')
    // Scope the assertion to Alpha's own card logo, not any md-sized chip on
    // the page, and confirm it is the logo (its initial letter) we found.
    const logo = getCard('Alpha').querySelector('.w-10.h-10.rounded-xl')
    expect(logo).not.toBeNull()
    expect(logo).toHaveTextContent('A')
  })
})

describe('Targets bulk reset', () => {
  it('shows one confirmation with the canonical visible set, results, and refreshes notifications', async () => {
    let resetBody: { ids: string[]; refresh_program_cache: boolean } | null = null
    vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input)
      if (url.includes('/api/targets?') || url.endsWith('/api/targets')) return ok([ALPHA, BETA])
      if (String(input).includes('/api/targets/bulk/reset')) {
        resetBody = JSON.parse(String(init?.body))
        return ok({
          results: [
            { id: 't1', name: 'Alpha', ok: true, assets: 14 },
            { id: 't2', name: 'Beta', ok: false, reason: 'scan_active', message: 'A scan is currently running (status: running)' },
          ],
          reset: 1,
          failed: 1,
          requested: 2,
        })
      }
      return ok({})
    }))
    const user = userEvent.setup()
    renderTargets()
    await screen.findByText('Alpha')
    const changed = vi.fn()
    window.addEventListener('recon:notifications-changed', changed)

    await user.click(screen.getByLabelText('Select Alpha'))
    await user.click(screen.getByLabelText('Select Beta'))
    await user.click(screen.getByRole('button', { name: 'Reset projects' }))

    const dialog = screen.getByRole('dialog', { name: 'Reset Selected Projects' })
    // A single confirmation screen lists exactly the visible selection.
    expect(within(dialog).getByText('Resetting 2 projects')).toBeInTheDocument()
    expect(within(dialog).getByText('Alpha')).toBeInTheDocument()
    // Beta appears in both the canonical name list and the active-scan warning.
    expect(within(dialog).getAllByText('Beta').length).toBeGreaterThanOrEqual(2)
    expect(within(dialog).getByText(/Active scans must be stopped first/)).toBeInTheDocument()
    // Non-admins never see the forced-refresh checkbox.
    expect(within(dialog).queryByLabelText(/Refresh upstream bounty program cache/)).not.toBeInTheDocument()

    await user.click(within(dialog).getByRole('button', { name: 'Reset 2 projects' }))
    await waitFor(() => expect(resetBody).toEqual({ ids: ['t1', 't2'], refresh_program_cache: false }))
    expect(changed).toHaveBeenCalled()

    expect(within(dialog).getByText('1 reset')).toBeInTheDocument()
    expect(within(dialog).getByText('·')).toBeInTheDocument()
    expect(within(dialog).getByText('1 reset').parentElement).toHaveTextContent(/1 reset\s*·\s*1 skipped or rejected/)
    expect(within(dialog).getByText('1 skipped or rejected')).toBeInTheDocument()
    expect(within(dialog).getByText('14 asset(s)')).toBeInTheDocument()
    expect(within(dialog).getByText('A scan is currently running (status: running)')).toBeInTheDocument()

    await user.click(within(dialog).getByRole('button', { name: 'Done' }))
    expect(screen.queryByRole('region', { name: 'Bulk actions' })).not.toBeInTheDocument()
    window.removeEventListener('recon:notifications-changed', changed)
  })

  it('defaults the admin refresh checkbox on up to 20 and off above 20', async () => {
    useAuthStore.setState({ user: { id: 1, username: 'admin', role: 'admin' } })
    const many = Array.from({ length: 21 }, (_, i) => makeTarget(`m${i}`, `P${i}`))
    let list = [ALPHA]
    vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input)
      if (url.includes('/api/targets?') || url.endsWith('/api/targets')) return ok(list)
      return ok({})
    }))
    const user = userEvent.setup()
    renderTargets()
    await screen.findByText('Alpha')

    await user.click(screen.getByLabelText('Select Alpha'))
    await user.click(screen.getByRole('button', { name: 'Reset projects' }))
    expect(screen.getByLabelText('Refresh upstream bounty program cache before re-populating')).toBeChecked()
    await user.click(screen.getByRole('button', { name: 'Cancel' }))

    list = many
    // Trigger a reload with the 21-target list.
    await user.type(screen.getByPlaceholderText('Search…'), 'p')
    await screen.findByText('P0')
    await user.click(screen.getByLabelText('Select P0'))
    await user.click(screen.getByRole('button', { name: /Select all visible/ }))
    await user.click(screen.getByRole('button', { name: 'Reset projects' }))
    expect(screen.getByLabelText('Refresh upstream bounty program cache before re-populating')).not.toBeChecked()
    expect(screen.getByText(/Forced refresh is off by default for more than 20 projects/i)).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Reset 21 projects' })).toBeEnabled()
  })

  it('reports a successful admin forced refresh with one program refreshed', async () => {
    useAuthStore.setState({ user: { id: 1, username: 'admin', role: 'admin' } })
    let resetBody: { ids: string[]; refresh_program_cache: boolean } | null = null
    vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input)
      if (url.includes('/api/targets?') || url.endsWith('/api/targets')) return ok([ALPHA])
      if (url.includes('/api/targets/bulk/reset')) {
        resetBody = JSON.parse(String(init?.body))
        return ok({
          results: [{ id: 't1', name: 'Alpha', ok: true, assets: 5, refreshed_programs: 1 }],
          reset: 1, failed: 0, requested: 1,
        })
      }
      return ok({})
    }))
    const user = userEvent.setup()
    renderTargets()
    await screen.findByText('Alpha')
    await user.click(screen.getByLabelText('Select Alpha'))
    await user.click(screen.getByRole('button', { name: 'Reset projects' }))
    const dialog = screen.getByRole('dialog', { name: 'Reset Selected Projects' })
    expect(within(dialog).getByLabelText('Refresh upstream bounty program cache before re-populating')).toBeChecked()
    await user.click(within(dialog).getByRole('button', { name: 'Reset 1 project' }))

    await waitFor(() => expect(resetBody).toEqual({ ids: ['t1'], refresh_program_cache: true }))
    expect(within(dialog).getByText('5 asset(s) · 1 program(s) refreshed')).toBeInTheDocument()
    expect(within(dialog).getByText('1 reset')).toBeInTheDocument()
  })

  it('checks the refresh default at exactly 20 and guards selections above 100', async () => {
    useAuthStore.setState({ user: { id: 1, username: 'admin', role: 'admin' } })
    const exactly20 = Array.from({ length: 20 }, (_, i) => makeTarget(`e${i}`, `E${i}`))
    const overLimit = Array.from({ length: 101 }, (_, i) => makeTarget(`x${i}`, `X${i}`))
    let list = exactly20
    vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input)
      if (url.includes('/api/targets?') || url.endsWith('/api/targets')) return ok(list)
      return ok({})
    }))
    const user = userEvent.setup()
    renderTargets()
    await screen.findByText('E0')

    await user.click(screen.getByLabelText('Select E0'))
    await user.click(screen.getByLabelText('Select all visible projects'))
    expect(screen.getByText('20 selected')).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Reset projects' }))
    const dialog = screen.getByRole('dialog', { name: 'Reset Selected Projects' })
    // Exactly 20 is still inside the default-on boundary and shows no warning.
    expect(screen.getByLabelText('Refresh upstream bounty program cache before re-populating')).toBeChecked()
    expect(within(dialog).queryByText(/Forced refresh is off by default/)).not.toBeInTheDocument()
    await user.click(within(dialog).getByRole('button', { name: 'Cancel' }))

    // Reload with 101 projects and rebuild the canonical visible selection.
    list = overLimit
    await user.type(screen.getByPlaceholderText('Search…'), 'x')
    await screen.findByText('X0')
    // The reload cleared the old selection because those ids disappeared.
    await user.click(screen.getByLabelText('Select X0'))
    await user.click(screen.getByLabelText('Select all visible projects'))
    expect(screen.getByText('101 selected')).toBeInTheDocument()
    expect(screen.getByText('Reset allows at most 100 projects. Deselect 1 to continue.')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Reset projects' })).toBeDisabled()
  }, 15000)

  it('freezes the confirmation and POST body against background reloads', async () => {
    let list: Target[] = [ALPHA, BETA]
    let resetBody: { ids: string[]; refresh_program_cache: boolean } | null = null
    vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input)
      if (url.includes('/api/targets?') || url.endsWith('/api/targets')) return ok(list)
      if (url.includes('/api/targets/bulk/reset')) {
        resetBody = JSON.parse(String(init?.body))
        return ok({
          results: [
            { id: 't1', name: 'Alpha', ok: true, assets: 4 },
            { id: 't2', name: 'Beta Renamed', ok: true, assets: 2 },
          ],
          reset: 2, failed: 0, requested: 2,
        })
      }
      return ok({})
    }))
    const user = userEvent.setup()
    renderTargets()
    await screen.findByText('Alpha')
    await user.click(screen.getByLabelText('Select Alpha'))
    await user.click(screen.getByLabelText('Select Beta'))
    await user.click(screen.getByRole('button', { name: 'Reset projects' }))

    let dialog = screen.getByRole('dialog', { name: 'Reset Selected Projects' })
    expect(within(dialog).getByText('Resetting 2 projects')).toBeInTheDocument()
    expect(within(dialog).getAllByText('Beta').length).toBeGreaterThanOrEqual(2)
    expect(within(dialog).getByText(/Active scans must be stopped first/)).toBeInTheDocument()

    // A reload renames Beta and clears its scan. The open confirmation must
    // keep the snapshot from the moment it was opened.
    list = [ALPHA, { ...BETA, name: 'Beta Renamed', scan_status: 'idle' }]
    await user.type(screen.getByPlaceholderText('Search…'), 'rename')
    await screen.findByText('Beta Renamed')
    dialog = screen.getByRole('dialog', { name: 'Reset Selected Projects' })
    expect(within(dialog).getAllByText('Beta').length).toBeGreaterThanOrEqual(2)
    expect(within(dialog).queryByText('Beta Renamed')).not.toBeInTheDocument()
    expect(within(dialog).getByText(/Active scans must be stopped first/)).toBeInTheDocument()
    expect(within(dialog).getByRole('button', { name: 'Reset 2 projects' })).toBeEnabled()

    await user.click(within(dialog).getByRole('button', { name: 'Reset 2 projects' }))
    await waitFor(() => expect(resetBody).toEqual({ ids: ['t1', 't2'], refresh_program_cache: false }))

    // Stage 2 is announced and takes focus; the literal separator stays.
    const heading = within(dialog).getByRole('heading', { name: 'Reset results' })
    expect(heading).toHaveAttribute('aria-live', 'polite')
    await waitFor(() => expect(heading).toHaveFocus())
    expect(within(dialog).getByText('·')).toBeInTheDocument()
    expect(within(dialog).getByText('2 reset').parentElement).toHaveTextContent(/2 reset\s*·\s*0 skipped or rejected/)
    expect(useUIStore.getState().toasts.some(t => /2 projects reset/.test(t.message))).toBe(true)

    // Back drops the selection so the same projects cannot be reset twice.
    await user.click(within(dialog).getByRole('button', { name: 'Back' }))
    expect(screen.queryByRole('region', { name: 'Bulk actions' })).not.toBeInTheDocument()
    expect(within(dialog).getByText('Resetting 0 projects')).toBeInTheDocument()
    expect(within(dialog).getByRole('button', { name: 'Reset 0 projects' })).toBeDisabled()
  })

  it('uses has_active_task in the pre-flight warning even when scan_status is idle', async () => {
    const idleWithTask = makeTarget('t3', 'Gamma', { scan_status: 'idle', has_active_task: true })
    vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input)
      if (url.includes('/api/targets?') || url.endsWith('/api/targets')) return ok([idleWithTask])
      return ok({})
    }))
    const user = userEvent.setup()
    renderTargets()
    await screen.findByText('Gamma')
    await user.click(screen.getByLabelText('Select Gamma'))
    await user.click(screen.getByRole('button', { name: 'Reset projects' }))

    const dialog = screen.getByRole('dialog', { name: 'Reset Selected Projects' })
    expect(within(dialog).getByText(/Active scans must be stopped first/)).toBeInTheDocument()
    expect(within(dialog).getAllByText('Gamma').length).toBeGreaterThanOrEqual(2)
  })
})
