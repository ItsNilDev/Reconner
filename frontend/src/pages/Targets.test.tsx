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

// The card root is a button only while selecting, so find it structurally
// instead of by role when checking its normal-mode state.
function getCard(name: string): HTMLElement {
  const card = screen.getByText(name).closest('.card-hover')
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

beforeEach(() => {
  useAuthStore.setState({ user: { id: 1, username: 'member', role: 'member' } })
  useUIStore.setState({ toasts: [] })
})
afterEach(() => {
  useAuthStore.setState({ user: null })
})

describe('Targets selection mode', () => {
  it('enters mode from the always-rendered checkbox, toggles the whole card, and exits on last-card reclick', async () => {
    vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input)
      if (url.includes('/api/targets?') || url.endsWith('/api/targets')) return ok([ALPHA, BETA])
      return ok({})
    }))
    const user = userEvent.setup()
    renderTargets()
    await screen.findByText('Alpha')

    // The checkbox is present before selection mode is entered.
    const alphaBox = screen.getByLabelText('Select Alpha')
    expect(alphaBox).toBeInTheDocument()
    const alphaCard = getCard('Alpha')
    expectNormalCard(alphaCard)

    await user.click(alphaBox)
    // Exactly one toggle: clicking the input/label must not also click the card.
    expect(screen.getByText('project selected')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Alpha project card' })).toBe(alphaCard)
    expectSelectableCard(alphaCard, true)

    // Clicking the only selected card again unpicks it AND leaves mode.
    await user.click(alphaCard)
    expect(screen.queryByText(/project(s)? selected/)).not.toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Select' })).toBeInTheDocument()
    expectNormalCard(alphaCard)

    // With two picked, re-clicking one stays in mode.
    await user.click(alphaBox)
    await user.click(screen.getByLabelText('Select Beta'))
    expect(screen.getByText('projects selected')).toBeInTheDocument()
    await user.click(alphaCard)
    expect(screen.getByText('project selected')).toBeInTheDocument()
    const betaCard = getCard('Beta')
    expectSelectableCard(betaCard, true)
  })

  it('stops propagation on inner controls and suppresses them in selection mode', async () => {
    vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input)
      if (url.includes('/api/targets?') || url.endsWith('/api/targets')) return ok([ALPHA])
      return ok({})
    }))
    const user = userEvent.setup()
    renderTargets()
    await screen.findByText('Alpha')

    // Normal mode: inner actions run without navigating the whole card.
    await user.click(screen.getByTitle('Edit target'))
    expect(screen.getByText('Edit Project')).toBeInTheDocument()
    expect(screen.queryByText('Detail page opened')).not.toBeInTheDocument()

    await user.click(screen.getByLabelText('Select Alpha'))
    expect(screen.queryByTitle('Edit target')).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Scan' })).not.toBeInTheDocument()
  })

  it('shows one canonical count and exactly one Clear selection, then restores focus', async () => {
    vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input)
      if (url.includes('/api/targets?') || url.endsWith('/api/targets')) return ok([ALPHA, BETA])
      return ok({})
    }))
    const user = userEvent.setup()
    renderTargets()
    await screen.findByText('Alpha')

    await user.click(screen.getByLabelText('Select Alpha'))
    await user.click(screen.getByLabelText('Select Beta'))
    // The inline filter-bar count and the bulk banner count are the same
    // canonical visible set, and there is only one obvious Clear control.
    expect(screen.getByText('2 selected')).toBeInTheDocument()
    const banner = screen.getByText('projects selected').closest('.card') as HTMLElement
    expect(within(banner).getByText('2')).toBeInTheDocument()
    expect(screen.getAllByRole('button', { name: 'Clear selection' })).toHaveLength(1)

    await user.click(within(banner).getByRole('button', { name: 'Clear selection' }))
    expect(screen.queryByText(/project(s)? selected/)).not.toBeInTheDocument()
    const selectButton = screen.getByRole('button', { name: 'Select' })
    expect(selectButton).toBeInTheDocument()
    await waitFor(() => expect(selectButton).toHaveFocus())

    await user.click(screen.getByLabelText('Select Alpha'))
    await user.click(screen.getByRole('button', { name: 'Done' }))
    expect(screen.queryByText(/project(s)? selected/)).not.toBeInTheDocument()
  })

  it('handles both Enter and Space on the card root only in selection mode', async () => {
    vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input)
      if (url.includes('/api/targets?') || url.endsWith('/api/targets')) return ok([ALPHA, BETA])
      return ok({})
    }))
    const user = userEvent.setup()
    renderTargets()
    await screen.findByText('Alpha')
    const alphaCard = getCard('Alpha')

    // Normal mode: the root is not a focusable button and has no key handler.
    expectNormalCard(alphaCard)
    fireEvent.keyDown(alphaCard, { key: 'Enter' })
    fireEvent.keyDown(alphaCard, { key: ' ' })
    expect(screen.queryByText('Detail page opened')).not.toBeInTheDocument()
    // Pointer clicks on the inner open button still open the project; the
    // card root itself no longer navigates.
    await user.click(alphaCard)
    expect(screen.queryByText('Detail page opened')).not.toBeInTheDocument()
    await user.click(screen.getByTitle('Open Alpha'))
    expect(screen.getByText('Detail page opened')).toBeInTheDocument()

    // Back to the list to exercise the selection-mode keyboard path.
    cleanup()
    renderTargets()
    await screen.findByText('Alpha')
    const card = getCard('Alpha')
    await user.click(screen.getByLabelText('Select Alpha'))
    expectSelectableCard(card, true)
    card.focus()
    fireEvent.keyDown(card, { key: 'Enter' })
    // Enter toggled the last selection off, so mode exited.
    expect(screen.queryByText(/project(s)? selected/)).not.toBeInTheDocument()
    expectNormalCard(card)

    await user.click(screen.getByLabelText('Select Alpha'))
    card.focus()
    fireEvent.keyDown(card, { key: ' ' })
    expect(screen.queryByText(/project(s)? selected/)).not.toBeInTheDocument()
    expectNormalCard(card)

    // With two picked, either key only unpicks one and stays in picking mode.
    await user.click(screen.getByLabelText('Select Alpha'))
    await user.click(screen.getByLabelText('Select Beta'))
    card.focus()
    fireEvent.keyDown(card, { key: 'Enter' })
    expect(screen.getByText('project selected')).toBeInTheDocument()
    expectSelectableCard(card, false)

    // Space behaves identically: it only unpicks one card while two remain.
    await user.click(screen.getByLabelText('Select Alpha'))
    expectSelectableCard(card, true)
    card.focus()
    fireEvent.keyDown(card, { key: ' ' })
    expect(screen.getByText('project selected')).toBeInTheDocument()
    expectSelectableCard(card, false)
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

  it('hides Set coverage in the Network view but keeps it in the combined view', async () => {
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

    // Same project in the combined view: the control is present, so the
    // absence above is a Network-view decision, not a disabled selection bar.
    cleanup()
    renderTargets()
    await screen.findByText('Legacy')
    await user.click(screen.getByLabelText('Select Legacy'))
    expect(screen.getAllByRole('button', { name: 'Set coverage' }).length).toBeGreaterThan(0)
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
    expect(screen.queryByText(/project(s)? selected/)).not.toBeInTheDocument()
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
    await user.click(screen.getByRole('button', { name: 'Select visible' }))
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
  })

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
    expect(screen.queryByText(/project(s)? selected/)).not.toBeInTheDocument()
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
