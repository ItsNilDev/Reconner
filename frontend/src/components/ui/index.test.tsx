import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { useState } from 'react'
import { describe, expect, it } from 'vitest'
import { Modal } from './index'

function ModalHarness() {
  const [open, setOpen] = useState(false)
  return (
    <>
      <button onClick={() => setOpen(true)}>Open dialog</button>
      <Modal open={open} onClose={() => setOpen(false)} title="Focus test dialog">
        <button>First body button</button>
        <button>Last body button</button>
      </Modal>
    </>
  )
}

describe('Modal keyboard focus', () => {
  it('focuses the dialog on open, traps Tab inside it, and restores focus on close', async () => {
    const user = userEvent.setup()
    render(<ModalHarness />)
    const trigger = screen.getByRole('button', { name: 'Open dialog' })
    trigger.focus()
    await user.click(trigger)

    const dialog = screen.getByRole('dialog', { name: 'Focus test dialog' })
    const close = screen.getByRole('button', { name: 'Close' })
    const first = screen.getByRole('button', { name: 'First body button' })
    const last = screen.getByRole('button', { name: 'Last body button' })

    // Initial focus lands on a real control inside the dialog.
    await waitFor(() => expect(close).toHaveFocus())
    expect(dialog).toHaveAttribute('aria-modal', 'true')

    await user.tab()
    expect(first).toHaveFocus()
    await user.tab()
    expect(last).toHaveFocus()
    // Forward from the last control wraps to the first, never to the page.
    await user.tab()
    expect(close).toHaveFocus()
    // Backward from the first wraps to the last.
    await user.tab({ shift: true })
    expect(last).toHaveFocus()

    await user.click(close)
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument())
    expect(trigger).toHaveFocus()
  })

  it('restores focus when the dialog is dismissed with Escape', async () => {
    const user = userEvent.setup()
    render(<ModalHarness />)
    const trigger = screen.getByRole('button', { name: 'Open dialog' })
    trigger.focus()
    await user.click(trigger)
    await waitFor(() => expect(screen.getByRole('button', { name: 'Close' })).toHaveFocus())

    await user.keyboard('{Escape}')
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument())
    expect(trigger).toHaveFocus()
  })
})
