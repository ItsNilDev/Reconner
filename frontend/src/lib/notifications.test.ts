import { describe, expect, it, vi } from 'vitest'
import { openNotification } from './notifications'
import type { Notification } from './api'

function note(overrides: Partial<Notification> = {}): Notification {
  return {
    id: 'n1', target_id: 't1', type: 'status_change', title: 'Status',
    body: 'changed', url: 'https://a.example', severity: 'medium',
    is_read: false, created_at: '2026-01-01 00:00:00', ...overrides,
  }
}

describe('openNotification', () => {
  it('opens the exact event in the shared Changes view', () => {
    const navigate = vi.fn()
    openNotification(note({ change_id: 'event-42' }), navigate, async () => [])
    expect(navigate).toHaveBeenCalledWith('/targets/t1?tab=monitor&event=event-42')
  })

  it('falls back to the first discovered host when no event id exists', () => {
    const navigate = vi.fn()
    openNotification(note({ metadata: { hosts: ['a.example', 'b.example'] } }), navigate, async () => [])
    expect(navigate).toHaveBeenCalledWith('/targets/t1?tab=monitor&q=a.example')
  })
  it('routes new_host notifications with metadata.change_id to the exact event', () => {
    const navigate = vi.fn()
    openNotification(note({
      type: 'new_host',
      metadata: { change_id: 'watch-change-1', source: 'watch', hosts: ['a.example'] },
    }), navigate, async () => [])
    expect(navigate).toHaveBeenCalledWith('/targets/t1?tab=monitor&event=watch-change-1')
  })

  it('routes new_host notifications with row change_id to the exact event', () => {
    const navigate = vi.fn()
    openNotification(note({
      type: 'new_host',
      change_id: 'watch-change-2',
      metadata: { hosts: ['a.example'] },
    }), navigate, async () => [])
    expect(navigate).toHaveBeenCalledWith('/targets/t1?tab=monitor&event=watch-change-2')
  })

  it('routes deep new_host notifications without change_id using their own notification id', () => {
    const navigate = vi.fn()
    openNotification(note({
      id: 'deep-notif-9',
      type: 'new_host',
      metadata: { source: 'deep', hosts: ['a.example'] },
    }), navigate, async () => [])
    expect(navigate).toHaveBeenCalledWith('/targets/t1?tab=monitor&event=deep-notif-9')
  })

  it('falls back to host query for legacy new_host notifications without change_id', () => {
    const navigate = vi.fn()
    openNotification(note({
      type: 'new_host',
      metadata: { hosts: ['a.example'] },
    }), navigate, async () => [])
    expect(navigate).toHaveBeenCalledWith('/targets/t1?tab=monitor&q=a.example')
  })
})
