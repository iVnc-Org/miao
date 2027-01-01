import { renderHook } from '@testing-library/react'
import { afterEach, expect, it, vi } from 'vitest'
import { POLL_INTERVAL } from '../utils.js'
import { usePolling } from './usePolling.js'

afterEach(() => { vi.useRealTimers() })

it('keeps polling other tasks while a read is pending, including manual polls', async () => {
  vi.useFakeTimers()
  let finish
  const read = vi.fn().mockImplementationOnce(() => new Promise((resolve) => { finish = resolve }))
  const status = vi.fn(async () => {})
  const { result, rerender } = renderHook(() => usePolling([read, status]))
  rerender()
  await vi.advanceTimersByTimeAsync(3 * POLL_INTERVAL)
  expect(read).toHaveBeenCalledTimes(1)
  expect(status).toHaveBeenCalledTimes(4)
  result.current.triggerPoll()
  expect(read).toHaveBeenCalledTimes(1)
  expect(status).toHaveBeenCalledTimes(5)

  finish()
  await vi.advanceTimersByTimeAsync(POLL_INTERVAL)
  expect(read).toHaveBeenCalledTimes(2)
  expect(status).toHaveBeenCalledTimes(6)
})

it('releases a task after a rejection or a synchronous exception', async () => {
  vi.useFakeTimers()
  const task = vi.fn()
    .mockRejectedValueOnce(new Error('timeout'))
    .mockImplementationOnce(() => { throw new Error('failed') })
  const { result } = renderHook(() => usePolling([task], false))
  expect(task).not.toHaveBeenCalled()
  result.current.triggerPoll()
  await vi.advanceTimersByTimeAsync(POLL_INTERVAL)
  result.current.triggerPoll()
  result.current.triggerPoll()
  expect(task).toHaveBeenCalledTimes(3)
})
