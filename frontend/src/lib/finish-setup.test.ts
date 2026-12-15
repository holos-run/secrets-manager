import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { finishSetup, untilSettled } from './finish-setup'

describe('untilSettled', () => {
  const saved = { ...finishSetup }
  beforeEach(() => {
    finishSetup.intervalMs = 0
    finishSetup.attempts = 3
  })
  afterEach(() => Object.assign(finishSetup, saved))

  const settled = (r: { pending: boolean }) => !r.pending

  it('polls until the answer is settled', async () => {
    const poll = vi.fn()
      .mockResolvedValueOnce({ pending: true, n: 1 })
      .mockResolvedValueOnce({ pending: false, n: 2 })
    const result = await untilSettled(poll, settled, new AbortController().signal)
    expect(result).toEqual({ response: { pending: false, n: 2 }, settled: true })
    expect(poll).toHaveBeenCalledTimes(2)
  })

  it('gives up after the attempts', async () => {
    const poll = vi.fn().mockResolvedValue({ pending: true })
    const result = await untilSettled(poll, settled, new AbortController().signal)
    expect(result).toEqual({ response: { pending: true }, settled: false })
    expect(poll).toHaveBeenCalledTimes(3)
  })

  it('passes on an error of a poll', async () => {
    const poll = vi.fn().mockRejectedValue(new Error('unavailable'))
    await expect(untilSettled(poll, settled, new AbortController().signal)).rejects.toThrow('unavailable')
  })

  it('does not poll once aborted', async () => {
    const poll = vi.fn()
    const controller = new AbortController()
    controller.abort()
    await expect(untilSettled(poll, settled, controller.signal)).rejects.toThrow()
    expect(poll).not.toHaveBeenCalled()
  })

  it('stops while it waits to poll again when aborted', async () => {
    finishSetup.intervalMs = 60_000
    const poll = vi.fn()
    const controller = new AbortController()
    const result = untilSettled(poll, settled, controller.signal)
    controller.abort()
    await expect(result).rejects.toThrow()
    expect(poll).not.toHaveBeenCalled()
  })

  it('does not settle with an answer that came after the abort', async () => {
    const controller = new AbortController()
    const poll = vi.fn().mockImplementation(async () => {
      controller.abort()
      return { pending: false }
    })
    await expect(untilSettled(poll, settled, controller.signal)).rejects.toThrow()
    expect(poll).toHaveBeenCalledTimes(1)
  })
})
