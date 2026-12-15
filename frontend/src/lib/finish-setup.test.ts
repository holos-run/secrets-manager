import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { finishSetup, untilSettled } from './finish-setup'

describe('untilSettled', () => {
  const saved = { ...finishSetup }
  beforeEach(() => {
    finishSetup.intervalMs = 0
    finishSetup.attempts = 3
  })
  afterEach(() => Object.assign(finishSetup, saved))

  it('does not send again a response that is not pending', async () => {
    const send = vi.fn()
    const result = await untilSettled({ pending: false }, send, (r) => r.pending)
    expect(result).toEqual({ response: { pending: false }, settled: true })
    expect(send).not.toHaveBeenCalled()
  })

  it('sends again until the response is not pending', async () => {
    const send = vi.fn()
      .mockResolvedValueOnce({ pending: true, n: 2 })
      .mockResolvedValueOnce({ pending: false, n: 3 })
    const result = await untilSettled({ pending: true, n: 1 }, send, (r) => r.pending)
    expect(result).toEqual({ response: { pending: false, n: 3 }, settled: true })
    expect(send).toHaveBeenCalledTimes(2)
  })

  it('gives up after the attempts', async () => {
    const send = vi.fn().mockResolvedValue({ pending: true })
    const result = await untilSettled({ pending: true }, send, (r) => r.pending)
    expect(result.settled).toBe(false)
    expect(send).toHaveBeenCalledTimes(3)
  })

  it('passes on an error of a send', async () => {
    const send = vi.fn().mockRejectedValue(new Error('unavailable'))
    await expect(untilSettled({ pending: true }, send, (r) => r.pending)).rejects.toThrow('unavailable')
  })
})
