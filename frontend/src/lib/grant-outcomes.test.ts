import { vi } from 'vitest'
import { GrantState } from '@/gen/holos/console/v1/secrets_pb'

vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))

import { toast } from 'sonner'
import { grantOutcomes, savedToast } from './grant-outcomes'

describe('grantOutcomes', () => {
  it('flattens the user and role results', () => {
    expect(grantOutcomes(
      [{ grant: { principal: 'bob@example.com' }, state: GrantState.FAILED, message: 'no' }],
      undefined,
      [{ grant: { principal: 'dev-team' }, state: GrantState.REMOVED, message: '' }],
    )).toEqual([
      { principal: 'bob@example.com', state: GrantState.FAILED, message: 'no' },
      { principal: 'dev-team', state: GrantState.REMOVED, message: '' },
    ])
  })
})

describe('savedToast', () => {
  beforeEach(() => {
    vi.clearAllMocks()
  })

  it.each([
    { name: 'every grant written', states: [GrantState.WRITTEN, GrantState.REMOVED], success: true },
    { name: 'a grant pending', states: [GrantState.WRITTEN, GrantState.PENDING], success: true },
    { name: 'a grant failed', states: [GrantState.WRITTEN, GrantState.FAILED], success: false },
  ])('$name', ({ states, success }) => {
    savedToast(states.map((state) => ({ principal: 'bob@example.com', state, message: '' })))
    if (success) {
      expect(toast.success).toHaveBeenCalledWith('Sharing saved')
      expect(toast.error).not.toHaveBeenCalled()
    } else {
      expect(toast.error).toHaveBeenCalledWith('Some grants were not saved')
      expect(toast.success).not.toHaveBeenCalled()
    }
  })
})
