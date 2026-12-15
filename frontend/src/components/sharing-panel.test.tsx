import { useState } from 'react'
import { render, screen, fireEvent, waitFor, within } from '@testing-library/react'
import { SharingPanel, type Grant } from './sharing-panel'
import type { GrantOutcome } from '@/lib/grant-outcomes'
import { Role } from '@/gen/holos/console/v1/rbac_pb'
import { GrantState } from '@/gen/holos/console/v1/secrets_pb'
import { vi } from 'vitest'

function grant(principal: string, role: Role, nbf?: bigint, exp?: bigint): Grant {
  return { principal, role, nbf, exp }
}

describe('SharingPanel', () => {
  describe('rendering grants', () => {
    it('renders user grants', () => {
      render(
        <SharingPanel
          userGrants={[grant('alice@example.com', Role.OWNER), grant('bob@example.com', Role.VIEWER)]}
          roleGrants={[]}
          isOwner={false}
          onSave={vi.fn()}
          isSaving={false}
        />,
      )

      expect(screen.getByText('alice@example.com')).toBeInTheDocument()
      expect(screen.getByText('bob@example.com')).toBeInTheDocument()
    })

    it('renders role grants', () => {
      render(
        <SharingPanel
          userGrants={[]}
          roleGrants={[grant('dev-team', Role.EDITOR), grant('platform-team', Role.OWNER)]}
          isOwner={false}
          onSave={vi.fn()}
          isSaving={false}
        />,
      )

      expect(screen.getByText('dev-team')).toBeInTheDocument()
      expect(screen.getByText('platform-team')).toBeInTheDocument()
    })

    it('shows empty state when no grants', () => {
      render(
        <SharingPanel
          userGrants={[]}
          roleGrants={[]}
          isOwner={false}
          onSave={vi.fn()}
          isSaving={false}
        />,
      )

      expect(screen.getByText(/no sharing grants/i)).toBeInTheDocument()
    })

    it('displays time bounds in read mode', () => {
      const nbf = BigInt(1704067200) // 2024-01-01T00:00:00Z
      const exp = BigInt(1735689600) // 2025-01-01T00:00:00Z

      render(
        <SharingPanel
          userGrants={[grant('alice@example.com', Role.OWNER, nbf, exp)]}
          roleGrants={[]}
          isOwner={false}
          onSave={vi.fn()}
          isSaving={false}
        />,
      )

      // Should show "from" and "until" text in the secondary line
      expect(screen.getByText(/from/)).toBeInTheDocument()
      expect(screen.getByText(/until/)).toBeInTheDocument()
    })

    it('shows "no start restriction" and "no expiration" when time bounds are unset', () => {
      render(
        <SharingPanel
          userGrants={[grant('alice@example.com', Role.OWNER)]}
          roleGrants={[grant('dev-team', Role.EDITOR)]}
          isOwner={false}
          onSave={vi.fn()}
          isSaving={false}
        />,
      )

      // Both user and role grants should show explicit unset indicators
      const noStartTexts = screen.getAllByText(/no start restriction/i)
      expect(noStartTexts.length).toBe(2)
      const noExpTexts = screen.getAllByText(/no expiration/i)
      expect(noExpTexts.length).toBe(2)
    })

    it('shows partial time bounds when only one is set', () => {
      const nbf = BigInt(1704067200) // 2024-01-01T00:00:00Z
      render(
        <SharingPanel
          userGrants={[grant('alice@example.com', Role.OWNER, nbf)]}
          roleGrants={[]}
          isOwner={false}
          onSave={vi.fn()}
          isSaving={false}
        />,
      )

      expect(screen.getByText(/from/)).toBeInTheDocument()
      expect(screen.getByText(/no expiration/i)).toBeInTheDocument()
    })
  })

  describe('owner edit mode', () => {
    it('shows edit button for owners', () => {
      render(
        <SharingPanel
          userGrants={[grant('alice@example.com', Role.OWNER)]}
          roleGrants={[]}
          isOwner={true}
          onSave={vi.fn()}
          isSaving={false}
        />,
      )

      expect(screen.getByRole('button', { name: /edit/i })).toBeInTheDocument()
    })

    it('does not show edit button for non-owners', () => {
      render(
        <SharingPanel
          userGrants={[grant('alice@example.com', Role.OWNER)]}
          roleGrants={[]}
          isOwner={false}
          onSave={vi.fn()}
          isSaving={false}
        />,
      )

      expect(screen.queryByRole('button', { name: /edit/i })).not.toBeInTheDocument()
    })

    it('shows save and cancel buttons in edit mode', () => {
      render(
        <SharingPanel
          userGrants={[grant('alice@example.com', Role.OWNER)]}
          roleGrants={[]}
          isOwner={true}
          onSave={vi.fn()}
          isSaving={false}
        />,
      )

      fireEvent.click(screen.getByRole('button', { name: /edit/i }))

      expect(screen.getByRole('button', { name: /save/i })).toBeInTheDocument()
      expect(screen.getByRole('button', { name: /cancel/i })).toBeInTheDocument()
    })

    it('shows datetime fields in edit mode', () => {
      render(
        <SharingPanel
          userGrants={[grant('alice@example.com', Role.OWNER)]}
          roleGrants={[]}
          isOwner={true}
          onSave={vi.fn()}
          isSaving={false}
        />,
      )

      fireEvent.click(screen.getByRole('button', { name: /edit/i }))

      expect(screen.getByText(/not before/i)).toBeInTheDocument()
      expect(screen.getByText(/expires/i)).toBeInTheDocument()
    })
  })

  describe('add grant', () => {
    it('adds a new user grant in edit mode', () => {
      render(
        <SharingPanel
          userGrants={[grant('alice@example.com', Role.OWNER)]}
          roleGrants={[]}
          isOwner={true}
          onSave={vi.fn()}
          isSaving={false}
        />,
      )

      fireEvent.click(screen.getByRole('button', { name: /edit/i }))
      fireEvent.click(screen.getByRole('button', { name: /add user/i }))

      // Should show a new empty row
      const principalInputs = screen.getAllByPlaceholderText(/email/i)
      expect(principalInputs.length).toBeGreaterThanOrEqual(1)
    })

    it('adds a new role grant in edit mode', () => {
      render(
        <SharingPanel
          userGrants={[]}
          roleGrants={[grant('dev-team', Role.EDITOR)]}
          isOwner={true}
          onSave={vi.fn()}
          isSaving={false}
        />,
      )

      fireEvent.click(screen.getByRole('button', { name: /edit/i }))
      fireEvent.click(screen.getByRole('button', { name: /add role/i }))

      const principalInputs = screen.getAllByPlaceholderText(/role/i)
      expect(principalInputs.length).toBeGreaterThanOrEqual(1)
    })
  })

  describe('remove grant', () => {
    it('removes a grant in edit mode', () => {
      render(
        <SharingPanel
          userGrants={[grant('alice@example.com', Role.OWNER), grant('bob@example.com', Role.VIEWER)]}
          roleGrants={[]}
          isOwner={true}
          onSave={vi.fn()}
          isSaving={false}
        />,
      )

      fireEvent.click(screen.getByRole('button', { name: /edit/i }))

      // Remove bob
      const removeButtons = screen.getAllByLabelText(/remove/i)
      fireEvent.click(removeButtons[1]) // second user

      expect(screen.queryByDisplayValue('bob@example.com')).not.toBeInTheDocument()
    })

    it('preserves a focused draft row identity when an earlier row is removed', () => {
      function DraftHarness() {
        const [userGrants, setUserGrants] = useState([
          grant('alice@example.com', Role.OWNER),
          grant('bob@example.com', Role.VIEWER),
        ])
        const [roleGrants, setRoleGrants] = useState<Grant[]>([])

        return (
          <SharingPanel
            userGrants={userGrants}
            roleGrants={roleGrants}
            isOwner
            onSave={vi.fn()}
            isSaving={false}
            draft
            onDraftChange={(users, roles) => {
              setUserGrants(users)
              setRoleGrants(roles)
            }}
          />
        )
      }

      render(<DraftHarness />)
      const bobInput = screen.getByDisplayValue('bob@example.com')
      bobInput.focus()

      fireEvent.click(screen.getAllByRole('button', { name: 'remove' })[0])

      expect(screen.getByDisplayValue('bob@example.com')).toBe(bobInput)
      expect(bobInput).toHaveFocus()
    })

    it('reconciles draft rows when the parent replaces the grants', () => {
      const props = {
        roleGrants: [] as Grant[],
        isOwner: true,
        onSave: vi.fn(),
        isSaving: false,
        draft: true,
        onDraftChange: vi.fn(),
      }
      const { rerender } = render(
        <SharingPanel {...props} userGrants={[grant('alice@example.com', Role.OWNER)]} />,
      )

      rerender(
        <SharingPanel {...props} userGrants={[grant('charlie@example.com', Role.EDITOR)]} />,
      )

      expect(screen.queryByDisplayValue('alice@example.com')).not.toBeInTheDocument()
      expect(screen.getByDisplayValue('charlie@example.com')).toBeInTheDocument()
    })
  })

  describe('save', () => {
    it('calls onSave with updated grants', async () => {
      const onSave = vi.fn().mockResolvedValue(undefined)

      render(
        <SharingPanel
          userGrants={[grant('alice@example.com', Role.OWNER)]}
          roleGrants={[grant('dev-team', Role.EDITOR)]}
          isOwner={true}
          onSave={onSave}
          isSaving={false}
        />,
      )

      fireEvent.click(screen.getByRole('button', { name: /edit/i }))
      fireEvent.click(screen.getByRole('button', { name: /save/i }))

      await waitFor(() => {
        expect(onSave).toHaveBeenCalledWith(
          [{ principal: 'alice@example.com', role: Role.OWNER }],
          [{ principal: 'dev-team', role: Role.EDITOR }],
        )
      })
    })

    it('preserves nbf/exp through save', async () => {
      const onSave = vi.fn().mockResolvedValue(undefined)
      const nbf = BigInt(1704067200)
      const exp = BigInt(1735689600)

      render(
        <SharingPanel
          userGrants={[grant('alice@example.com', Role.OWNER, nbf, exp)]}
          roleGrants={[]}
          isOwner={true}
          onSave={onSave}
          isSaving={false}
        />,
      )

      fireEvent.click(screen.getByRole('button', { name: /edit/i }))
      fireEvent.click(screen.getByRole('button', { name: /save/i }))

      await waitFor(() => {
        expect(onSave).toHaveBeenCalled()
        const savedUsers = onSave.mock.calls[0][0]
        expect(savedUsers[0].nbf).toBe(nbf)
        expect(savedUsers[0].exp).toBe(exp)
      })
    })

    it('disables save button while saving', () => {
      render(
        <SharingPanel
          userGrants={[grant('alice@example.com', Role.OWNER)]}
          roleGrants={[]}
          isOwner={true}
          onSave={vi.fn()}
          isSaving={true}
        />,
      )

      fireEvent.click(screen.getByRole('button', { name: /edit/i }))

      expect(screen.getByRole('button', { name: /saving/i })).toBeDisabled()
    })

    it('exits edit mode after successful save', async () => {
      const onSave = vi.fn().mockResolvedValue(undefined)

      render(
        <SharingPanel
          userGrants={[grant('alice@example.com', Role.OWNER)]}
          roleGrants={[]}
          isOwner={true}
          onSave={onSave}
          isSaving={false}
        />,
      )

      fireEvent.click(screen.getByRole('button', { name: /edit/i }))
      fireEvent.click(screen.getByRole('button', { name: /save/i }))

      await waitFor(() => {
        expect(screen.getByRole('button', { name: /edit/i })).toBeInTheDocument()
      })
    })
  })

  describe('error handling', () => {
    it('keeps edit mode and shows error when save fails', async () => {
      const onSave = vi.fn().mockRejectedValue(new Error('permission denied'))

      render(
        <SharingPanel
          userGrants={[grant('alice@example.com', Role.OWNER)]}
          roleGrants={[]}
          isOwner={true}
          onSave={onSave}
          isSaving={false}
        />,
      )

      fireEvent.click(screen.getByRole('button', { name: /edit/i }))
      fireEvent.click(screen.getByRole('button', { name: /save/i }))

      await waitFor(() => {
        expect(screen.getByRole('alert')).toBeInTheDocument()
        expect(screen.getByText(/permission denied/i)).toBeInTheDocument()
      })

      // Should still be in edit mode (save/cancel buttons visible)
      expect(screen.getByRole('button', { name: /save/i })).toBeInTheDocument()
      expect(screen.getByRole('button', { name: /cancel/i })).toBeInTheDocument()
    })

    it('clears error when user cancels edit mode', async () => {
      const onSave = vi.fn().mockRejectedValue(new Error('server error'))

      render(
        <SharingPanel
          userGrants={[grant('alice@example.com', Role.OWNER)]}
          roleGrants={[]}
          isOwner={true}
          onSave={onSave}
          isSaving={false}
        />,
      )

      fireEvent.click(screen.getByRole('button', { name: /edit/i }))
      fireEvent.click(screen.getByRole('button', { name: /save/i }))

      await waitFor(() => {
        expect(screen.getByRole('alert')).toBeInTheDocument()
      })

      fireEvent.click(screen.getByRole('button', { name: /cancel/i }))

      expect(screen.queryByRole('alert')).not.toBeInTheDocument()
    })
  })

  describe('expiration UTC behavior', () => {
    it('stores midnight UTC when a date is selected for user exp', async () => {
      const onSave = vi.fn().mockResolvedValue(undefined)
      const { container } = render(
        <SharingPanel
          userGrants={[grant('alice@example.com', Role.VIEWER)]}
          roleGrants={[]}
          isOwner={true}
          onSave={onSave}
          isSaving={false}
        />,
      )

      fireEvent.click(screen.getByRole('button', { name: /edit/i }))

      // datetime-local inputs in order: user nbf (0), user exp (1)
      const datetimeInputs = container.querySelectorAll('input[type="datetime-local"]')
      const expInput = datetimeInputs[1]
      fireEvent.change(expInput, { target: { value: '2026-04-15T14:30' } })
      fireEvent.click(screen.getByRole('button', { name: /save/i }))

      await waitFor(() => {
        const savedUsers = onSave.mock.calls[0][0]
        const expectedTs = BigInt(Math.floor(new Date('2026-04-15T00:00:00Z').getTime() / 1000))
        expect(savedUsers[0].exp).toBe(expectedTs)
      })
    })

    it('does NOT auto-populate exp on focus when unset', () => {
      const { container } = render(
        <SharingPanel
          userGrants={[grant('alice@example.com', Role.VIEWER)]}
          roleGrants={[]}
          isOwner={true}
          onSave={vi.fn()}
          isSaving={false}
        />,
      )

      fireEvent.click(screen.getByRole('button', { name: /edit/i }))

      const datetimeInputs = container.querySelectorAll('input[type="datetime-local"]')
      const expInput = datetimeInputs[1]
      expect(expInput).toHaveValue('')
      fireEvent.focus(expInput)
      // Should still be empty — no auto-populate on focus
      expect(expInput).toHaveValue('')
    })

    it('shows "Not set" text and Set button for unset nbf and exp in edit mode', () => {
      render(
        <SharingPanel
          userGrants={[grant('alice@example.com', Role.VIEWER)]}
          roleGrants={[]}
          isOwner={true}
          onSave={vi.fn()}
          isSaving={false}
        />,
      )

      fireEvent.click(screen.getByRole('button', { name: /edit/i }))

      // Should show "Not set" placeholder and "Set" buttons for both nbf and exp
      const setButtons = screen.getAllByRole('button', { name: /^set$/i })
      expect(setButtons.length).toBeGreaterThanOrEqual(2) // at least nbf + exp
    })

    it('populates exp with default when Set button is clicked', () => {
      const { container } = render(
        <SharingPanel
          userGrants={[grant('alice@example.com', Role.VIEWER)]}
          roleGrants={[]}
          isOwner={true}
          onSave={vi.fn()}
          isSaving={false}
        />,
      )

      fireEvent.click(screen.getByRole('button', { name: /edit/i }))

      // exp input should be empty initially
      const datetimeInputs = container.querySelectorAll('input[type="datetime-local"]')
      const expInput = datetimeInputs[1]
      expect(expInput).toHaveValue('')

      // Click the Set button for Expires (second Set button)
      const setButtons = screen.getAllByRole('button', { name: /^set$/i })
      fireEvent.click(setButtons[1]) // exp Set button

      // Now the input should be populated
      expect(expInput).not.toHaveValue('')
    })

    it('populates nbf with default when Set button is clicked', () => {
      const { container } = render(
        <SharingPanel
          userGrants={[grant('alice@example.com', Role.VIEWER)]}
          roleGrants={[]}
          isOwner={true}
          onSave={vi.fn()}
          isSaving={false}
        />,
      )

      fireEvent.click(screen.getByRole('button', { name: /edit/i }))

      // nbf input should be empty initially
      const datetimeInputs = container.querySelectorAll('input[type="datetime-local"]')
      const nbfInput = datetimeInputs[0]
      expect(nbfInput).toHaveValue('')

      // Click the Set button for Not before (first Set button)
      const setButtons = screen.getAllByRole('button', { name: /^set$/i })
      fireEvent.click(setButtons[0]) // nbf Set button

      // Now the input should be populated
      expect(nbfInput).not.toHaveValue('')
    })

    it('shows Set buttons for role grants too', () => {
      render(
        <SharingPanel
          userGrants={[]}
          roleGrants={[grant('dev-team', Role.EDITOR)]}
          isOwner={true}
          onSave={vi.fn()}
          isSaving={false}
        />,
      )

      fireEvent.click(screen.getByRole('button', { name: /edit/i }))

      const setButtons = screen.getAllByRole('button', { name: /^set$/i })
      expect(setButtons.length).toBeGreaterThanOrEqual(2)
    })

    it('displays UTC midnight timestamp correctly in exp field', () => {
      const exp = BigInt(Math.floor(new Date('2026-01-01T00:00:00Z').getTime() / 1000))
      const { container } = render(
        <SharingPanel
          userGrants={[grant('alice@example.com', Role.VIEWER, undefined, exp)]}
          roleGrants={[]}
          isOwner={true}
          onSave={vi.fn()}
          isSaving={false}
        />,
      )

      fireEvent.click(screen.getByRole('button', { name: /edit/i }))

      const datetimeInputs = container.querySelectorAll('input[type="datetime-local"]')
      const expInput = datetimeInputs[1]
      expect(expInput).toHaveValue('2026-01-01T00:00')
    })

    it('stores midnight UTC when a date is selected for role exp', async () => {
      const onSave = vi.fn().mockResolvedValue(undefined)
      const { container } = render(
        <SharingPanel
          userGrants={[]}
          roleGrants={[grant('dev-team', Role.EDITOR)]}
          isOwner={true}
          onSave={onSave}
          isSaving={false}
        />,
      )

      fireEvent.click(screen.getByRole('button', { name: /edit/i }))

      const datetimeInputs = container.querySelectorAll('input[type="datetime-local"]')
      const expInput = datetimeInputs[1]
      fireEvent.change(expInput, { target: { value: '2026-06-30T09:15' } })
      fireEvent.click(screen.getByRole('button', { name: /save/i }))

      await waitFor(() => {
        const savedRoles = onSave.mock.calls[0][1]
        const expectedTs = BigInt(Math.floor(new Date('2026-06-30T00:00:00Z').getTime() / 1000))
        expect(savedRoles[0].exp).toBe(expectedTs)
      })
    })
  })

  describe('cancel', () => {
    it('reverts changes on cancel', () => {
      render(
        <SharingPanel
          userGrants={[grant('alice@example.com', Role.OWNER), grant('bob@example.com', Role.VIEWER)]}
          roleGrants={[]}
          isOwner={true}
          onSave={vi.fn()}
          isSaving={false}
        />,
      )

      fireEvent.click(screen.getByRole('button', { name: /edit/i }))

      // Remove bob
      const removeButtons = screen.getAllByLabelText(/remove/i)
      fireEvent.click(removeButtons[1])

      // Cancel
      fireEvent.click(screen.getByRole('button', { name: /cancel/i }))

      // Bob should be back
      expect(screen.getByText('bob@example.com')).toBeInTheDocument()
    })
  })

  describe('grants the console does not manage', () => {
    const readOnly = { ...grant('ops@example.com', Role.VIEWER), readOnly: true }

    it('marks them read-only', () => {
      render(
        <SharingPanel userGrants={[readOnly]} roleGrants={[]} isOwner={true} onSave={vi.fn()} isSaving={false} />,
      )
      expect(screen.getByText('ops@example.com')).toBeInTheDocument()
      expect(screen.getByText('read-only')).toBeInTheDocument()
    })

    it('shows them apart in edit mode and does not send them', async () => {
      const onSave = vi.fn().mockResolvedValue(undefined)
      render(
        <SharingPanel
          userGrants={[readOnly, grant('alice@example.com', Role.OWNER)]}
          roleGrants={[]}
          isOwner={true}
          onSave={onSave}
          isSaving={false}
        />,
      )
      fireEvent.click(screen.getByRole('button', { name: /edit/i }))

      const fixed = screen.getByRole('list', { name: 'read-only grants' })
      expect(within(fixed).getByText('ops@example.com')).toBeInTheDocument()
      expect(screen.getAllByPlaceholderText('Email address').map((input) => (input as HTMLInputElement).value)).toEqual(['alice@example.com'])
      expect(screen.getAllByRole('button', { name: 'remove' })).toHaveLength(1)

      fireEvent.click(screen.getByRole('button', { name: /save/i }))
      await waitFor(() => {
        expect(onSave).toHaveBeenCalledWith([{ principal: 'alice@example.com', role: Role.OWNER }], [])
      })
    })
  })

  describe('grants to subjects who are no people', () => {
    const serviceAccount = { ...grant('team-api/ci', Role.VIEWER), readOnly: true, subjectKind: 'ServiceAccount' }
    const everyone = { ...grant('system:authenticated', Role.VIEWER), readOnly: true, subjectKind: 'Group' }

    it('shows them read-only with their kind', () => {
      render(
        <SharingPanel userGrants={[serviceAccount]} roleGrants={[everyone]} isOwner={true} onSave={vi.fn()} isSaving={false} />,
      )
      expect(screen.getByText('team-api/ci')).toBeInTheDocument()
      expect(screen.getByText('ServiceAccount')).toBeInTheDocument()
      expect(screen.getByText('system:authenticated')).toBeInTheDocument()
      expect(screen.getByText('Group')).toBeInTheDocument()
      expect(screen.getAllByText('read-only')).toHaveLength(2)
    })

    it('keeps them out of the editor and the request', async () => {
      const onSave = vi.fn().mockResolvedValue(undefined)
      render(
        <SharingPanel userGrants={[serviceAccount, grant('alice@example.com', Role.OWNER)]} roleGrants={[everyone]} isOwner={true} onSave={onSave} isSaving={false} />,
      )
      fireEvent.click(screen.getByRole('button', { name: /edit/i }))
      expect(screen.getAllByRole('list', { name: 'read-only grants' })).toHaveLength(2)
      fireEvent.click(screen.getByRole('button', { name: /save/i }))
      await waitFor(() => {
        expect(onSave).toHaveBeenCalledWith([{ principal: 'alice@example.com', role: Role.OWNER }], [])
      })
    })
  })

  describe('scheduled grants the controller refused', () => {
    it('shows them read-only with why they are not in force', () => {
      const denied = { ...grant('dan@example.com', Role.EDITOR, 1798761600n), readOnly: true, status: 'Denied: the requester no longer holds the role' }
      render(<SharingPanel userGrants={[denied]} roleGrants={[]} isOwner={true} onSave={vi.fn()} isSaving={false} />)
      expect(screen.getByText('dan@example.com')).toBeInTheDocument()
      expect(screen.getByText('Not in force: Denied: the requester no longer holds the role')).toBeInTheDocument()
      expect(screen.getByText('read-only')).toBeInTheDocument()
    })
  })

  describe('hidden grants', () => {
    it('shows the person their own role and no edit button', () => {
      render(
        <SharingPanel
          userGrants={[]}
          roleGrants={[]}
          isOwner={false}
          grantsHidden={true}
          userRole={Role.EDITOR}
          onSave={vi.fn()}
          isSaving={false}
        />,
      )
      expect(screen.getByText(/only owners see who has access/i)).toBeInTheDocument()
      expect(screen.getByText('Editor')).toBeInTheDocument()
      expect(screen.queryByText(/no sharing grants/i)).not.toBeInTheDocument()
      expect(screen.queryByRole('button', { name: /edit/i })).not.toBeInTheDocument()
    })
  })

  describe('grant outcomes', () => {
    async function save(outcomes: GrantOutcome[]) {
      render(
        <SharingPanel
          userGrants={[grant('alice@example.com', Role.OWNER)]}
          roleGrants={[]}
          isOwner={true}
          onSave={vi.fn().mockResolvedValue(outcomes)}
          isSaving={false}
        />,
      )
      fireEvent.click(screen.getByRole('button', { name: /edit/i }))
      fireEvent.click(screen.getByRole('button', { name: /save/i }))
      await waitFor(() => expect(screen.queryByRole('button', { name: /save/i })).not.toBeInTheDocument())
    }

    it('lists the grants that failed or wait', async () => {
      await save([
        { principal: 'alice@example.com', state: GrantState.WRITTEN, message: '' },
        { principal: 'bob@example.com', state: GrantState.FAILED, message: 'permission denied' },
        { principal: 'dev-team', state: GrantState.PENDING, message: 'waiting for its role' },
      ])
      expect(screen.getByText(/some grants were not saved/i)).toBeInTheDocument()
      expect(screen.getByText(/Not saved: permission denied/)).toBeInTheDocument()
      expect(screen.getByText(/Pending: waiting for its role/)).toBeInTheDocument()
    })

    it('shows a note on a written grant', async () => {
      await save([{ principal: 'bob@example.com', state: GrantState.WRITTEN, message: 'written as editor' }])
      expect(screen.getByText(/some grants need attention/i)).toBeInTheDocument()
      expect(screen.getByText(/Saved: written as editor/)).toBeInTheDocument()
    })

    it('shows nothing when every grant was written', async () => {
      await save([{ principal: 'alice@example.com', state: GrantState.WRITTEN, message: '' }])
      expect(screen.queryByRole('alert')).not.toBeInTheDocument()
    })
  })
})
