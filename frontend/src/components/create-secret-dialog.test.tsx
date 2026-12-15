import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { vi } from 'vitest'
import type { Mock } from 'vitest'
import { Role } from '@/gen/holos/console/v1/rbac_pb'

vi.mock('@/queries/secrets', () => ({ useCreateSecret: vi.fn() }))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn(), warning: vi.fn() } }))

import { useCreateSecret } from '@/queries/secrets'
import { toast } from 'sonner'
import { GrantState } from '@/gen/holos/console/v1/secrets_pb'
import { finishSetup } from '@/lib/finish-setup'
import { CreateSecretDialog } from './create-secret-dialog'

describe('CreateSecretDialog', () => {
  const mutateAsync = vi.fn()

  beforeEach(() => {
    vi.clearAllMocks()
    mutateAsync.mockResolvedValue({})
    ;(useCreateSecret as Mock).mockReturnValue({ mutateAsync, isPending: false })
  })

  function renderDialog(onOpenChange = vi.fn()) {
    return render(
      <CreateSecretDialog
        open
        onOpenChange={onOpenChange}
        projectName="test-project"
        creatorEmail="owner@example.com"
        defaultUserGrants={[{ principal: 'editor@example.com', role: Role.EDITOR }]}
        defaultRoleGrants={[{ principal: 'engineering', role: Role.VIEWER }]}
      />,
    )
  }

  it('validates that a secret name is present', () => {
    renderDialog()
    fireEvent.click(screen.getByRole('button', { name: /^create$/i }))
    expect(screen.getByText('Secret name is required')).toBeInTheDocument()
    expect(mutateAsync).not.toHaveBeenCalled()
  })

  it('pre-populates creator and project default grants through SharingPanel', () => {
    renderDialog()
    expect(screen.getByDisplayValue('owner@example.com')).toBeInTheDocument()
    expect(screen.getByDisplayValue('editor@example.com')).toBeInTheDocument()
    expect(screen.getByDisplayValue('engineering')).toBeInTheDocument()
  })

  it('associates form labels and groups the secret data fields', () => {
    renderDialog()

    expect(screen.getByLabelText('Name')).toHaveAttribute('id', 'secret-name')
    expect(screen.getByLabelText('Description')).toHaveAttribute('id', 'secret-description')
    expect(screen.getByLabelText('URL')).toHaveAttribute('id', 'secret-url')
    expect(screen.getByRole('group', { name: 'Data' })).toBeInTheDocument()
  })

  it('keeps a new grant input focused while typing its principal', async () => {
    const { userEvent } = await import('@testing-library/user-event')
    const user = userEvent.setup()
    renderDialog()

    await user.click(screen.getByRole('button', { name: 'Add User' }))
    const principalInput = screen.getByRole('textbox', { name: 'user 3' })
    await user.type(principalInput, 'new@example.com')

    expect(principalInput).toHaveFocus()
    expect(principalInput).toHaveValue('new@example.com')
  })

  it('submits edited grants and shows success feedback', async () => {
    renderDialog()
    fireEvent.change(screen.getByPlaceholderText('my-secret'), { target: { value: 'new-secret' } })
    fireEvent.click(screen.getAllByRole('button', { name: 'remove' })[1])
    fireEvent.click(screen.getByRole('button', { name: /^create$/i }))

    await waitFor(() => {
      expect(mutateAsync).toHaveBeenCalledWith(expect.objectContaining({
        name: 'new-secret',
        userGrants: [{ principal: 'owner@example.com', role: Role.OWNER }],
        roleGrants: [{ principal: 'engineering', role: Role.VIEWER }],
      }))
    })
    expect(toast.success).toHaveBeenCalledWith('Secret created')
  })

  it('shows mutation failures as an error toast and inline alert', async () => {
    mutateAsync.mockRejectedValue(new Error('create failed'))
    renderDialog()
    fireEvent.change(screen.getByPlaceholderText('my-secret'), { target: { value: 'new-secret' } })
    fireEvent.click(screen.getByRole('button', { name: /^create$/i }))

    expect(await screen.findByText('create failed')).toBeInTheDocument()
    expect(toast.error).toHaveBeenCalledWith('create failed')
  })

  describe('in the kubernetes mode', () => {
    const saved = { ...finishSetup }
    beforeEach(() => {
      finishSetup.intervalMs = 0
      finishSetup.attempts = 2
    })
    afterEach(() => Object.assign(finishSetup, saved))

    const result = (principal: string, role: Role, state: GrantState, message = '') => ({
      grant: { principal, role },
      state,
      message,
    })

    function create() {
      fireEvent.change(screen.getByPlaceholderText('my-secret'), { target: { value: 'new-secret' } })
      fireEvent.click(screen.getByRole('button', { name: /^create$/i }))
    }

    it('finishes setup while grants are pending, then closes', async () => {
      let finish: (value: unknown) => void = () => {}
      mutateAsync
        .mockResolvedValueOnce({
          name: 'new-secret',
          pending: true,
          userGrantResults: [result('editor@example.com', Role.EDITOR, GrantState.PENDING)],
        })
        .mockReturnValueOnce(new Promise((resolve) => { finish = resolve }))
      const onOpenChange = vi.fn()
      renderDialog(onOpenChange)
      create()

      expect(await screen.findByText('Finishing setup…', { selector: 'p' })).toBeInTheDocument()
      expect(screen.getByRole('button', { name: 'Finishing setup…' })).toBeDisabled()

      finish({
        name: 'new-secret',
        pending: false,
        userGrantResults: [
          result('owner@example.com', Role.OWNER, GrantState.SKIPPED),
          result('editor@example.com', Role.EDITOR, GrantState.WRITTEN),
        ],
      })
      await waitFor(() => expect(onOpenChange).toHaveBeenCalledWith(false))
      expect(toast.success).toHaveBeenCalledWith('Secret created')
      expect(mutateAsync).toHaveBeenCalledTimes(2)
      expect(mutateAsync.mock.calls[1][0]).toEqual(mutateAsync.mock.calls[0][0])
    })

    it('lists the grants that failed, and closes on Done', async () => {
      mutateAsync.mockResolvedValue({
        name: 'new-secret',
        pending: false,
        userGrantResults: [
          result('owner@example.com', Role.OWNER, GrantState.SKIPPED),
          result('editor@example.com', Role.EDITOR, GrantState.FAILED, 'permission denied: requires project owner'),
        ],
        roleGrantResults: [result('engineering', Role.VIEWER, GrantState.WRITTEN)],
      })
      const onOpenChange = vi.fn()
      renderDialog(onOpenChange)
      create()

      const list = await screen.findByRole('list', { name: 'Grants not written' })
      expect(list).toHaveTextContent('editor@example.com (Editor): permission denied: requires project owner')
      expect(list).not.toHaveTextContent('owner@example.com')
      expect(list).not.toHaveTextContent('engineering')
      expect(toast.warning).toHaveBeenCalled()
      expect(onOpenChange).not.toHaveBeenCalled()
      expect(screen.queryByRole('button', { name: 'Try again' })).toBeNull()

      fireEvent.click(screen.getByRole('button', { name: 'Done' }))
      expect(onOpenChange).toHaveBeenCalledWith(false)
    })

    it('offers to try again when grants are still pending', async () => {
      mutateAsync.mockResolvedValue({
        name: 'new-secret',
        pending: true,
        userGrantResults: [result('editor@example.com', Role.EDITOR, GrantState.PENDING, 'waiting for the roles')],
      })
      renderDialog()
      create()

      expect(await screen.findByRole('list', { name: 'Grants not written' })).toHaveTextContent('waiting for the roles')
      expect(mutateAsync).toHaveBeenCalledTimes(3)

      fireEvent.click(screen.getByRole('button', { name: 'Try again' }))
      await waitFor(() => expect(mutateAsync).toHaveBeenCalledTimes(6))
    })
  })
})
