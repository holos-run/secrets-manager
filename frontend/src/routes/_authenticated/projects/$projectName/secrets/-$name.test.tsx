import { render, screen, fireEvent, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { vi } from 'vitest'
import type { Mock } from 'vitest'
import React from 'react'

vi.mock('@tanstack/react-router', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@tanstack/react-router')>()
  return {
    ...actual,
    createFileRoute: () => () => ({
      useParams: () => ({ projectName: 'test-project', name: 'test-secret' }),
    }),
    useNavigate: () => vi.fn(),
  }
})

vi.mock('@/queries/secrets', () => ({
  useGetSecret: vi.fn(),
  useGetSecretMetadata: vi.fn(),
  useGetSecretRaw: vi.fn(),
  useUpdateSecret: vi.fn(),
  useUpdateSecretSharing: vi.fn(),
  useDeleteSecret: vi.fn(),
}))

vi.mock('@/lib/auth', () => ({ useAuth: vi.fn() }))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))

import { useGetSecret, useGetSecretMetadata, useGetSecretRaw, useUpdateSecret, useUpdateSecretSharing, useDeleteSecret } from '@/queries/secrets'
import { useAuth } from '@/lib/auth'
import { toast } from 'sonner'
import { SecretPage } from './$name'

const mockMetadata = {
  description: 'A test secret',
  url: 'https://example.com',
  userGrants: [{ principal: 'alice@example.com', role: 3 }] as { principal: string; role: number; readOnly?: boolean }[],
  roleGrants: [],
  userRole: 3,
  grantsHidden: false,
}

function setupMocks(overrides: { metadata?: typeof mockMetadata | null; sharingResponse?: object } = {}) {
  const metadata = overrides.metadata === undefined ? mockMetadata : overrides.metadata

  ;(useGetSecret as Mock).mockReturnValue({
    data: { key: new TextEncoder().encode('value') },
    isLoading: false,
    error: null,
  })
  ;(useGetSecretMetadata as Mock).mockReturnValue({
    data: metadata,
    isLoading: false,
  })
  ;(useGetSecretRaw as Mock).mockReturnValue({
    data: '{"kind":"Secret"}',
    error: null,
  })
  ;(useUpdateSecret as Mock).mockReturnValue({ mutateAsync: vi.fn(), isPending: false })
  ;(useUpdateSecretSharing as Mock).mockReturnValue({
    mutateAsync: vi.fn().mockResolvedValue(overrides.sharingResponse ?? { metadata, userGrantResults: [], roleGrantResults: [] }),
    isPending: false,
  })
  ;(useDeleteSecret as Mock).mockReturnValue({
    mutateAsync: vi.fn(),
    isPending: false,
    error: null,
  })
  ;(useAuth as Mock).mockReturnValue({
    isAuthenticated: true,
    isLoading: false,
    user: { profile: { email: 'alice@example.com', groups: [] } },
  })
}

describe('SecretPage sharing panel', () => {
  beforeEach(() => {
    vi.clearAllMocks()
  })

  it('renders sharing panel with user grants from metadata', () => {
    setupMocks()
    render(<SecretPage />)
    expect(screen.getByText('alice@example.com')).toBeInTheDocument()
  })

  it('shows Edit button for owners', () => {
    setupMocks()
    render(<SecretPage />)
    // alice@example.com has role 3 (OWNER) and is the logged-in user
    const editButtons = screen.getAllByRole('button', { name: /^edit$/i })
    expect(editButtons.length).toBeGreaterThanOrEqual(1)
  })

  it('calls useUpdateSecretSharing.mutateAsync on save', async () => {
    setupMocks()
    render(<SecretPage />)

    // Click the sharing panel Edit button (last Edit button in the page)
    const editButtons = screen.getAllByRole('button', { name: /^edit$/i })
    fireEvent.click(editButtons[editButtons.length - 1])

    fireEvent.click(screen.getByRole('button', { name: /^save$/i }))

    const mutateAsync = (useUpdateSecretSharing as Mock).mock.results[0].value.mutateAsync
    await waitFor(() => {
      expect(mutateAsync).toHaveBeenCalledWith(
        expect.objectContaining({
          name: 'test-secret',
        }),
      )
    })
    expect(toast.success).toHaveBeenCalledWith('Sharing saved')
  })

  it('decides who may share by the role the server sends, not the grants', () => {
    // The person's own grant says owner, but the server says editor.
    setupMocks({ metadata: { ...mockMetadata, userRole: 2 } })
    render(<SecretPage />)
    const panel = screen.getByRole('heading', { name: 'Sharing' }).parentElement!
    expect(within(panel).queryByRole('button', { name: /^edit$/i })).not.toBeInTheDocument()
  })

  it('shows only their own role to those who may not see the grants', () => {
    setupMocks({ metadata: { ...mockMetadata, userGrants: [], userRole: 1, grantsHidden: true } })
    render(<SecretPage />)
    expect(screen.getByText(/only owners see who has access/i)).toBeInTheDocument()
    expect(screen.getByText('Viewer')).toBeInTheDocument()
    expect(screen.queryByText(/no sharing grants/i)).not.toBeInTheDocument()
  })

  it('shows the grants a save did not write', async () => {
    setupMocks({
      sharingResponse: {
        metadata: mockMetadata,
        userGrantResults: [
          { grant: { principal: 'alice@example.com', role: 3 }, state: 1, message: '' },
          { grant: { principal: 'bob@example.com', role: 3 }, state: 3, message: 'permission denied: requires project owner' },
        ],
        roleGrantResults: [],
      },
    })
    render(<SecretPage />)
    const editButtons = screen.getAllByRole('button', { name: /^edit$/i })
    fireEvent.click(editButtons[editButtons.length - 1])
    fireEvent.click(screen.getByRole('button', { name: /^save$/i }))

    expect(await screen.findByText(/some grants were not saved/i)).toBeInTheDocument()
    expect(screen.getByText(/requires project owner/)).toBeInTheDocument()
    expect(toast.error).toHaveBeenCalledWith('Some grants were not saved')
    expect(toast.success).not.toHaveBeenCalled()
  })

  it('hides the grants when the person may not list the secrets', () => {
    // A viewer of this secret alone may read it, and not list the project's
    // secrets: there is no metadata.
    setupMocks({ metadata: null })
    render(<SecretPage />)
    expect(screen.getByText(/only owners see who has access/i)).toBeInTheDocument()
    expect(screen.queryByText(/no sharing grants/i)).not.toBeInTheDocument()
  })

  it("takes the role from the save, which may have removed the person's own access", async () => {
    setupMocks({
      sharingResponse: {
        metadata: { ...mockMetadata, userGrants: [], userRole: 0, grantsHidden: true },
        userGrantResults: [{ grant: { principal: 'alice@example.com', role: 3 }, state: 5, message: '' }],
        roleGrantResults: [],
      },
    })
    render(<SecretPage />)
    const editButtons = screen.getAllByRole('button', { name: /^edit$/i })
    fireEvent.click(editButtons[editButtons.length - 1])
    fireEvent.click(screen.getByRole('button', { name: /^save$/i }))

    expect(await screen.findByText(/only owners see who has access/i)).toBeInTheDocument()
    const panel = screen.getByRole('heading', { name: 'Sharing' }).parentElement!
    expect(within(panel).queryByRole('button', { name: /^edit$/i })).not.toBeInTheDocument()
  })

  it('renders no sharing grants when metadata has empty grants', () => {
    setupMocks({
      metadata: { ...mockMetadata, userGrants: [], roleGrants: [] },
    })
    render(<SecretPage />)
    expect(screen.getByText(/no sharing grants/i)).toBeInTheDocument()
  })

  it('loads the raw resource through the query hook when Resource is selected', async () => {
    const user = userEvent.setup()
    setupMocks()
    render(<SecretPage />)

    expect(useGetSecretRaw).toHaveBeenLastCalledWith('test-project', 'test-secret', false)
    await user.click(screen.getByRole('tab', { name: 'Resource' }))

    expect(useGetSecretRaw).toHaveBeenLastCalledWith('test-project', 'test-secret', true)
    expect(screen.getByText(/"kind": "Secret"/)).toBeInTheDocument()
  })
})
