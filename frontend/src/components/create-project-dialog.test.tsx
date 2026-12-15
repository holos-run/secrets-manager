import { render, screen, fireEvent, waitFor } from '@testing-library/react'
import { vi } from 'vitest'
import type { Mock } from 'vitest'
import React from 'react'

vi.mock('@/queries/organizations', () => ({
  useListOrganizations: vi.fn(),
  useCreateOrganization: vi.fn(),
}))

vi.mock('@/queries/projects', () => ({
  useListProjects: vi.fn(),
  useCreateProject: vi.fn(),
  useCheckProjectOwner: vi.fn(),
}))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))

const navigate = vi.hoisted(() => vi.fn())
vi.mock('@tanstack/react-router', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@tanstack/react-router')>()
  return {
    ...actual,
    useNavigate: () => navigate,
  }
})

vi.mock('@/components/ui/dialog', () => ({
  Dialog: ({ children, open }: { children: React.ReactNode; open?: boolean }) =>
    open ? <div data-testid="dialog">{children}</div> : null,
  DialogContent: ({ children }: { children: React.ReactNode }) => <div>{children}</div>,
  DialogHeader: ({ children }: { children: React.ReactNode }) => <div>{children}</div>,
  DialogTitle: ({ children }: { children: React.ReactNode }) => <h2>{children}</h2>,
  DialogFooter: ({ children }: { children: React.ReactNode }) => <div>{children}</div>,
}))

vi.mock('@/components/ui/input', () => ({
  Input: (props: React.InputHTMLAttributes<HTMLInputElement>) => <input {...props} />,
}))

vi.mock('@/components/ui/label', () => ({
  Label: ({ children, ...props }: React.LabelHTMLAttributes<HTMLLabelElement> & { children?: React.ReactNode }) => (
    <label {...props}>{children}</label>
  ),
}))

vi.mock('@/components/ui/textarea', () => ({
  Textarea: (props: React.TextareaHTMLAttributes<HTMLTextAreaElement>) => <textarea {...props} />,
}))

vi.mock('@/components/ui/button', () => ({
  Button: ({ children, onClick, type, disabled }: {
    children: React.ReactNode
    onClick?: () => void
    type?: string
    disabled?: boolean
  }) => (
    <button onClick={onClick} type={type as 'button' | 'submit' | 'reset'} disabled={disabled}>
      {children}
    </button>
  ),
}))

vi.mock('@/components/ui/alert', () => ({
  Alert: ({ children }: { children: React.ReactNode }) => <div role="alert">{children}</div>,
  AlertDescription: ({ children }: { children: React.ReactNode }) => <span>{children}</span>,
}))

vi.mock('@/components/ui/select', () => ({
  Select: ({ children, onValueChange, defaultValue }: {
    children: React.ReactNode
    onValueChange?: (v: string) => void
    defaultValue?: string
  }) => (
    <div data-testid="select" data-default={defaultValue}>
      {React.Children.map(children, (child) => {
        if (React.isValidElement(child)) {
          return React.cloneElement(child as React.ReactElement<{ onValueChange?: (v: string) => void }>, { onValueChange })
        }
        return child
      })}
    </div>
  ),
  SelectTrigger: ({ children }: { children: React.ReactNode }) => <div>{children}</div>,
  SelectValue: ({ placeholder }: { placeholder?: string }) => <span>{placeholder}</span>,
  SelectContent: ({ children, onValueChange }: { children: React.ReactNode; onValueChange?: (v: string) => void }) => (
    <div>
      {React.Children.map(children, (child) => {
        if (React.isValidElement(child)) {
          return React.cloneElement(child as React.ReactElement<{ onValueChange?: (v: string) => void }>, { onValueChange })
        }
        return child
      })}
    </div>
  ),
  SelectGroup: ({ children }: { children: React.ReactNode }) => <div>{children}</div>,
  SelectItem: ({ children, value, onValueChange }: { children: React.ReactNode; value: string; onValueChange?: (v: string) => void }) => (
    <button data-testid={`select-item-${value}`} onClick={() => onValueChange?.(value)}>
      {children}
    </button>
  ),
}))

import { useListOrganizations } from '@/queries/organizations'
import { useCheckProjectOwner, useCreateProject } from '@/queries/projects'
import { finishSetup } from '@/lib/finish-setup'
import { CreateProjectDialog } from './create-project-dialog'
import { toast } from 'sonner'

describe('CreateProjectDialog', () => {
  const mockMutateAsync = vi.fn()
  const checkOwner = vi.fn()
  const onOpenChange = vi.fn()

  beforeEach(() => {
    vi.clearAllMocks()
    ;(useListOrganizations as Mock).mockReturnValue({
      data: { organizations: [{ name: 'my-org', displayName: 'My Org' }] },
      isLoading: false,
    })
    ;(useCreateProject as Mock).mockReturnValue({
      mutateAsync: mockMutateAsync,
      isPending: false,
    })
    ;(useCheckProjectOwner as Mock).mockReturnValue(checkOwner)
  })

  it('renders org select, displayName, name, and description when open', () => {
    render(<CreateProjectDialog open={true} onOpenChange={onOpenChange} />)
    expect(screen.getByPlaceholderText(/my-project/i)).toBeDefined()
    expect(screen.getByPlaceholderText(/my project/i)).toBeDefined()
    expect(screen.getByPlaceholderText(/optional description/i)).toBeDefined()
    expect(screen.getByTestId('select')).toBeDefined()
  })

  it('does not render when closed', () => {
    render(<CreateProjectDialog open={false} onOpenChange={onOpenChange} />)
    expect(screen.queryByTestId('dialog')).toBeNull()
  })

  it('pre-selects defaultOrganization in the org select', () => {
    render(<CreateProjectDialog open={true} onOpenChange={onOpenChange} defaultOrganization="my-org" />)
    const select = screen.getByTestId('select')
    expect(select.getAttribute('data-default')).toBe('my-org')
  })

  it('auto-derives name from display name as user types', () => {
    render(<CreateProjectDialog open={true} onOpenChange={onOpenChange} />)
    fireEvent.change(screen.getByPlaceholderText(/my project/i), { target: { value: 'Test Project' } })
    expect((screen.getByPlaceholderText(/my-project/i) as HTMLInputElement).value).toBe('test-project')
  })

  it('stops auto-deriving name once user manually edits name field', () => {
    render(<CreateProjectDialog open={true} onOpenChange={onOpenChange} />)
    fireEvent.change(screen.getByPlaceholderText(/my project/i), { target: { value: 'Test Project' } })
    fireEvent.change(screen.getByPlaceholderText(/my-project/i), { target: { value: 'custom-slug' } })
    fireEvent.change(screen.getByPlaceholderText(/my project/i), { target: { value: 'Test Project Updated' } })
    expect((screen.getByPlaceholderText(/my-project/i) as HTMLInputElement).value).toBe('custom-slug')
  })

  it('shows reset link when name has been manually edited', () => {
    render(<CreateProjectDialog open={true} onOpenChange={onOpenChange} />)
    fireEvent.change(screen.getByPlaceholderText(/my project/i), { target: { value: 'Test Project' } })
    fireEvent.change(screen.getByPlaceholderText(/my-project/i), { target: { value: 'custom-slug' } })
    expect(screen.getByText(/auto-derive from display name/i)).toBeDefined()
  })

  it('re-enables auto-derivation when reset link is clicked', () => {
    render(<CreateProjectDialog open={true} onOpenChange={onOpenChange} />)
    fireEvent.change(screen.getByPlaceholderText(/my project/i), { target: { value: 'Test Project' } })
    fireEvent.change(screen.getByPlaceholderText(/my-project/i), { target: { value: 'custom-slug' } })
    fireEvent.click(screen.getByText(/auto-derive from display name/i))
    expect((screen.getByPlaceholderText(/my-project/i) as HTMLInputElement).value).toBe('test-project')
    fireEvent.change(screen.getByPlaceholderText(/my project/i), { target: { value: 'New Project' } })
    expect((screen.getByPlaceholderText(/my-project/i) as HTMLInputElement).value).toBe('new-project')
  })

  it('calls mutateAsync with correct organization field on submit', async () => {
    mockMutateAsync.mockResolvedValue({ name: 'new-project' })
    render(<CreateProjectDialog open={true} onOpenChange={onOpenChange} defaultOrganization="my-org" />)

    fireEvent.change(screen.getByPlaceholderText(/my project/i), { target: { value: 'New Project' } })
    fireEvent.submit(screen.getByRole('form'))

    await waitFor(() => {
      expect(mockMutateAsync).toHaveBeenCalledWith(
        expect.objectContaining({ name: 'new-project', organization: 'my-org' })
      )
    })
  })

  it('closes dialog on successful create', async () => {
    mockMutateAsync.mockResolvedValue({ name: 'new-project' })
    render(<CreateProjectDialog open={true} onOpenChange={onOpenChange} defaultOrganization="my-org" />)

    fireEvent.change(screen.getByPlaceholderText(/my project/i), { target: { value: 'New Project' } })
    fireEvent.submit(screen.getByRole('form'))

    await waitFor(() => {
      expect(onOpenChange).toHaveBeenCalledWith(false)
    })
    expect(toast.success).toHaveBeenCalledWith('Project created')
  })

  it('renders error alert on server error', async () => {
    mockMutateAsync.mockRejectedValue(new Error('project already exists'))
    render(<CreateProjectDialog open={true} onOpenChange={onOpenChange} defaultOrganization="my-org" />)

    fireEvent.change(screen.getByPlaceholderText(/my project/i), { target: { value: 'Taken Project' } })
    fireEvent.submit(screen.getByRole('form'))

    await waitFor(() => {
      expect(screen.getByRole('alert')).toBeDefined()
      expect(screen.getByText(/project already exists/i)).toBeDefined()
    })
    expect(toast.error).toHaveBeenCalledWith('project already exists')
  })

  it('does not close dialog on error', async () => {
    mockMutateAsync.mockRejectedValue(new Error('server error'))
    render(<CreateProjectDialog open={true} onOpenChange={onOpenChange} defaultOrganization="my-org" />)

    fireEvent.change(screen.getByPlaceholderText(/my project/i), { target: { value: 'Bad Project' } })
    fireEvent.submit(screen.getByRole('form'))

    await waitFor(() => {
      expect(onOpenChange).not.toHaveBeenCalledWith(false)
    })
  })

  describe('when the create is pending', () => {
    const saved = { ...finishSetup }
    beforeEach(() => {
      finishSetup.intervalMs = 0
      finishSetup.attempts = 3
    })
    afterEach(() => Object.assign(finishSetup, saved))

    it('opens the project only once the owner role is there', async () => {
      let finish: (value: boolean) => void = () => {}
      mockMutateAsync.mockResolvedValueOnce({ name: 'new-project', pending: true })
      checkOwner
        .mockResolvedValueOnce(false)
        .mockReturnValueOnce(new Promise((resolve) => { finish = resolve }))
      render(<CreateProjectDialog open={true} onOpenChange={onOpenChange} defaultOrganization="my-org" />)

      fireEvent.change(screen.getByPlaceholderText(/my project/i), { target: { value: 'New Project' } })
      fireEvent.submit(screen.getByRole('form'))

      expect(await screen.findByText('Finishing setup…', { selector: 'p' })).toBeDefined()
      await waitFor(() => expect(checkOwner).toHaveBeenCalledTimes(2))
      expect(navigate).not.toHaveBeenCalled()

      finish(true)
      await waitFor(() => expect(onOpenChange).toHaveBeenCalledWith(false))
      expect(navigate).toHaveBeenCalledWith({
        to: '/projects/$projectName/secrets',
        params: { projectName: 'new-project' },
      })
      expect(toast.success).toHaveBeenCalledWith('Project created')
      expect(mockMutateAsync).toHaveBeenCalledTimes(1)
    })

    it('does not open a project whose setup does not finish', async () => {
      mockMutateAsync.mockResolvedValue({ name: 'new-project', pending: true })
      checkOwner.mockResolvedValue(false)
      render(<CreateProjectDialog open={true} onOpenChange={onOpenChange} defaultOrganization="my-org" />)

      fireEvent.change(screen.getByPlaceholderText(/my project/i), { target: { value: 'New Project' } })
      fireEvent.submit(screen.getByRole('form'))

      expect(await screen.findByText(/setup is taking longer than expected/i)).toBeDefined()
      expect(navigate).not.toHaveBeenCalled()
      expect(onOpenChange).not.toHaveBeenCalledWith(false)
    })

    it('does not open the project after the dialog closes', async () => {
      let finish: (value: boolean) => void = () => {}
      mockMutateAsync.mockResolvedValueOnce({ name: 'new-project', pending: true })
      checkOwner.mockReturnValueOnce(new Promise((resolve) => { finish = resolve }))
      const onCreated = vi.fn()
      const { rerender } = render(
        <CreateProjectDialog open={true} onOpenChange={onOpenChange} defaultOrganization="my-org" onCreated={onCreated} />,
      )

      fireEvent.change(screen.getByPlaceholderText(/my project/i), { target: { value: 'New Project' } })
      fireEvent.submit(screen.getByRole('form'))
      await waitFor(() => expect(checkOwner).toHaveBeenCalledTimes(1))

      rerender(<CreateProjectDialog open={false} onOpenChange={onOpenChange} defaultOrganization="my-org" onCreated={onCreated} />)
      finish(true)
      await new Promise((resolve) => setTimeout(resolve, 10))

      expect(checkOwner).toHaveBeenCalledTimes(1)
      expect(navigate).not.toHaveBeenCalled()
      expect(onCreated).not.toHaveBeenCalled()
      expect(toast.success).not.toHaveBeenCalled()
    })

    it('stops when the dialog unmounts', async () => {
      mockMutateAsync.mockResolvedValueOnce({ name: 'new-project', pending: true })
      checkOwner.mockReturnValue(new Promise(() => {}))
      const { unmount } = render(<CreateProjectDialog open={true} onOpenChange={onOpenChange} defaultOrganization="my-org" />)

      fireEvent.change(screen.getByPlaceholderText(/my project/i), { target: { value: 'New Project' } })
      fireEvent.submit(screen.getByRole('form'))
      await waitFor(() => expect(checkOwner).toHaveBeenCalledTimes(1))
      const signal: AbortSignal = checkOwner.mock.calls[0][1]

      unmount()
      expect(signal.aborted).toBe(true)
    })
  })
})
