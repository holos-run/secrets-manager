import { useState } from 'react'
import { useNavigate } from '@tanstack/react-router'
import {
  Dialog,
  DialogContent,
  DialogHeader,
  DialogTitle,
  DialogFooter,
} from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Textarea } from '@/components/ui/textarea'
import { Button } from '@/components/ui/button'
import { Alert, AlertDescription } from '@/components/ui/alert'
import {
  Select,
  SelectContent,
  SelectGroup,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { useListOrganizations } from '@/queries/organizations'
import { FinishingSetup } from '@/components/finishing-setup'
import { useDialogSignal } from '@/hooks/use-dialog-signal'
import { useCheckProjectOwner, useCreateProject } from '@/queries/projects'
import { untilSettled } from '@/lib/finish-setup'
import { toSlug } from '@/lib/slug'
import { toast } from 'sonner'

export interface CreateProjectDialogProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  defaultOrganization?: string
  onCreated?: (name: string) => void
}

export function CreateProjectDialog({
  open,
  onOpenChange,
  defaultOrganization,
  onCreated,
}: CreateProjectDialogProps) {
  const [displayName, setDisplayName] = useState('')
  const [name, setName] = useState('')
  const [nameEdited, setNameEdited] = useState(false)
  const [description, setDescription] = useState('')
  const [organization, setOrganization] = useState(defaultOrganization ?? '')
  const [error, setError] = useState<string | null>(null)
  const [finishing, setFinishing] = useState(false)
  const [notice, setNotice] = useState<string | null>(null)

  const { data: orgsData } = useListOrganizations()
  const organizations = orgsData?.organizations ?? []

  const { mutateAsync, isPending } = useCreateProject()
  const checkOwner = useCheckProjectOwner()
  const dialogSignal = useDialogSignal(open)
  const navigate = useNavigate()

  const handleDisplayNameChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const val = e.target.value
    setDisplayName(val)
    if (!nameEdited) {
      setName(toSlug(val))
    }
  }

  const handleNameChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    setNameEdited(true)
    setName(e.target.value)
  }

  const handleResetName = () => {
    setNameEdited(false)
    setName(toSlug(displayName))
  }

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    setError(null)
    setNotice(null)
    const signal = dialogSignal()
    try {
      const response = await mutateAsync({ name, displayName, description, organization })
      if (signal.aborted) return
      if (response.pending) {
        // Created, but the controller has not made the creator its owner
        // yet, so its page would answer 403: read it until they are, while
        // the dialog is open.
        setFinishing(true)
        const result = await untilSettled(() => checkOwner(response.name, signal), (owner) => owner, signal)
        if (!result.settled) {
          setNotice('The project was created, but setup is taking longer than expected. It will be listed once your owner access is ready.')
          return
        }
      }
      setName('')
      setDisplayName('')
      setDescription('')
      setNameEdited(false)
      onCreated?.(response.name)
      toast.success('Project created')
      onOpenChange(false)
      navigate({
        to: '/projects/$projectName/secrets',
        params: { projectName: response.name },
      })
    } catch (err) {
      if (signal.aborted) return
      const message = err instanceof Error ? err.message : 'Failed to create project'
      setError(message)
      toast.error(message)
    } finally {
      setFinishing(false)
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>New Project</DialogTitle>
        </DialogHeader>
        <form role="form" onSubmit={handleSubmit}>
          <div className="flex flex-col gap-4 py-2">
            {error && (
              <Alert variant="destructive">
                <AlertDescription>{error}</AlertDescription>
              </Alert>
            )}
            {finishing && (
              <FinishingSetup>The project was created. Waiting for your owner access to it.</FinishingSetup>
            )}
            {notice && (
              <Alert>
                <AlertDescription>{notice}</AlertDescription>
              </Alert>
            )}
            <div className="flex flex-col gap-1">
              <Label htmlFor="project-org">Organization</Label>
              <Select defaultValue={defaultOrganization} onValueChange={setOrganization}>
                <SelectTrigger id="project-org">
                  <SelectValue placeholder="Select organization" />
                </SelectTrigger>
                <SelectContent>
                  <SelectGroup>
                    {organizations.map((org) => (
                      <SelectItem key={org.name} value={org.name}>
                        {org.displayName || org.name}
                      </SelectItem>
                    ))}
                  </SelectGroup>
                </SelectContent>
              </Select>
            </div>
            <div className="flex flex-col gap-1">
              <Label htmlFor="project-display-name">Display Name</Label>
              <Input
                id="project-display-name"
                value={displayName}
                onChange={handleDisplayNameChange}
                placeholder="My Project"
              />
            </div>
            <div className="flex flex-col gap-1">
              <Label htmlFor="project-name">Name</Label>
              <Input
                id="project-name"
                value={name}
                onChange={handleNameChange}
                placeholder="my-project"
                pattern="[a-z0-9-]+"
                required
              />
              {nameEdited ? (
                <button
                  type="button"
                  className="text-xs text-primary underline"
                  onClick={handleResetName}
                >
                  Auto-derive from display name
                </button>
              ) : (
                <p className="text-xs text-muted-foreground">
                  Auto-derived from display name. Lowercase letters, numbers, and hyphens only.
                </p>
              )}
            </div>
            <div className="flex flex-col gap-1">
              <Label htmlFor="project-description">Description</Label>
              <Textarea
                id="project-description"
                value={description}
                onChange={(e) => setDescription(e.target.value)}
                placeholder="Optional description"
              />
            </div>
          </div>
          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => onOpenChange(false)}>
              Cancel
            </Button>
            <Button type="submit" disabled={isPending || finishing || !name || !organization}>
              {finishing ? 'Finishing setup…' : isPending ? 'Creating…' : 'Create'}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}
