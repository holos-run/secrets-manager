import { useState } from 'react'
import { toast } from 'sonner'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { FinishingSetup } from '@/components/finishing-setup'
import { SecretDataGrid } from '@/components/secret-data-grid'
import { SharingPanel, type Grant } from '@/components/sharing-panel'
import { Role } from '@/gen/holos/console/v1/rbac_pb'
import { GrantState, type CreateSecretResponse, type GrantResult } from '@/gen/holos/console/v1/secrets_pb'
import { useDialogSignal } from '@/hooks/use-dialog-signal'
import { untilSettled } from '@/lib/finish-setup'
import { useCreateSecret, useRetryCreateSecret } from '@/queries/secrets'

interface CreateSecretDialogProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  projectName: string
  creatorEmail: string
  defaultUserGrants?: Grant[]
  defaultRoleGrants?: Grant[]
}

function initialGrants(creatorEmail: string, defaults: Grant[]): Grant[] {
  const grants: Grant[] = creatorEmail
    ? [{ principal: creatorEmail, role: Role.OWNER }]
    : []
  const seen = new Set(grants.map((grant) => grant.principal))
  for (const grant of defaults) {
    if (!seen.has(grant.principal)) {
      seen.add(grant.principal)
      grants.push({ ...grant })
    }
  }
  return grants
}

type GrantResults = Pick<CreateSecretResponse, 'userGrantResults' | 'roleGrantResults'>

function grantResults(response: GrantResults): GrantResult[] {
  return [...(response.userGrantResults ?? []), ...(response.roleGrantResults ?? [])]
}

/** The grants of a create that are not in force: failed, or still pending. */
function unwrittenGrants(response: GrantResults): GrantResult[] {
  return grantResults(response).filter(
    (result) => result.state === GrantState.FAILED || result.state === GrantState.PENDING,
  )
}

/**
 * The grants of a create written other than as asked, with a message that
 * says how, such as an Owner grant written as editor of the secret.
 */
function notedGrants(response: GrantResults): GrantResult[] {
  return grantResults(response).filter((result) => result.state === GrantState.WRITTEN && result.message)
}

/** The secret a create made while its grants were pending. */
interface Created {
  name: string
  uid: string
}

function roleLabel(role: Role | undefined): string {
  const name = Role[role ?? Role.UNSPECIFIED] ?? ''
  return name.charAt(0) + name.slice(1).toLowerCase()
}

export function CreateSecretDialog({
  open,
  onOpenChange,
  projectName,
  creatorEmail,
  defaultUserGrants = [],
  defaultRoleGrants = [],
}: CreateSecretDialogProps) {
  const createMutation = useCreateSecret(projectName)
  const retryCreate = useRetryCreateSecret(projectName)
  const dialogSignal = useDialogSignal(open)
  const [name, setName] = useState('')
  const [description, setDescription] = useState('')
  const [url, setUrl] = useState('')
  const [data, setData] = useState<Record<string, Uint8Array>>({})
  const [error, setError] = useState<string | null>(null)
  const [userGrants, setUserGrants] = useState<Grant[]>(() => initialGrants(creatorEmail, defaultUserGrants))
  const [roleGrants, setRoleGrants] = useState<Grant[]>(() => defaultRoleGrants.map((grant) => ({ ...grant })))
  const [finishing, setFinishing] = useState(false)
  // unwritten holds, once the secret is created, the grants that are not in
  // force: refused, or still waiting for the secret's roles.
  const [unwritten, setUnwritten] = useState<GrantResult[] | null>(null)
  // noted holds, once the secret is created, the grants written other than
  // as asked.
  const [noted, setNoted] = useState<GrantResult[]>([])
  // created is the secret a create made while its grants were pending: the
  // dialog sends the create again by its UID, which never creates it again.
  const [created, setCreated] = useState<Created | null>(null)

  const grants = () => ({
    userGrants: userGrants.filter((grant) => grant.principal.trim()),
    roleGrants: roleGrants.filter((grant) => grant.principal.trim()),
  })

  /**
   * send makes a create, or sends again the create of the secret it made,
   * and, while its grants are pending and the dialog is open, sends it again
   * by the secret's UID until they are written. Then it shows the grants not
   * written or written with a note, or closes the dialog.
   */
  const send = async (create: () => Promise<CreateSecretResponse>) => {
    setError(null)
    setUnwritten(null)
    setNoted([])
    const signal = dialogSignal()
    try {
      let response = await create()
      if (signal.aborted) return
      if (response.pending) {
        // The secret is created; its grants wait for the roles the
        // controller makes.
        const secret = { name: response.name, uid: response.uid }
        setCreated(secret)
        setFinishing(true)
        const result = await untilSettled(
          () => retryCreate({ ...grants(), name: secret.name, retryUid: secret.uid }, signal),
          (r) => !r.pending,
          signal,
        )
        response = result.response ?? response
      }
      const problems = unwrittenGrants(response)
      const notes = notedGrants(response)
      setNoted(notes)
      if (problems.length > 0) {
        setUnwritten(problems)
        toast.warning('Secret created, but some grants were not written')
        return
      }
      toast.success('Secret created')
      if (notes.length === 0) {
        onOpenChange(false)
      }
    } catch (caught) {
      if (signal.aborted) return
      const message = caught instanceof Error ? caught.message : String(caught)
      setError(message)
      toast.error(message)
    } finally {
      setFinishing(false)
    }
  }

  const handleCreate = () => {
    if (!name.trim()) {
      setError('Secret name is required')
      return
    }
    return send(() => createMutation.mutateAsync({
      ...grants(),
      name: name.trim(),
      data,
      description: description.trim() || undefined,
      url: url.trim() || undefined,
    }))
  }

  const handleTryAgain = () => {
    if (!created) return
    const signal = dialogSignal()
    return send(() => retryCreate({ ...grants(), name: created.name, retryUid: created.uid }, signal))
  }

  const anyPending = unwritten?.some((result) => result.state === GrantState.PENDING) ?? false

  const hasDefaults = defaultUserGrants.length > 0 || defaultRoleGrants.length > 0

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-h-[calc(100vh-2rem)] overflow-y-auto sm:max-w-2xl">
        <DialogHeader>
          <DialogTitle>Create Secret</DialogTitle>
          <DialogDescription>Create a new secret in the project. As its creator you keep access to it.</DialogDescription>
        </DialogHeader>
        <div className="flex flex-col gap-3">
          <div>
            <Label htmlFor="secret-name">Name</Label>
            <Input
              id="secret-name"
              autoFocus
              value={name}
              onChange={(event) => setName(event.target.value)}
              placeholder="my-secret"
            />
            <p className="mt-1 text-xs text-muted-foreground">Lowercase alphanumeric and hyphens only</p>
          </div>
          <div>
            <Label htmlFor="secret-description">Description</Label>
            <Input
              id="secret-description"
              value={description}
              onChange={(event) => setDescription(event.target.value)}
              placeholder="What is this secret used for?"
            />
          </div>
          <div>
            <Label htmlFor="secret-url">URL</Label>
            <Input
              id="secret-url"
              value={url}
              onChange={(event) => setUrl(event.target.value)}
              placeholder="https://example.com/service"
            />
          </div>
          <fieldset className="flex flex-col gap-1">
            <legend className="text-sm font-medium">Data</legend>
            <SecretDataGrid data={data} onChange={setData} />
          </fieldset>
          <SharingPanel
            title="Sharing"
            description={hasDefaults ? 'Pre-filled from project default sharing settings' : undefined}
            userGrants={userGrants}
            roleGrants={roleGrants}
            isOwner
            isSaving={false}
            onSave={async () => {}}
            draft
            onDraftChange={(users, roles) => {
              setUserGrants(users)
              setRoleGrants(roles)
            }}
          />
          {error && (
            <Alert variant="destructive">
              <AlertDescription>{error}</AlertDescription>
            </Alert>
          )}
          {finishing && (
            <FinishingSetup>The secret was created. Writing its grants once its roles are ready.</FinishingSetup>
          )}
          {unwritten && !finishing && (
            <Alert>
              <AlertDescription>
                <p className="font-medium text-foreground">The secret was created. These grants were not written:</p>
                <GrantResultList label="Grants not written" results={unwritten} />
              </AlertDescription>
            </Alert>
          )}
          {noted.length > 0 && !finishing && (
            <Alert>
              <AlertDescription>
                <p className="font-medium text-foreground">
                  {unwritten ? 'These grants were written with a note:' : 'The secret was created. These grants were written with a note:'}
                </p>
                <GrantResultList label="Grants written with a note" results={noted} />
              </AlertDescription>
            </Alert>
          )}
        </div>
        <DialogFooter>
          {unwritten || noted.length > 0 ? (
            <>
              {anyPending && (
                <Button variant="ghost" onClick={() => void handleTryAgain()} disabled={finishing}>
                  Try again
                </Button>
              )}
              <Button onClick={() => onOpenChange(false)}>Done</Button>
            </>
          ) : (
            <>
              <Button variant="ghost" onClick={() => onOpenChange(false)}>Cancel</Button>
              <Button onClick={() => void handleCreate()} disabled={createMutation.isPending || finishing}>
                {finishing ? 'Finishing setup…' : createMutation.isPending ? 'Creating...' : 'Create'}
              </Button>
            </>
          )}
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

/** GrantResultList lists the results of grants, each with its message. */
function GrantResultList({ label, results }: { label: string; results: GrantResult[] }) {
  return (
    <ul aria-label={label} className="list-disc pl-4">
      {results.map((result) => (
        <li key={`${result.grant?.principal}-${result.grant?.role}`}>
          {result.grant?.principal} ({roleLabel(result.grant?.role)}): {result.message}
        </li>
      ))}
    </ul>
  )
}
