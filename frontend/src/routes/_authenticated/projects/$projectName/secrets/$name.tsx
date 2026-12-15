import { useState, useEffect } from 'react'
import { createFileRoute, useNavigate } from '@tanstack/react-router'
import { toast } from 'sonner'
import { Card, CardContent } from '@/components/ui/card'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { ExternalLink } from 'lucide-react'
import { InlineEditField } from '@/components/inline-edit-field'
import { SecretPageActions } from '@/components/secret-page-actions'
import { DeleteSecretDialog } from '@/components/delete-secret-dialog'
import { SecretPageError, SecretPageLoading } from '@/components/secret-page-state'
import { useAuth } from '@/lib/auth'
import { Role } from '@/gen/holos/console/v1/rbac_pb'
import { SecretDataGrid } from '@/components/secret-data-grid'
import { RawView } from '@/components/raw-view'
import { SharingPanel, type Grant } from '@/components/sharing-panel'
import { grantOutcomes, savedToast } from '@/lib/grant-outcomes'
import { isSafeUrl } from '@/lib/utils'
import { useGetSecret, useGetSecretMetadata, useGetSecretRaw, useUpdateSecret, useUpdateSecretSharing, useDeleteSecret } from '@/queries/secrets'
import type { SecretMetadata } from '@/gen/holos/console/v1/secrets_pb.js'
import { serializeSecretData } from '@/lib/serialize-secret-data'
import { PageHeader, PageLayout } from '@/components/page-layout'

export const Route = createFileRoute('/_authenticated/projects/$projectName/secrets/$name')({
  component: SecretPage,
})

export function SecretPage() {
  const { projectName, name } = Route.useParams()
  const navigate = useNavigate()
  const { isAuthenticated, isLoading: authLoading } = useAuth()
  const [viewMode, setViewMode] = useState<'editor' | 'raw'>('editor')

  const { data: fetchedData, isLoading: dataLoading, error: dataError } = useGetSecret(projectName, name)
  const { data: metadata, isLoading: metaLoading } = useGetSecretMetadata(projectName, name)
  const { data: rawJson, error: rawError } = useGetSecretRaw(projectName, name, viewMode === 'raw')

  const updateMutation = useUpdateSecret(projectName)
  const updateSharingMutation = useUpdateSecretSharing(projectName)
  const deleteMutation = useDeleteSecret(projectName)

  const [secretData, setSecretData] = useState<Record<string, Uint8Array> | null>(null)
  const [description, setDescription] = useState<string | null>(null)
  const [url, setUrl] = useState<string | null>(null)
  const [originalDataSerialized, setOriginalDataSerialized] = useState<string | null>(null)
  const [originalDescription, setOriginalDescription] = useState<string | null>(null)
  const [originalUrl, setOriginalUrl] = useState<string | null>(null)

  // View mode
  const [editMode, setEditMode] = useState(false)
  const [includeAllFields, setIncludeAllFields] = useState(false)

  // Delete
  const [deleteOpen, setDeleteOpen] = useState(false)

  // Save
  const [saveError, setSaveError] = useState<string | null>(null)

  // The metadata a save of sharing answered: its grants, and the person's
  // role after the save, which may have removed their own access.
  const [savedSharing, setSavedSharing] = useState<SecretMetadata | null>(null)

  // Initialize local state from fetched data
  useEffect(() => {
    if (fetchedData && originalDataSerialized === null) {
      // Snapshot the first async query result so later edits can be compared for dirtiness.
      // eslint-disable-next-line react-hooks/set-state-in-effect
      setOriginalDataSerialized(serializeSecretData(fetchedData))
      if (secretData === null) setSecretData(fetchedData)
    }
  }, [fetchedData, originalDataSerialized, secretData])

  useEffect(() => {
    if (metadata && originalDescription === null) {
      // Snapshot the first async metadata result so later edits can be compared for dirtiness.
      // eslint-disable-next-line react-hooks/set-state-in-effect
      setOriginalDescription(metadata.description ?? '')
      if (description === null) setDescription(metadata.description ?? '')
    }
    if (metadata && originalUrl === null) {
      setOriginalUrl(metadata.url ?? '')
      if (url === null) setUrl(metadata.url ?? '')
    }
  }, [metadata, originalDescription, description, originalUrl, url])

  const effectiveData = secretData ?? fetchedData ?? {}
  const effectiveDescription = description ?? metadata?.description ?? ''
  const effectiveUrl = url ?? metadata?.url ?? ''
  const sharing = savedSharing ?? metadata
  const effectiveUserGrants = sharing?.userGrants ?? []
  const effectiveRoleGrants = sharing?.roleGrants ?? []

  const isDirty =
    originalDataSerialized !== null &&
    (serializeSecretData(effectiveData) !== originalDataSerialized ||
     effectiveDescription !== (originalDescription ?? '') ||
     effectiveUrl !== (originalUrl ?? ''))

  // The server sends the person's role on the Secret: in the kubernetes
  // authorization mode only owners see its grants, so the SPA cannot work
  // it out from them. A person who may not list the project's secrets, such
  // as a viewer of this secret alone, has no metadata, and sees no grants.
  const isOwner = sharing?.userRole === Role.OWNER
  const grantsHidden = sharing == null || sharing.grantsHidden

  const handleSaveSharing = async (newUserGrants: Grant[], newRoleGrants: Grant[]) => {
    try {
      const response = await updateSharingMutation.mutateAsync({
        name,
        userGrants: newUserGrants,
        roleGrants: newRoleGrants,
      })
      if (response.metadata) {
        setSavedSharing(response.metadata)
      }
      const outcomes = grantOutcomes(response.userGrantResults, response.roleGrantResults)
      savedToast(outcomes)
      return outcomes
    } catch (err) {
      toast.error(err instanceof Error ? err.message : String(err))
      throw err
    }
  }

  const handleSave = async () => {
    if (!isDirty) return
    setSaveError(null)
    try {
      await updateMutation.mutateAsync({
        name,
        data: effectiveData,
        description: effectiveDescription,
        url: effectiveUrl,
      })
      setOriginalDataSerialized(serializeSecretData(effectiveData))
      setOriginalDescription(effectiveDescription)
      setOriginalUrl(effectiveUrl)
      toast.success('Secret saved')
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err)
      setSaveError(message)
      toast.error(message)
    }
  }

  const handleCancel = () => {
    setEditMode(false)
    setSaveError(null)
    // Revert data changes
    if (fetchedData) setSecretData(fetchedData)
    if (originalDescription !== null) setDescription(originalDescription)
    if (originalUrl !== null) setUrl(originalUrl)
  }

  const handleDelete = async () => {
    try {
      await deleteMutation.mutateAsync(name)
      toast.success('Secret deleted')
      setDeleteOpen(false)
      navigate({ to: '/projects/$projectName/secrets', params: { projectName } })
    } catch (err) {
      toast.error(err instanceof Error ? err.message : String(err))
    }
  }

  const isLoading = dataLoading || metaLoading

  if (authLoading || (isAuthenticated && isLoading)) {
    return <SecretPageLoading />
  }

  const displayError = dataError || rawError
  if (displayError) {
    return <SecretPageError error={displayError} name={name} />
  }

  return (
    <PageLayout>
      <PageHeader
        eyebrow={`${projectName} / Secrets`}
        title={name}
        description="Inspect secret data, metadata, and access grants."
      />
      <Card>
        <CardContent className="flex flex-col gap-4 pt-6">
          {/* Metadata edits are staged locally; the page-level Save button persists both fields. */}
          <InlineEditField
            label="Description"
            value={effectiveDescription}
            emptyText="No description"
            placeholder="What is this secret used for?"
            onSave={(nextDescription) => setDescription(nextDescription)}
          />

          <InlineEditField
            label="URL"
            value={effectiveUrl}
            emptyText="No URL"
            placeholder="https://example.com/service"
            onSave={(nextUrl) => setUrl(nextUrl)}
            renderValue={(currentUrl) => isSafeUrl(currentUrl) ? (
              <a
                href={currentUrl}
                target="_blank"
                rel="noopener noreferrer"
                className="flex items-center gap-1 text-primary hover:underline"
              >
                <ExternalLink />
                {currentUrl}
              </a>
            ) : currentUrl}
          />

          <SecretPageActions
            viewMode={viewMode}
            onViewModeChange={setViewMode}
            editMode={editMode}
            onEdit={() => setEditMode(true)}
            onSave={() => void handleSave()}
            onCancel={handleCancel}
            onDelete={() => setDeleteOpen(true)}
            isDirty={isDirty}
            isSaving={updateMutation.isPending}
          />

          {viewMode === 'editor' && (
            <>
              {saveError && (
                <Alert variant="destructive">
                  <AlertDescription>{saveError}</AlertDescription>
                </Alert>
              )}
              <SecretDataGrid
                data={effectiveData}
                onChange={(newData) => setSecretData(newData)}
                readOnly={!editMode}
              />
            </>
          )}

          {viewMode === 'raw' && rawJson && (
            <RawView
              raw={rawJson}
              includeAllFields={includeAllFields}
              onToggleIncludeAllFields={() => setIncludeAllFields((current) => !current)}
            />
          )}

          <SharingPanel
            userGrants={effectiveUserGrants}
            roleGrants={effectiveRoleGrants}
            isOwner={isOwner}
            onSave={handleSaveSharing}
            isSaving={updateSharingMutation.isPending}
            grantsHidden={grantsHidden}
            userRole={sharing?.userRole}
          />
        </CardContent>

        <DeleteSecretDialog
          open={deleteOpen}
          onOpenChange={setDeleteOpen}
          name={name}
          error={deleteMutation.error}
          isPending={deleteMutation.isPending}
          onConfirm={() => void handleDelete()}
        />
      </Card>
    </PageLayout>
  )
}
