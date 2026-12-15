import { Loader2Icon } from 'lucide-react'
import { Alert, AlertDescription } from '@/components/ui/alert'

export interface FinishingSetupProps {
  /** What was created and what the dialog waits for. */
  children: React.ReactNode
}

/**
 * FinishingSetup is the state of a create dialog while the controller
 * finishes what the person created, such as binding them owner of a new
 * organization: the create answered pending, and the dialog sends it again.
 */
export function FinishingSetup({ children }: FinishingSetupProps) {
  return (
    <Alert role="status" aria-live="polite">
      <Loader2Icon className="animate-spin" aria-hidden="true" />
      <AlertDescription>
        <p className="font-medium text-foreground">Finishing setup…</p>
        <p>{children}</p>
      </AlertDescription>
    </Alert>
  )
}
