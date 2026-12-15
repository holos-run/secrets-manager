import { toast } from 'sonner'
import { GrantState } from '@/gen/holos/console/v1/secrets_pb'

// GrantOutcome is what a save did with one grant, from the GrantResult
// lists of an Update*Sharing response.
export interface GrantOutcome {
  principal: string
  state: GrantState
  message: string
}

// grantOutcomes flattens the user and role results of a save.
export function grantOutcomes(
  ...lists: ({ grant?: { principal: string }; state: GrantState; message: string }[] | undefined)[]
): GrantOutcome[] {
  return lists.flatMap((results) => (results ?? []).map((r) => ({
    principal: r.grant?.principal ?? '',
    state: r.state,
    message: r.message,
  })))
}

// savedToast tells the person a save is done, or that some of its grants
// were not saved: the panel lists them.
export function savedToast(outcomes: GrantOutcome[]) {
  if (outcomes.some((o) => o.state === GrantState.FAILED)) {
    toast.error('Some grants were not saved')
  } else {
    toast.success('Sharing saved')
  }
}
