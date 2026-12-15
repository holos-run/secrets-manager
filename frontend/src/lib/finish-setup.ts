// In the kubernetes authorization mode the controller finishes what a person
// creates: it binds the creator of an organization or project its owner, and
// makes the roles a new secret's grants bind. A create waits a few seconds
// for it on the server and answers `pending` if it is not done yet. Sending
// the same request again, as its creator, finds what was created and waits
// again, so the create dialogs send it again until it is no longer pending,
// in place of opening a page that would answer 403.

/** How often, and how many times, a dialog sends a pending create again. */
export const finishSetup = {
  intervalMs: 1000,
  attempts: 20,
}

/** The last response of a create sent until it is no longer pending. */
export interface Settled<T> {
  response: T
  /** settled is false if the create was still pending after the last attempt. */
  settled: boolean
}

/**
 * untilSettled sends a create again, after `finishSetup.intervalMs`, while
 * `isPending` says its response is pending, at most `finishSetup.attempts`
 * times. `first` is the response of the first send.
 */
export async function untilSettled<T>(
  first: T,
  send: () => Promise<T>,
  isPending: (response: T) => boolean,
): Promise<Settled<T>> {
  let response = first
  for (let attempt = 0; isPending(response) && attempt < finishSetup.attempts; attempt++) {
    await new Promise((resolve) => setTimeout(resolve, finishSetup.intervalMs))
    response = await send()
  }
  return { response, settled: !isPending(response) }
}
