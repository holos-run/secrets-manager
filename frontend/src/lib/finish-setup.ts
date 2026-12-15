// In the kubernetes authorization mode the controller finishes what a person
// creates: it binds the creator of an organization or project its owner, and
// makes the roles a new secret's grants bind. A create waits a few seconds
// for it on the server and answers `pending` if it is not done yet. The
// create dialogs then poll, in place of opening a page that would answer
// 403: an organization or project with a read of it, until the person is its
// owner, and a secret's grants by sending its create again with the secret's
// UID, which never creates the secret again. They stop when the dialog
// closes, so nothing is sent for what the person may have deleted since.

/** How often, and how many times, a dialog polls a pending create. */
export const finishSetup = {
  intervalMs: 1000,
  attempts: 20,
}

/** The last answer of a poll of a pending create. */
export interface Settled<T> {
  /** response is the last answer, or undefined if there was none. */
  response?: T
  /** settled is false if the create was still pending after the last attempt. */
  settled: boolean
}

/**
 * untilSettled calls `poll` after `finishSetup.intervalMs`, again while
 * `isSettled` says its answer is not settled, at most `finishSetup.attempts`
 * times. Once `signal` is aborted it calls `poll` no more, and rejects with
 * the signal's reason, even if a call to `poll` answers after it.
 */
export async function untilSettled<T>(
  poll: () => Promise<T>,
  isSettled: (response: T) => boolean,
  signal: AbortSignal,
): Promise<Settled<T>> {
  let response: T | undefined
  for (let attempt = 0; attempt < finishSetup.attempts; attempt++) {
    await sleep(finishSetup.intervalMs, signal)
    response = await poll()
    signal.throwIfAborted()
    if (isSettled(response)) {
      return { response, settled: true }
    }
  }
  return { response, settled: false }
}

/** sleep resolves after ms, or rejects with the reason of signal once it is aborted. */
function sleep(ms: number, signal: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal.aborted) {
      reject(signal.reason)
      return
    }
    const onAbort = () => {
      clearTimeout(timer)
      reject(signal.reason)
    }
    const timer = setTimeout(() => {
      signal.removeEventListener('abort', onAbort)
      resolve()
    }, ms)
    signal.addEventListener('abort', onAbort, { once: true })
  })
}
