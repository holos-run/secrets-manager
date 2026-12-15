import { useCallback, useEffect, useRef } from 'react'

/**
 * useDialogSignal returns a function that gives the AbortSignal of the time
 * a dialog is open: it is aborted when the dialog closes or unmounts, so the
 * work a dialog started, such as polling a pending create, stops with it.
 * A dialog that is not open gets an aborted signal.
 */
export function useDialogSignal(open: boolean): () => AbortSignal {
  const controller = useRef<AbortController | null>(null)
  useEffect(() => {
    if (!open) {
      return
    }
    const current = new AbortController()
    controller.current = current
    return () => current.abort()
  }, [open])
  return useCallback(() => controller.current?.signal ?? AbortSignal.abort(), [])
}
