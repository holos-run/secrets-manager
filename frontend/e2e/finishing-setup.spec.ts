import { test, expect, type Page, type Route } from '@playwright/test'
import { loginViaProfilePage } from './helpers'

/**
 * E2E tests for the "finishing setup" state of the create dialogs.
 *
 * In the kubernetes authorization mode a create answers `pending` while the
 * controller has not yet bound the creator owner of a new organization or
 * project, or made the per-secret Roles a new secret's grants bind. While
 * the dialog is open it reads the organization or project until the person
 * is its owner, or sends a secret's create again by the secret's UID until
 * its grants are written.
 *
 * Reaching that state for real takes a cluster in the kubernetes mode with
 * the holos-authenticator Backend and the controller stopped, which the E2E
 * stack does not have; the server side is covered by the envtest tests in
 * console/modes (TestCreateAsPerson). These tests sign in through the real
 * embedded Dex and answer the console's RPCs in the browser, so they show
 * what the person sees for a pending answer.
 */

type Handler = (body: Record<string, unknown>) => unknown

/** A Connect error a handler answers with in place of a message. */
class ConnectFailure {
  constructor(
    readonly status: number,
    readonly code: string,
    readonly message: string,
  ) {}
}

const permissionDenied = () => new ConnectFailure(403, 'permission_denied', 'permission denied: requires organization viewer')

/** mockConsole answers the named console RPCs with JSON; others go to the server. */
async function mockConsole(page: Page, handlers: Record<string, Handler>): Promise<void> {
  await page.route(/\/holos\.console\.v1\.\w+\/\w+$/, async (route: Route) => {
    const method = new URL(route.request().url()).pathname.split('/').pop() ?? ''
    const handler = handlers[method]
    if (!handler) {
      await route.fallback()
      return
    }
    const body = (route.request().postDataJSON() ?? {}) as Record<string, unknown>
    const answer = handler(body)
    if (answer instanceof ConnectFailure) {
      await route.fulfill({
        status: answer.status,
        contentType: 'application/json',
        body: JSON.stringify({ code: answer.code, message: answer.message }),
      })
      return
    }
    await route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify(answer),
    })
  })
}

async function openSidebar(page: Page): Promise<void> {
  const sidebarTrigger = page.getByRole('button', { name: /toggle sidebar/i })
  if (await sidebarTrigger.isVisible({ timeout: 2000 }).catch(() => false)) {
    await sidebarTrigger.click()
  }
}

test.describe('Create dialogs while the create is pending', () => {
  test.skip(({ isMobile }) => isMobile, 'desktop only')

  test('the organization dialog shows finishing setup until the owner access is ready', async ({
    page,
  }) => {
    await loginViaProfilePage(page)

    const org = { name: 'acme', displayName: 'Acme', userRole: 'ROLE_OWNER' }
    let created = false
    let creates = 0
    let reads = 0
    await mockConsole(page, {
      ListOrganizations: () => ({ organizations: created ? [org] : [] }),
      GetOrganization: () => {
        reads++
        // Denied twice, as if the controller binds the owner before the third read.
        if (reads < 3) return permissionDenied()
        created = true
        return { organization: org }
      },
      ListProjects: () => ({ projects: [] }),
      CreateOrganization: () => {
        creates++
        return { name: 'acme', pending: true }
      },
    })

    await page.goto('/profile')
    await openSidebar(page)
    await page.getByRole('button', { name: /new organization/i }).first().click()
    await page.getByPlaceholder('My Organization').fill('Acme')
    await page.getByRole('button', { name: /^create$/i }).click()

    const dialog = page.getByRole('dialog')
    await expect(dialog.getByRole('status')).toContainText('Finishing setup')
    await expect(dialog.getByRole('button', { name: 'Finishing setup…' })).toBeDisabled()

    // Settled: the dialog closes, without a 403 page, once the owner access is ready.
    await expect(dialog).toBeHidden({ timeout: 15000 })
    expect(reads).toBe(3)
    // The create is sent once: polling it could make it again once deleted.
    expect(creates).toBe(1)
    await expect(page.getByText(/permission denied|403/i)).toHaveCount(0)
  })

  test('the secret dialog lists the grants that were not written', async ({ page }) => {
    await loginViaProfilePage(page)

    const project = {
      name: 'payments',
      displayName: 'Payments',
      organization: 'acme',
      userRole: 'ROLE_EDITOR',
    }
    const sent: Record<string, unknown>[] = []
    await mockConsole(page, {
      ListOrganizations: () => ({ organizations: [{ name: 'acme', displayName: 'Acme', userRole: 'ROLE_EDITOR' }] }),
      GetOrganization: () => ({ organization: { name: 'acme', displayName: 'Acme', userRole: 'ROLE_EDITOR' } }),
      ListProjects: () => ({ projects: [project] }),
      GetProject: () => ({ project }),
      ListSecrets: () => ({ secrets: [] }),
      CreateSecret: (body) => {
        sent.push(body)
        const grants = (body.userGrants ?? []) as { principal: string; role: string }[]
        const grant = (principal: string) => grants.find((g) => g.principal === principal) ?? { principal, role: 'ROLE_VIEWER' }
        if (sent.length === 1) {
          return {
            name: 'api-key',
            uid: 'uid-api-key',
            pending: true,
            userGrantResults: [
              { grant: grant('dave@example.com'), state: 'GRANT_STATE_PENDING', message: 'waiting for the secret’s roles' },
            ],
          }
        }
        return {
          name: 'api-key',
          uid: 'uid-api-key',
          userGrantResults: [
            {
              grant: grant('dave@example.com'),
              state: 'GRANT_STATE_FAILED',
              message: 'permission denied: requires project owner',
            },
            {
              grant: grant('erin@example.com'),
              state: 'GRANT_STATE_WRITTEN',
              message: 'written as editor of the Secret: deleting and sharing a Secret are for the project’s owners',
            },
          ],
        }
      },
    })

    await page.goto('/projects/payments/secrets')
    await page.getByRole('button', { name: 'Create Secret' }).first().click()
    const dialog = page.getByRole('dialog')
    await dialog.getByLabel('Name', { exact: true }).fill('api-key')
    await dialog.getByRole('button', { name: /add user/i }).click()
    await dialog.getByPlaceholder(/email/i).last().fill('dave@example.com')
    await dialog.getByRole('button', { name: /add user/i }).click()
    await dialog.getByPlaceholder(/email/i).last().fill('erin@example.com')
    await dialog.getByRole('button', { name: /^create$/i }).click()

    const notWritten = dialog.getByRole('list', { name: 'Grants not written' })
    await expect(notWritten).toContainText('dave@example.com')
    await expect(notWritten).toContainText('permission denied: requires project owner')
    const noted = dialog.getByRole('list', { name: 'Grants written with a note' })
    await expect(noted).toContainText('erin@example.com')
    await expect(noted).toContainText('written as editor of the Secret')
    // Sent again by the secret's UID, without its data, so it is never made again.
    expect(sent).toHaveLength(2)
    expect(sent[1]).toMatchObject({ name: 'api-key', retryUid: 'uid-api-key' })
    expect(sent[1].data).toBeUndefined()
    await dialog.getByRole('button', { name: 'Done' }).click()
    await expect(dialog).toBeHidden()
  })
})
