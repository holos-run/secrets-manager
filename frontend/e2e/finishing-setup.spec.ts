import { test, expect, type Page, type Route } from '@playwright/test'
import { loginViaProfilePage } from './helpers'

/**
 * E2E tests for the "finishing setup" state of the create dialogs.
 *
 * In the kubernetes authorization mode a create answers `pending` while the
 * controller has not yet bound the creator owner of a new organization or
 * project, or made the per-secret Roles a new secret's grants bind. The
 * dialogs send the same request again until it is no longer pending.
 *
 * Reaching that state for real takes a cluster in the kubernetes mode with
 * the holos-authenticator Backend and the controller stopped, which the E2E
 * stack does not have; the server side is covered by the envtest tests in
 * console/modes (TestCreateAsPerson). These tests sign in through the real
 * embedded Dex and answer the console's RPCs in the browser, so they show
 * what the person sees for a pending answer.
 */

type Handler = (body: Record<string, unknown>) => unknown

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
    await route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify(handler(body)),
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
    await mockConsole(page, {
      ListOrganizations: () => ({ organizations: created ? [org] : [] }),
      GetOrganization: () => ({ organization: org }),
      ListProjects: () => ({ projects: [] }),
      CreateOrganization: () => {
        creates++
        // Pending twice, as if the controller binds the owner on the third send.
        if (creates < 3) return { name: 'acme', pending: true }
        created = true
        return { name: 'acme', organization: org }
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
    expect(creates).toBe(3)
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
    let creates = 0
    await mockConsole(page, {
      ListOrganizations: () => ({ organizations: [{ name: 'acme', displayName: 'Acme', userRole: 'ROLE_EDITOR' }] }),
      GetOrganization: () => ({ organization: { name: 'acme', displayName: 'Acme', userRole: 'ROLE_EDITOR' } }),
      ListProjects: () => ({ projects: [project] }),
      GetProject: () => ({ project }),
      ListSecrets: () => ({ secrets: [] }),
      CreateSecret: (body) => {
        creates++
        const grants = (body.userGrants ?? []) as { principal: string; role: string }[]
        const shared = grants.find((g) => g.principal === 'dave@example.com') ?? {
          principal: 'dave@example.com',
          role: 'ROLE_VIEWER',
        }
        if (creates === 1) {
          return {
            pending: true,
            userGrantResults: [{ grant: shared, state: 'GRANT_STATE_PENDING', message: 'waiting for the secret’s roles' }],
          }
        }
        return {
          userGrantResults: [
            {
              grant: shared,
              state: 'GRANT_STATE_FAILED',
              message: 'permission denied: requires project owner',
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
    await dialog.getByRole('button', { name: /^create$/i }).click()

    const notWritten = dialog.getByRole('list', { name: 'Grants not written' })
    await expect(notWritten).toContainText('dave@example.com')
    await expect(notWritten).toContainText('permission denied: requires project owner')
    expect(creates).toBe(2)
    await dialog.getByRole('button', { name: 'Done' }).click()
    await expect(dialog).toBeHidden()
  })
})
