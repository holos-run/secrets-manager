import { test, expect, type Page, type Route } from '@playwright/test'
import { loginViaProfilePage } from './helpers'

/**
 * E2E tests for sharing as RoleBindings.
 *
 * In the kubernetes authorization mode a grant is a RoleBinding the person
 * writes, and the API server decides it: only owners see who has access,
 * a binding the console does not manage is shown read-only, and each grant
 * of a save succeeds or fails alone.
 *
 * Reaching those states for real takes a cluster in the kubernetes mode
 * with the holos-authenticator Backend, which the E2E stack does not have;
 * the server side is covered by the envtest tests in console/modes
 * (TestShareProject, TestShareOrganization, TestShareSecret). These tests
 * sign in through the real embedded Dex and answer the console's RPCs in
 * the browser, so they show what the person sees.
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

const org = { name: 'acme', displayName: 'Acme', userRole: 'ROLE_OWNER' }

function project(userRole: string, grants: Record<string, unknown> = {}) {
  return {
    name: 'payments',
    displayName: 'Payments',
    organization: 'acme',
    userRole,
    ...grants,
  }
}

/** The Sharing section of a page, by its heading. */
function sharingSection(page: Page) {
  return page.getByRole('heading', { name: 'Sharing', exact: true }).locator('xpath=../..')
}

test.describe('Sharing as RoleBindings', () => {
  test.skip(({ isMobile }) => isMobile, 'desktop only')

  test('an owner sees read-only grants and the grants a save did not write', async ({ page }) => {
    await loginViaProfilePage(page)

    const owned = project('ROLE_OWNER', {
      userGrants: [
        { principal: 'alice@example.com', role: 'ROLE_OWNER' },
        { principal: 'ops@example.com', role: 'ROLE_VIEWER', readOnly: true },
      ],
      roleGrants: [],
    })
    const sent: Record<string, unknown>[] = []
    await mockConsole(page, {
      ListOrganizations: () => ({ organizations: [org] }),
      GetOrganization: () => ({ organization: org }),
      ListProjects: () => ({ projects: [owned] }),
      GetProject: () => ({ project: owned }),
      UpdateProjectSharing: (body) => {
        sent.push(body)
        return {
          project: owned,
          userGrantResults: [
            { grant: { principal: 'alice@example.com', role: 'ROLE_OWNER' }, state: 'GRANT_STATE_WRITTEN' },
            {
              grant: { principal: 'bob@example.com', role: 'ROLE_OWNER' },
              state: 'GRANT_STATE_FAILED',
              message: 'permission denied: requires project owner',
            },
          ],
        }
      },
    })

    await page.goto('/projects/payments/settings')
    const sharing = sharingSection(page)
    await expect(sharing).toContainText('ops@example.com')
    await expect(sharing.getByText('read-only')).toBeVisible()

    await sharing.getByRole('button', { name: /^edit$/i }).click()
    // The read-only grant is shown apart, not offered for change.
    await expect(page.getByRole('list', { name: 'read-only grants' })).toContainText('ops@example.com')
    await expect(page.getByPlaceholder('Email address')).toHaveCount(1)
    await page.getByRole('button', { name: /add user/i }).first().click()
    await page.getByPlaceholder('Email address').last().fill('bob@example.com')
    await page.getByRole('combobox').nth(1).click()
    await page.getByRole('option', { name: 'Owner' }).click()
    await page.getByRole('button', { name: /^save$/i }).click()

    await expect(page.getByText('Some grants were not saved').first()).toBeVisible()
    await expect(page.getByRole('alert').filter({ hasText: 'bob@example.com' })).toContainText(
      'Not saved: permission denied: requires project owner',
    )
    // The read-only grant is not sent: the server keeps it.
    expect(sent).toHaveLength(1)
    expect(JSON.stringify(sent[0])).not.toContain('ops@example.com')
  })

  test('an editor sees only their own role', async ({ page }) => {
    await loginViaProfilePage(page)

    const edited = project('ROLE_EDITOR', { grantsHidden: true })
    await mockConsole(page, {
      ListOrganizations: () => ({ organizations: [{ ...org, userRole: 'ROLE_VIEWER' }] }),
      GetOrganization: () => ({ organization: { ...org, userRole: 'ROLE_VIEWER' } }),
      ListProjects: () => ({ projects: [edited] }),
      GetProject: () => ({ project: edited }),
      ListSecrets: () => ({
        secrets: [{ name: 'api-key', accessible: true, userRole: 'ROLE_EDITOR', grantsHidden: true }],
      }),
      GetSecret: () => ({ data: { token: btoa('example') } }),
    })

    await page.goto('/projects/payments/settings')
    const sharing = sharingSection(page)
    await expect(sharing).toContainText('Only owners see who has access. Your role: Editor.')
    await expect(sharing.getByRole('button', { name: /^edit$/i })).toHaveCount(0)

    await page.goto('/projects/payments/secrets/api-key')
    const secretSharing = sharingSection(page)
    await expect(secretSharing).toContainText('Only owners see who has access. Your role: Editor.')
    await expect(secretSharing.getByRole('button', { name: /^edit$/i })).toHaveCount(0)
  })
})
