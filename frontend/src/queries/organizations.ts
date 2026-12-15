import { Code, ConnectError } from '@connectrpc/connect'
import { callUnaryMethod, useMutation, useQuery, useTransport } from '@connectrpc/connect-query'
import { useQueryClient } from '@tanstack/react-query'
import { useCallback } from 'react'
import { OrganizationService } from '@/gen/holos/console/v1/organizations_pb.js'
import { Role } from '@/gen/holos/console/v1/rbac_pb.js'
import { useAuth } from '@/lib/auth'
import { keys } from './keys'

export function useListOrganizations() {
  const { isAuthenticated } = useAuth()
  const query = keys.organizations.list()
  return useQuery(
    query.schema,
    query.input,
    { enabled: isAuthenticated },
  )
}

export function useGetOrganization(name: string) {
  const { isAuthenticated } = useAuth()
  const query = keys.organizations.detail(name)
  return useQuery(
    query.schema,
    query.input,
    {
      enabled: isAuthenticated && name.length > 0,
      select: (response) => response.organization,
    },
  )
}

export function useCreateOrganization() {
  const queryClient = useQueryClient()
  return useMutation(OrganizationService.method.createOrganization, {
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: keys.organizations.list().key })
    },
  })
}

/**
 * useCheckOrganizationOwner returns a function that reads an organization
 * once, past the query cache, and reports whether the person holds its owner
 * role, as a dialog does while a create of it is pending. A read the person
 * is denied is false: the controller has not bound them yet. Once it is
 * true the organization list is read again, to list it.
 */
export function useCheckOrganizationOwner() {
  const transport = useTransport()
  const queryClient = useQueryClient()
  return useCallback(async (name: string, signal: AbortSignal) => {
    try {
      const response = await callUnaryMethod(transport, OrganizationService.method.getOrganization, { name }, { signal })
      if (response.organization?.userRole !== Role.OWNER) return false
    } catch (err) {
      if (!signal.aborted && ConnectError.from(err).code === Code.PermissionDenied) return false
      throw err
    }
    await queryClient.invalidateQueries({ queryKey: keys.organizations.list().key })
    return true
  }, [transport, queryClient])
}

export function useUpdateOrganization() {
  const queryClient = useQueryClient()
  return useMutation(OrganizationService.method.updateOrganization, {
    onSuccess: async (_response, { name }) => {
      if (!name) return
      await queryClient.invalidateQueries({ queryKey: keys.organizations.list().key })
      await queryClient.invalidateQueries({ queryKey: keys.organizations.detail(name).key })
    },
  })
}

export function useUpdateOrganizationSharing() {
  const queryClient = useQueryClient()
  return useMutation(OrganizationService.method.updateOrganizationSharing, {
    onSuccess: async (_response, { name }) => {
      if (!name) return
      await queryClient.invalidateQueries({ queryKey: keys.organizations.list().key })
      await queryClient.invalidateQueries({ queryKey: keys.organizations.detail(name).key })
    },
  })
}

export function useDeleteOrganization() {
  const queryClient = useQueryClient()
  return useMutation(OrganizationService.method.deleteOrganization, {
    onSuccess: async (_response, { name }) => {
      if (!name) return
      await queryClient.invalidateQueries({ queryKey: keys.organizations.list().key })
      await queryClient.invalidateQueries({ queryKey: keys.organizations.detail(name).key })
    },
  })
}
