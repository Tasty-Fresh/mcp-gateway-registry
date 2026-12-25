/**
 * Data access for the Local RBAC screen.
 *
 * Every call goes through the shared axios instance, so it inherits the base
 * path, `withCredentials`, and the AuthProvider's CSRF interceptor (which adds
 * `X-CSRF-Token` to POST/PUT/DELETE). There is no local cache: the backend
 * resolves bindings per request and the UI refetches after each mutation, which
 * is what makes the "effective next invocation" promise in the UI true.
 *
 * Endpoints (see `registry/api/admin_rbac_routes.py`):
 *   GET    /api/admin/users
 *   GET    /api/admin/users/{tid}/{oid}/roles
 *   PUT    /api/admin/users/{tid}/{oid}/status
 *   POST   /api/admin/users/{tid}/{oid}/roles
 *   DELETE /api/admin/users/{tid}/{oid}/roles/{role}
 *   GET    /api/admin/users/{tid}/{oid}/effective-permissions
 *   GET    /api/admin/roles
 *   GET    /api/me/effective-permissions
 */

import { useCallback, useEffect, useState } from 'react';
import axios from 'axios';
import { extractErrorDetail } from '../utils/apiError';
import {
  BindableRole,
  EffectivePermissions,
  LocalGatewayUser,
  UserRolesResponse,
  localUserPath,
} from '../utils/localRbac';

interface LocalUserIdentity {
  tenant_id: string;
  object_id: string;
}

// ─── Plain API functions ────────────────────────────────────────

export async function fetchLocalUsers(
  search: string,
  limit = 50,
  offset = 0,
): Promise<{ users: LocalGatewayUser[]; total: number }> {
  const res = await axios.get('/api/admin/users', {
    params: { search, limit, offset },
  });
  return { users: res.data?.users ?? [], total: res.data?.total ?? 0 };
}

export async function fetchBindableRoles(): Promise<BindableRole[]> {
  const res = await axios.get('/api/admin/roles');
  return res.data?.roles ?? [];
}

export async function fetchUserRoles(user: LocalUserIdentity): Promise<UserRolesResponse> {
  const res = await axios.get(`${localUserPath(user)}/roles`);
  return {
    tenant_id: res.data?.tenant_id ?? user.tenant_id,
    object_id: res.data?.object_id ?? user.object_id,
    bindings: res.data?.bindings ?? [],
    roles: res.data?.roles ?? [],
    group_roles: res.data?.group_roles ?? {},
    observed_groups: res.data?.observed_groups ?? [],
  };
}

export async function fetchUserEffectivePermissions(
  user: LocalUserIdentity,
): Promise<EffectivePermissions> {
  const res = await axios.get(`${localUserPath(user)}/effective-permissions`);
  return res.data;
}

export async function fetchMyEffectivePermissions(): Promise<EffectivePermissions> {
  const res = await axios.get('/api/me/effective-permissions');
  return res.data;
}

export async function setLocalUserStatus(
  user: LocalUserIdentity,
  status: 'active' | 'disabled',
  reason: string,
): Promise<LocalGatewayUser> {
  const res = await axios.put(`${localUserPath(user)}/status`, { status, reason });
  return res.data;
}

export async function assignLocalRole(
  user: LocalUserIdentity,
  role: string,
  options: { note?: string; expiresAt?: string | null } = {},
): Promise<unknown> {
  const res = await axios.post(`${localUserPath(user)}/roles`, {
    role,
    note: options.note ?? '',
    expires_at: options.expiresAt || null,
  });
  return res.data;
}

export async function removeLocalRole(
  user: LocalUserIdentity,
  role: string,
): Promise<void> {
  await axios.delete(`${localUserPath(user)}/roles/${encodeURIComponent(role)}`);
}

// ─── Hooks ─────────────────────────────────────────────────────

const NO_IDENTITY = '';

function identityKey(user: LocalUserIdentity | null): string {
  return user ? `${user.tenant_id}:${user.object_id}` : NO_IDENTITY;
}

/**
 * Fetch-on-dependency resource. A null/empty dependency disables the fetch, so
 * a detail panel with nothing selected makes no request.
 */
function useAsyncResource<T>(
  fetcher: () => Promise<T>,
  depKey: string,
  errorMessage: string,
) {
  const [data, setData] = useState<T | null>(null);
  const [isLoading, setIsLoading] = useState<boolean>(depKey !== NO_IDENTITY);
  const [error, setError] = useState<string | null>(null);

  const refetch = useCallback(async () => {
    if (!depKey) {
      setData(null);
      setIsLoading(false);
      setError(null);
      return;
    }
    setIsLoading(true);
    setError(null);
    // Drop the previous resource before fetching so switching users never shows
    // the previous user's grants while the new request is in flight.
    setData(null);
    try {
      setData(await fetcher());
    } catch (err: any) {
      setData(null);
      setError(extractErrorDetail(err, errorMessage));
    } finally {
      setIsLoading(false);
    }
    // fetcher is recreated per render; depKey is the stable trigger.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [depKey]);

  useEffect(() => {
    refetch();
  }, [refetch]);

  return { data, isLoading, error, refetch };
}

export function useLocalUsers(search: string, limit = 50, offset = 0) {
  const [users, setUsers] = useState<LocalGatewayUser[]>([]);
  const [total, setTotal] = useState(0);
  const [isLoading, setIsLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const refetch = useCallback(async () => {
    setIsLoading(true);
    setError(null);
    try {
      const result = await fetchLocalUsers(search, limit, offset);
      setUsers(result.users);
      setTotal(result.total);
    } catch (err: any) {
      setUsers([]);
      setTotal(0);
      setError(extractErrorDetail(err, 'Failed to load local users'));
    } finally {
      setIsLoading(false);
    }
  }, [search, limit, offset]);

  useEffect(() => {
    refetch();
  }, [refetch]);

  return { users, total, isLoading, error, refetch };
}

export function useBindableRoles() {
  return useAsyncResource(fetchBindableRoles, 'bindable-roles', 'Failed to load roles');
}

export function useUserRoles(user: LocalUserIdentity | null) {
  const key = identityKey(user);
  return useAsyncResource(
    () => fetchUserRoles(user as LocalUserIdentity),
    key,
    'Failed to load role bindings',
  );
}

export function useUserEffectivePermissions(user: LocalUserIdentity | null) {
  const key = identityKey(user);
  return useAsyncResource(
    () => fetchUserEffectivePermissions(user as LocalUserIdentity),
    key,
    'Failed to resolve effective permissions',
  );
}

export function useMyEffectivePermissions(enabled: boolean) {
  return useAsyncResource(
    fetchMyEffectivePermissions,
    enabled ? 'me' : '',
    'Failed to resolve your effective permissions',
  );
}
