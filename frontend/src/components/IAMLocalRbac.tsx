import React, { useState } from 'react';
import { ArrowPathIcon, MagnifyingGlassIcon, UserCircleIcon } from '@heroicons/react/24/outline';
import { useAuth } from '../contexts/AuthContext';
import { useLocalUsers, useMyEffectivePermissions } from '../hooks/useLocalRbac';
import { formatTimestamp, shortenId, statusLabel } from '../utils/localRbac';
import ListStateBoundary from './iam/ListStateBoundary';
import LocalRbacUserDetail from './iam/LocalRbacUserDetail';
import EffectivePermissionsView from './iam/EffectivePermissionsView';

interface IAMLocalRbacProps {
  onShowToast: (message: string, type: 'success' | 'error' | 'info') => void;
}

type Tab = 'users' | 'self';

const StatusBadge: React.FC<{ status: string }> = ({ status }) => {
  const tone =
    status === 'active'
      ? 'bg-accent-soft text-accent-soft-fg'
      : status === 'disabled'
        ? 'bg-danger-soft text-danger-soft-fg'
        : 'bg-surface-muted text-fg-muted';
  return (
    <span className={`whitespace-nowrap rounded-full px-2 py-0.5 text-xs font-medium ${tone}`}>
      {statusLabel(status)}
    </span>
  );
};

/**
 * Local RBAC administration screen.
 *
 * Two views:
 *  - "Local users": the admin console over `gateway_users` (status, bindings,
 *    resolved catalogue). All calls hit the admin RBAC router.
 *  - "My effective permissions": the self view from
 *    `/api/me/effective-permissions`, which shows only the caller's allowed set.
 *
 * The screen is reachable from Settings → IAM → Local RBAC. The Settings shell
 * is admin-gated today, so the self view is presented for the signed-in admin;
 * the endpoint itself is self-only and needs no admin role.
 */
const IAMLocalRbac: React.FC<IAMLocalRbacProps> = ({ onShowToast }) => {
  const { user: currentUser } = useAuth();
  const isAdmin = currentUser?.is_admin ?? false;

  const [tab, setTab] = useState<Tab>('users');
  const [searchInput, setSearchInput] = useState('');
  const [search, setSearch] = useState('');
  const [selected, setSelected] = useState<string | null>(null);

  const { users, total, isLoading, error, refetch } = useLocalUsers(search);
  // Always call the hook; `enabled` only controls whether it fetches, so hook
  // order stays stable across tab switches.
  const selfEffective = useMyEffectivePermissions(tab === 'self');

  const selectedUser =
    users.find((u) => `${u.tenant_id}:${u.object_id}` === selected) ?? null;

  return (
    <div className="space-y-6">
      <header>
        <h2 className="text-xl font-semibold text-fg">Local RBAC</h2>
        <p className="mt-1 max-w-3xl text-sm text-fg-muted">
          Local gateway users, their reusable role bindings (<code>mcp_scopes</code>), and the
          catalogue those bindings resolve to. Entra remains the identity source of truth; role
          bindings and status are local.
        </p>
        {!isAdmin && (
          <p className="mt-2 text-sm text-danger-soft-fg">
            Administrator permissions are required to manage local users.
          </p>
        )}
      </header>

      {/* Tabs */}
      <div className="flex gap-1 border-b border-line" role="tablist" aria-label="Local RBAC views">
        <button
          type="button"
          role="tab"
          aria-selected={tab === 'users'}
          className={`px-3 py-2 text-sm font-medium transition-colors ${
            tab === 'users'
              ? 'border-b-2 border-accent text-accent'
              : 'text-fg-muted hover:text-fg'
          }`}
          onClick={() => setTab('users')}
        >
          Local users
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={tab === 'self'}
          className={`px-3 py-2 text-sm font-medium transition-colors ${
            tab === 'self'
              ? 'border-b-2 border-accent text-accent'
              : 'text-fg-muted hover:text-fg'
          }`}
          onClick={() => setTab('self')}
        >
          My effective permissions
        </button>
      </div>

      {tab === 'users' && (
        <div className="grid grid-cols-1 gap-6 xl:grid-cols-2">
          {/* Users list */}
          <section className="space-y-3">
            <form
              className="flex gap-2"
              onSubmit={(event) => {
                event.preventDefault();
                setSearch(searchInput.trim());
                // A new result set is a new selection context.
                setSelected(null);
              }}
            >
              <div className="relative flex-1">
                <MagnifyingGlassIcon className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-fg-subtle" />
                <input
                  className="input w-full pl-9"
                  placeholder="Search by UPN, name, tenant or object id"
                  aria-label="Search local users"
                  value={searchInput}
                  onChange={(e) => setSearchInput(e.target.value)}
                />
              </div>
              <button type="submit" className="btn-secondary text-sm">
                Search
              </button>
            </form>

            <div className="flex items-center justify-between text-xs text-fg-subtle">
              <span>
                {isLoading ? 'Loading…' : `Showing ${users.length} of ${total} local user(s)`}
              </span>
              <button
                type="button"
                className="flex items-center gap-1 hover:text-fg"
                onClick={() => refetch()}
                disabled={isLoading}
              >
                <ArrowPathIcon className={`h-3.5 w-3.5 ${isLoading ? 'animate-spin' : ''}`} />
                Refresh
              </button>
            </div>

            <ListStateBoundary
              isLoading={isLoading}
              error={error}
              isEmpty={users.length === 0}
              emptyMessage={
                search
                  ? 'No local users match this search.'
                  : 'No local users recorded yet. A record appears after a user is seen by /validate.'
              }
            >
              <div className="overflow-x-auto rounded-lg border border-line">
                <table className="w-full text-left text-sm">
                  <thead className="bg-surface-muted text-xs uppercase tracking-wide text-fg-subtle">
                    <tr>
                      <th className="px-3 py-2 font-medium">UPN</th>
                      <th className="px-3 py-2 font-medium">Status</th>
                      <th className="px-3 py-2 font-medium">Tenant</th>
                      <th className="px-3 py-2 font-medium">Object id</th>
                      <th className="px-3 py-2 font-medium">Last seen</th>
                    </tr>
                  </thead>
                  <tbody>
                    {users.map((user) => {
                      const key = `${user.tenant_id}:${user.object_id}`;
                      const active = key === selected;
                      return (
                        <tr
                          key={key}
                          aria-selected={active}
                          className={`cursor-pointer border-t border-line ${
                            active ? 'bg-accent-soft' : 'hover:bg-surface-hover'
                          }`}
                          onClick={() => setSelected(key)}
                        >
                          <td className="px-3 py-2">
                            <button
                              type="button"
                              className="text-left font-medium text-fg hover:underline"
                              onClick={(event) => {
                                event.stopPropagation();
                                setSelected(key);
                              }}
                            >
                              {user.upn || '(no UPN)'}
                            </button>
                            <div className="text-xs text-fg-muted">{user.display_name || '—'}</div>
                          </td>
                          <td className="px-3 py-2">
                            <StatusBadge status={user.status} />
                          </td>
                          <td className="px-3 py-2 font-mono text-xs text-fg-muted" title={user.tenant_id}>
                            {shortenId(user.tenant_id)}
                          </td>
                          <td className="px-3 py-2 font-mono text-xs text-fg-muted" title={user.object_id}>
                            {shortenId(user.object_id)}
                          </td>
                          <td className="px-3 py-2 text-xs text-fg-muted">
                            {formatTimestamp(user.last_seen_at)}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </ListStateBoundary>

            {users.length > 0 && users.length < total && (
              <p className="text-xs text-fg-subtle">
                Showing the first {users.length} results. Refine the search to narrow the list.
              </p>
            )}
          </section>

          {/* Detail */}
          <section>
            {selectedUser ? (
              <LocalRbacUserDetail
                user={selectedUser}
                onShowToast={onShowToast}
                onUserChanged={() => refetch()}
              />
            ) : (
              <div className="flex h-full min-h-40 flex-col items-center justify-center rounded-lg border border-dashed border-line p-8 text-center text-sm text-fg-subtle">
                <UserCircleIcon className="mb-2 h-8 w-8" />
                Select a local user to manage status and role bindings, or to inspect the
                catalogue their grants resolve to.
              </div>
            )}
          </section>
        </div>
      )}

      {tab === 'self' && (
        <section className="rounded-lg border border-line bg-surface p-4">
          <p className="mb-3 text-sm text-fg-muted">
            Self view from <code>/api/me/effective-permissions</code>. It shows only your allowed
            set: an empty result means default deny, not a failed request.
          </p>
          <EffectivePermissionsView
            effective={selfEffective.data}
            isLoading={selfEffective.isLoading}
            error={selfEffective.error}
            heading="My effective permissions"
          />
          {selfEffective.data && (
            <p className="mt-3 text-xs text-fg-subtle">
              Identity: {selfEffective.data.identity.upn || '(no UPN)'} — status{' '}
              {statusLabel(selfEffective.data.identity.status)}
            </p>
          )}
        </section>
      )}
    </div>
  );
};

export default IAMLocalRbac;
