import React, { useMemo, useState } from 'react';
import {
  PlusIcon,
  ShieldExclamationIcon,
  TrashIcon,
  XMarkIcon,
} from '@heroicons/react/24/outline';
import Button from '../Button';
import ListStateBoundary from './ListStateBoundary';
import EffectivePermissionsView from './EffectivePermissionsView';
import {
  assignLocalRole,
  removeLocalRole,
  setLocalUserStatus,
  useBindableRoles,
  useUserEffectivePermissions,
  useUserRoles,
} from '../../hooks/useLocalRbac';
import { extractErrorDetail } from '../../utils/apiError';
import {
  LocalGatewayUser,
  STATUS_DISABLE_NOTE,
  WITHDRAWAL_NOTICE,
  bindingExpiryLabel,
  bindingIsExpired,
  formatTimestamp,
  roleServerSummary,
  shortenId,
  statusLabel,
} from '../../utils/localRbac';

interface LocalRbacUserDetailProps {
  user: LocalGatewayUser;
  onShowToast: (message: string, type: 'success' | 'error' | 'info') => void;
  /** Called after a status change so the surrounding list can refresh. */
  onUserChanged: () => void;
}

const StatusBadge: React.FC<{ status: string }> = ({ status }) => {
  const tone =
    status === 'active'
      ? 'bg-accent-soft text-accent-soft-fg'
      : status === 'disabled'
        ? 'bg-danger-soft text-danger-soft-fg'
        : 'bg-surface-muted text-fg-muted';
  return (
    <span className={`rounded-full px-2 py-0.5 text-xs font-medium ${tone}`}>
      {statusLabel(status)}
    </span>
  );
};

/**
 * Admin detail panel for one local `gateway_users` record.
 *
 * Three audited operations live here: status (the local kill switch), role
 * assignment, and role removal. Every mutation refetches the bindings and the
 * resolved catalogue, because the backend keeps no permission cache — what the
 * panel shows after a change is what the next invocation will evaluate.
 */
const LocalRbacUserDetail: React.FC<LocalRbacUserDetailProps> = ({
  user,
  onShowToast,
  onUserChanged,
}) => {
  const {
    data: rolesData,
    isLoading: rolesLoading,
    error: rolesError,
    refetch: refetchRoles,
  } = useUserRoles(user);
  const {
    data: effective,
    isLoading: effectiveLoading,
    error: effectiveError,
    refetch: refetchEffective,
  } = useUserEffectivePermissions(user);
  const { data: bindableRoles, error: rolesCatalogError } = useBindableRoles();

  // Status change confirmation
  const [statusConfirm, setStatusConfirm] = useState<'active' | 'disabled' | null>(null);
  const [statusReason, setStatusReason] = useState('');
  const [statusBusy, setStatusBusy] = useState(false);
  const [statusError, setStatusError] = useState<string | null>(null);

  // Role assignment form
  const [assignRole, setAssignRole] = useState('');
  const [assignNote, setAssignNote] = useState('');
  const [assignExpires, setAssignExpires] = useState('');
  const [assignBusy, setAssignBusy] = useState(false);
  const [assignError, setAssignError] = useState<string | null>(null);

  // Role removal confirmation
  const [removeTarget, setRemoveTarget] = useState<string | null>(null);
  const [removeBusy, setRemoveBusy] = useState(false);
  const [removeError, setRemoveError] = useState<string | null>(null);

  const bindings = rolesData?.bindings ?? [];
  const groupRoles = useMemo(() => {
    const entries = Object.entries(rolesData?.group_roles ?? {});
    return entries.filter(([, roles]) => roles && roles.length > 0);
  }, [rolesData]);
  const observedGroups = rolesData?.observed_groups ?? [];

  const refreshAll = async () => {
    await Promise.all([refetchRoles(), refetchEffective()]);
  };

  const handleStatus = async (next: 'active' | 'disabled') => {
    setStatusBusy(true);
    setStatusError(null);
    try {
      await setLocalUserStatus(user, next, statusReason);
      onShowToast(
        `Local user ${user.upn || user.object_id} is now ${statusLabel(next).toLowerCase()}`,
        'success',
      );
      setStatusConfirm(null);
      setStatusReason('');
      onUserChanged();
      await refreshAll();
    } catch (err: any) {
      setStatusError(extractErrorDetail(err, 'Failed to update user status'));
    } finally {
      setStatusBusy(false);
    }
  };

  const handleAssign = async (event: React.FormEvent) => {
    event.preventDefault();
    if (!assignRole) {
      setAssignError('Select a role to assign');
      return;
    }
    setAssignBusy(true);
    setAssignError(null);
    try {
      await assignLocalRole(user, assignRole, {
        note: assignNote,
        expiresAt: assignExpires ? new Date(assignExpires).toISOString() : null,
      });
      onShowToast(`Role '${assignRole}' assigned`, 'success');
      setAssignRole('');
      setAssignNote('');
      setAssignExpires('');
      await refreshAll();
    } catch (err: any) {
      setAssignError(extractErrorDetail(err, 'Failed to assign role'));
    } finally {
      setAssignBusy(false);
    }
  };

  const handleRemove = async (role: string) => {
    setRemoveBusy(true);
    setRemoveError(null);
    try {
      await removeLocalRole(user, role);
      onShowToast(`Role '${role}' removed`, 'success');
      setRemoveTarget(null);
      await refreshAll();
    } catch (err: any) {
      setRemoveError(extractErrorDetail(err, 'Failed to remove role'));
    } finally {
      setRemoveBusy(false);
    }
  };

  const nextStatus: 'active' | 'disabled' = user.status === 'active' ? 'disabled' : 'active';

  return (
    <div className="space-y-6" data-testid="local-rbac-detail">
      {/* Identity */}
      <section className="rounded-lg border border-line bg-surface p-4">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="min-w-0">
            <h3 className="truncate text-base font-semibold text-fg">
              {user.upn || '(no UPN recorded)'}
            </h3>
            <p className="text-sm text-fg-muted">{user.display_name || '—'}</p>
          </div>
          <StatusBadge status={user.status} />
        </div>
        <dl className="mt-3 grid grid-cols-1 gap-2 text-xs text-fg-muted sm:grid-cols-2">
          <div>
            <dt className="text-fg-subtle">Tenant id</dt>
            <dd className="font-mono" title={user.tenant_id}>
              {shortenId(user.tenant_id, 26)}
            </dd>
          </div>
          <div>
            <dt className="text-fg-subtle">Object id</dt>
            <dd className="font-mono" title={user.object_id}>
              {shortenId(user.object_id, 26)}
            </dd>
          </div>
          <div>
            <dt className="text-fg-subtle">Last seen</dt>
            <dd>{formatTimestamp(user.last_seen_at)}</dd>
          </div>
          <div>
            <dt className="text-fg-subtle">Groups observed (last /validate)</dt>
            <dd>{(user.last_groups ?? []).length > 0 ? `${(user.last_groups ?? []).length} group(s)` : '—'}</dd>
          </div>
        </dl>
        {user.status_reason && (
          <p className="mt-2 text-xs text-fg-subtle">
            Status set by {user.status_changed_by || 'unknown'} at {formatTimestamp(user.status_changed_at)}
            {' — '}
            {user.status_reason}
          </p>
        )}
      </section>

      {/* Enable / disable */}
      <section className="rounded-lg border border-line bg-surface p-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h4 className="text-sm font-semibold text-fg">Local access status</h4>
            <p className="mt-1 max-w-xl text-xs text-fg-subtle">{STATUS_DISABLE_NOTE}</p>
          </div>
          {statusConfirm === null && (
            <Button
              variant={nextStatus === 'disabled' ? 'danger' : 'primary'}
              onClick={() => {
                setStatusConfirm(nextStatus);
                setStatusError(null);
              }}
            >
              {nextStatus === 'disabled' ? 'Disable user' : 'Enable user'}
            </Button>
          )}
        </div>

        {statusConfirm !== null && (
          <div className="mt-3 rounded-lg border border-line bg-surface-muted p-3">
            <p className="text-sm text-fg">
              {statusConfirm === 'disabled'
                ? 'Disable this user? Their next /validate will be denied.'
                : 'Enable this user? Bindings below become effective again on the next invocation.'}
            </p>
            <label className="mt-2 block text-xs text-fg-subtle" htmlFor="status-reason">
              Reason (optional, stored in the audit trail)
            </label>
            <input
              id="status-reason"
              className="input mt-1 w-full"
              value={statusReason}
              maxLength={500}
              onChange={(e) => setStatusReason(e.target.value)}
            />
            {statusError && (
              <p className="mt-2 text-xs text-danger-soft-fg">{statusError}</p>
            )}
            <div className="mt-2 flex gap-2">
              <Button
                variant={statusConfirm === 'disabled' ? 'danger' : 'primary'}
                size="sm"
                onClick={() => handleStatus(statusConfirm)}
                disabled={statusBusy}
              >
                {statusBusy ? 'Saving…' : 'Confirm'}
              </Button>
              <Button
                variant="ghost"
                size="sm"
                onClick={() => {
                  setStatusConfirm(null);
                  setStatusReason('');
                  setStatusError(null);
                }}
                disabled={statusBusy}
              >
                Cancel
              </Button>
            </div>
          </div>
        )}
      </section>

      {/* Bindings */}
      <section className="rounded-lg border border-line bg-surface p-4">
        <div className="flex items-center justify-between gap-3">
          <h4 className="text-sm font-semibold text-fg">Local role bindings</h4>
          <span className="text-xs text-fg-subtle">{bindings.length} binding(s)</span>
        </div>
        <p className="mt-1 text-xs text-fg-subtle">{WITHDRAWAL_NOTICE}</p>

        <ListStateBoundary
          isLoading={rolesLoading}
          error={rolesError}
          isEmpty={bindings.length === 0}
          emptyMessage={
            <span className="flex flex-col items-center gap-1">
              <ShieldExclamationIcon className="h-5 w-5" />
              <span>No local bindings. This user is default-denied unless a group role grants access.</span>
            </span>
          }
        >
          <div className="mt-3 overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="text-xs uppercase tracking-wide text-fg-subtle">
                <tr>
                  <th className="py-1 pr-3 font-medium">Role</th>
                  <th className="py-1 pr-3 font-medium">Granted by</th>
                  <th className="py-1 pr-3 font-medium">Granted at</th>
                  <th className="py-1 pr-3 font-medium">Expires</th>
                  <th className="py-1 pr-3 font-medium">Note</th>
                  <th className="py-1 font-medium" />
                </tr>
              </thead>
              <tbody>
                {bindings.map((binding) => {
                  const expired = bindingIsExpired(binding);
                  return (
                    <tr key={`${binding.role}:${binding._id ?? binding.granted_at}`} className="border-t border-line align-top">
                      <td className="py-2 pr-3 font-medium text-fg">
                        {binding.role}
                        {expired && (
                          <span className="ml-2 rounded-full bg-surface-muted px-2 py-0.5 text-xs text-fg-muted">
                            expired
                          </span>
                        )}
                      </td>
                      <td className="py-2 pr-3 text-fg-muted">{binding.granted_by || '—'}</td>
                      <td className="py-2 pr-3 text-fg-muted">{formatTimestamp(binding.granted_at)}</td>
                      <td className="py-2 pr-3 text-fg-muted">{bindingExpiryLabel(binding)}</td>
                      <td className="py-2 pr-3 text-fg-muted">{binding.note || '—'}</td>
                      <td className="py-2">
                        {removeTarget === binding.role ? (
                          <span className="flex items-center gap-1">
                            <Button
                              variant="danger"
                              size="sm"
                              onClick={() => handleRemove(binding.role)}
                              disabled={removeBusy}
                            >
                              {removeBusy ? 'Removing…' : 'Confirm'}
                            </Button>
                            <Button
                              variant="ghost"
                              size="sm"
                              onClick={() => setRemoveTarget(null)}
                              disabled={removeBusy}
                            >
                              <XMarkIcon className="h-4 w-4" />
                            </Button>
                          </span>
                        ) : (
                          <Button
                            variant="ghost"
                            size="sm"
                            onClick={() => {
                              setRemoveTarget(binding.role);
                              setRemoveError(null);
                            }}
                            title={`Remove role ${binding.role}`}
                          >
                            <TrashIcon className="h-4 w-4" />
                            <span className="sr-only">Remove role {binding.role}</span>
                          </Button>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </ListStateBoundary>
        {removeError && <p className="mt-2 text-xs text-danger-soft-fg">{removeError}</p>}

        {/* Observed (non-live) group roles */}
        <div className="mt-4 border-t border-line pt-3">
          <h5 className="text-xs font-medium uppercase tracking-wide text-fg-subtle">
            Group roles observed at last /validate
          </h5>
          <p className="mt-1 text-xs text-fg-subtle">
            This is a stored snapshot, not a live Microsoft Graph call. Entra remains the source
            of truth for group membership.
          </p>
          {observedGroups.length === 0 && groupRoles.length === 0 ? (
            <p className="mt-1 text-xs text-fg-subtle">No groups observed.</p>
          ) : (
            <ul className="mt-2 space-y-1 text-xs text-fg-muted" data-testid="observed-groups">
              {groupRoles.length > 0 ? (
                groupRoles.map(([group, roles]) => (
                  <li key={group}>
                    <span className="font-mono">{group}</span>
                    {' → '}
                    <span>{roles.join(', ')}</span>
                  </li>
                ))
              ) : (
                observedGroups.map((group) => (
                  <li key={group}>
                    <span className="font-mono">{group}</span>
                    {' → '}
                    <span className="text-fg-subtle">no mapped role</span>
                  </li>
                ))
              )}
            </ul>
          )}
        </div>
      </section>

      {/* Assign role */}
      <section className="rounded-lg border border-line bg-surface p-4">
        <h4 className="text-sm font-semibold text-fg">Assign a role</h4>
        <p className="mt-1 text-xs text-fg-subtle">
          Roles come from the reusable <code>mcp_scopes</code> collection. The assignment is recorded
          in the audit log as a <code>role_binding</code> create.
        </p>
        <form className="mt-3 grid grid-cols-1 gap-3 sm:grid-cols-2" onSubmit={handleAssign}>
          <label className="text-xs text-fg-muted">
            Role
            <select
              className="input mt-1 w-full"
              value={assignRole}
              onChange={(e) => setAssignRole(e.target.value)}
              disabled={assignBusy}
              aria-label="Role to assign"
            >
              <option value="">Select a role…</option>
              {(bindableRoles ?? []).map((role) => (
                <option key={role.role} value={role.role}>
                  {role.role} — {roleServerSummary(role)}
                </option>
              ))}
            </select>
          </label>
          <label className="text-xs text-fg-muted">
            Expires at (optional)
            <input
              type="datetime-local"
              className="input mt-1 w-full"
              value={assignExpires}
              onChange={(e) => setAssignExpires(e.target.value)}
              disabled={assignBusy}
            />
          </label>
          <label className="text-xs text-fg-muted sm:col-span-2">
            Note (optional, stored on the binding)
            <input
              className="input mt-1 w-full"
              value={assignNote}
              maxLength={500}
              onChange={(e) => setAssignNote(e.target.value)}
              disabled={assignBusy}
              placeholder="Why this access exists"
            />
          </label>
          {rolesCatalogError && (
            <p className="text-xs text-danger-soft-fg sm:col-span-2">
              {rolesCatalogError} — assignment is unavailable until the role catalogue loads.
            </p>
          )}
          {assignError && (
            <p className="text-xs text-danger-soft-fg sm:col-span-2">{assignError}</p>
          )}
          <div className="sm:col-span-2">
            <Button
              type="submit"
              variant="primary"
              size="sm"
              leadingIcon={<PlusIcon className="h-4 w-4" />}
              disabled={assignBusy || !assignRole}
            >
              {assignBusy ? 'Assigning…' : 'Assign role'}
            </Button>
          </div>
        </form>
      </section>

      {/* Effective permissions */}
      <section className="rounded-lg border border-line bg-surface p-4">
        <EffectivePermissionsView
          effective={effective}
          isLoading={effectiveLoading}
          error={effectiveError}
          heading={`Effective permissions for ${user.upn || user.object_id}`}
        />
      </section>
    </div>
  );
};

export default LocalRbacUserDetail;
