import React from 'react';
import { ArrowPathIcon, ShieldCheckIcon, ShieldExclamationIcon } from '@heroicons/react/24/outline';
import {
  DEFAULT_DENY_DETAIL,
  DEFAULT_DENY_TITLE,
  WITHDRAWAL_NOTICE,
  EffectivePermissions,
  denialKind,
  sourceLabel,
  sourceSummary,
  toolSummary,
} from '../../utils/localRbac';

interface EffectivePermissionsViewProps {
  effective: EffectivePermissions | null;
  isLoading: boolean;
  error: string | null;
  /** Optional caption above the resolved summary (e.g. "Resolved for alice@…"). */
  heading?: string;
}

/**
 * Renders the resolved catalogue returned by the admin or self
 * effective-permissions endpoint.
 *
 * The backend builds this from the same policy primitives enforcement uses, so
 * this component only presents decisions; it never re-derives them. In
 * particular it does not treat an empty catalogue as an error: an empty result
 * *is* the default deny, and is surfaced as such.
 */
const EffectivePermissionsView: React.FC<EffectivePermissionsViewProps> = ({
  effective,
  isLoading,
  error,
  heading,
}) => {
  if (error) {
    return (
      <div className="rounded-lg border border-danger-200 bg-danger-soft px-4 py-3 text-sm text-danger-soft-fg">
        <div className="font-medium">Effective permissions unavailable</div>
        <div className="mt-1">{error}</div>
      </div>
    );
  }

  if (isLoading && !effective) {
    return (
      <div className="flex items-center gap-2 py-6 text-sm text-fg-subtle">
        <ArrowPathIcon className="h-4 w-4 animate-spin" />
        Resolving effective permissions…
      </div>
    );
  }

  if (!effective) {
    return null;
  }

  const denial = denialKind(effective);

  return (
    <div className="space-y-4" data-testid="effective-permissions">
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h3 className="text-sm font-semibold text-fg">
          {heading ?? 'Effective permissions'}
        </h3>
        <span className="text-xs text-fg-subtle">
          resolved {effective.computed_at || 'unknown time'}
        </span>
      </div>

      {denial === 'disabled' && (
        <div
          role="alert"
          className="rounded-lg border border-danger-200 bg-danger-soft px-4 py-3 text-sm text-danger-soft-fg"
        >
          <div className="flex items-center gap-2 font-medium">
            <ShieldExclamationIcon className="h-4 w-4" />
            Access denied: local user is disabled
          </div>
          <p className="mt-1">
            The local status store denies this identity before any role is resolved, so the
            Entra token&apos;s remaining lifetime does not matter here.
            {effective.denied_reason ? ` (reason: ${effective.denied_reason})` : ''}
          </p>
        </div>
      )}

      {denial === 'default-deny' && (
        <div
          role="status"
          className="rounded-lg border border-line bg-surface-muted px-4 py-3 text-sm"
        >
          <div className="flex items-center gap-2 font-medium text-fg">
            <ShieldExclamationIcon className="h-4 w-4" />
            {DEFAULT_DENY_TITLE} — no access
          </div>
          <p className="mt-1 text-fg-muted">{DEFAULT_DENY_DETAIL}</p>
        </div>
      )}

      {denial === null && (
        <div className="flex items-center gap-2 text-sm text-fg-muted">
          <ShieldCheckIcon className="h-4 w-4" />
          {effective.servers.length > 0
            ? `Resolved ${effective.servers.length} server${effective.servers.length === 1 ? '' : 's'}.`
            : `Resolved ${effective.virtual.filter((row) => row.allowed).length} virtual tool mapping(s).`}
        </div>
      )}

      <div>
        <div className="mb-1 text-xs font-medium uppercase tracking-wide text-fg-subtle">
          Resolved roles and source
        </div>
        {effective.roles.length === 0 ? (
          <p className="text-sm text-fg-subtle">No roles resolved.</p>
        ) : (
          <ul className="flex flex-wrap gap-2" data-testid="effective-roles">
            {effective.roles.map((entry) => (
              <li
                key={entry.role}
                className="rounded-full bg-accent-soft px-3 py-1 text-xs text-accent-soft-fg"
                title={entry.sources.map(sourceLabel).join(' + ') || 'no source'}
              >
                <span className="font-medium">{entry.role}</span>
                <span className="ml-1 opacity-80">
                  ({entry.sources.length > 0 ? entry.sources.map(sourceLabel).join(' + ') : 'no source'})
                </span>
              </li>
            ))}
          </ul>
        )}
      </div>

      <div>
        <div className="mb-1 text-xs font-medium uppercase tracking-wide text-fg-subtle">
          Resolved servers and tools
        </div>
        {effective.servers.length === 0 ? (
          <p className="text-sm text-fg-subtle">No servers granted.</p>
        ) : (
          <div className="overflow-x-auto rounded-lg border border-line">
            <table className="w-full text-left text-sm">
              <thead className="bg-surface-muted text-xs uppercase tracking-wide text-fg-subtle">
                <tr>
                  <th className="px-3 py-2 font-medium">Server</th>
                  <th className="px-3 py-2 font-medium">Tools</th>
                  <th className="px-3 py-2 font-medium">Grant source</th>
                </tr>
              </thead>
              <tbody>
                {effective.servers.map((row) => (
                  <tr key={row.server} className="border-t border-line align-top">
                    <td className="px-3 py-2 font-mono text-xs text-fg">{row.server}</td>
                    <td className="px-3 py-2 text-fg-muted">{toolSummary(row.tools)}</td>
                    <td className="px-3 py-2 text-fg-muted">{sourceSummary(row.tools)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {effective.virtual.length > 0 && (
        <div>
          <div className="mb-1 text-xs font-medium uppercase tracking-wide text-fg-subtle">
            Virtual tools (alias → backend decision)
          </div>
          <div className="overflow-x-auto rounded-lg border border-line">
            <table className="w-full text-left text-sm">
              <thead className="bg-surface-muted text-xs uppercase tracking-wide text-fg-subtle">
                <tr>
                  <th className="px-3 py-2 font-medium">Virtual server</th>
                  <th className="px-3 py-2 font-medium">Alias</th>
                  <th className="px-3 py-2 font-medium">Backend tool</th>
                  <th className="px-3 py-2 font-medium">Decision</th>
                  <th className="px-3 py-2 font-medium">Source</th>
                </tr>
              </thead>
              <tbody>
                {effective.virtual.map((row) => (
                  <tr
                    key={`${row.virtual}:${row.alias}`}
                    className="border-t border-line align-top"
                  >
                    <td className="px-3 py-2 font-mono text-xs text-fg">{row.virtual}</td>
                    <td className="px-3 py-2 text-fg-muted">{row.alias}</td>
                    <td className="px-3 py-2 font-mono text-xs text-fg-muted">
                      {row.backend}:{row.tool}
                    </td>
                    <td className="px-3 py-2">
                      <span
                        className={
                          row.allowed
                            ? 'rounded-full bg-accent-soft px-2 py-0.5 text-xs text-accent-soft-fg'
                            : 'rounded-full bg-danger-soft px-2 py-0.5 text-xs text-danger-soft-fg'
                        }
                      >
                        {row.allowed ? 'allowed' : 'denied'}
                      </span>
                    </td>
                    <td className="px-3 py-2 text-fg-muted">{row.source || '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      <p className="text-xs text-fg-subtle">{WITHDRAWAL_NOTICE}</p>
    </div>
  );
};

export default EffectivePermissionsView;
