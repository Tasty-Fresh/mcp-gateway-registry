/**
 * Types and pure helpers for the Local RBAC administration screen.
 *
 * The backend contract lives in `registry/api/admin_rbac_routes.py`. These
 * helpers deliberately contain no fetching and no React so the access-display
 * rules (default deny, binding expiry, grant source) can be unit tested in
 * isolation from the network.
 */

// ─── API payload types ──────────────────────────────────────────

export interface LocalGatewayUser {
  tenant_id: string;
  object_id: string;
  upn: string;
  display_name: string;
  status: string;
  status_reason?: string;
  status_changed_by?: string;
  status_changed_at?: string | null;
  first_seen_at?: string | null;
  last_seen_at?: string | null;
  last_groups?: string[];
}

export interface RoleBinding {
  _id?: string;
  tenant_id: string;
  object_id: string;
  role: string;
  granted_by: string;
  granted_at: string;
  expires_at?: string | null;
  note?: string;
}

/** One server/agent access rule inside a scope (`mcp_scopes`) document. */
export interface ServerAccessRule {
  server?: string;
  agent?: string;
  methods?: string[];
  tools?: string[];
  actions?: string[];
}

export interface BindableRole {
  role: string;
  server_access: ServerAccessRule[];
}

export interface UserRolesResponse {
  tenant_id: string;
  object_id: string;
  bindings: RoleBinding[];
  roles: BindableRole[];
  /** Group -> roles observed by the last `/validate` (explicitly non-live). */
  group_roles?: Record<string, string[]>;
  observed_groups?: string[];
}

export interface EffectiveTool {
  tool: string;
  allowed: boolean;
  source: string;
}

export interface EffectiveServer {
  server: string;
  tools: EffectiveTool[];
}

export interface EffectiveVirtual {
  virtual: string;
  alias: string;
  backend: string;
  tool: string;
  allowed: boolean;
  source: string;
}

export interface EffectiveIdentity {
  tenant_id: string;
  object_id: string;
  upn: string;
  display_name: string;
  status: string;
  disabled: boolean;
}

export interface EffectivePermissions {
  identity: EffectiveIdentity;
  roles: Array<{ role: string; sources: string[] }>;
  denied_reason: string;
  servers: EffectiveServer[];
  virtual: EffectiveVirtual[];
  computed_at: string;
}

// ─── Copy shown in the UI ───────────────────────────────────────

/** Shown when a user resolves to no servers and no allowed virtual tools. */
export const DEFAULT_DENY_TITLE = 'Default deny';
export const DEFAULT_DENY_DETAIL =
  'No role binding or group-derived role grants any server. Without a grant a caller has no tool access.';
/** Shown wherever a grant or status change is issued. */
export const WITHDRAWAL_NOTICE =
  'Changes take effect on the next invocation. There is no permission cache, so a withdrawal is not waiting on a TTL.';
/** Note shown beside the enable/disable control. */
export const STATUS_DISABLE_NOTE =
  'Disabling is the local kill switch: the next /validate denies this user even while their Entra token is still valid.';

// ─── Helpers ────────────────────────────────────────────────────

/**
 * Path for one local user's admin resource. Both halves of the canonical
 * Entra identity are path segments and must be encoded (object ids are GUIDs,
 * but tenant ids and pathological test data are not guaranteed URL-safe).
 */
export function localUserPath(user: Pick<LocalGatewayUser, 'tenant_id' | 'object_id'>): string {
  return `/api/admin/users/${encodeURIComponent(user.tenant_id)}/${encodeURIComponent(user.object_id)}`;
}

/** Human status label; unknown/legacy values are shown verbatim, never "active". */
export function statusLabel(status: string | undefined): string {
  if (status === 'active') return 'Active';
  if (status === 'disabled') return 'Disabled';
  if (!status || status === 'unknown') return 'Unknown (no local record)';
  return status;
}

/** True when a binding is past its `expires_at` (evaluated at read time). */
export function bindingIsExpired(binding: RoleBinding, now: number = Date.now()): boolean {
  if (!binding.expires_at) return false;
  const ts = Date.parse(binding.expires_at);
  if (Number.isNaN(ts)) return false;
  return ts <= now;
}

/** Expiry column: never / a date / an explicit expired marker. */
export function bindingExpiryLabel(binding: RoleBinding, now: number = Date.now()): string {
  if (!binding.expires_at) return 'Never';
  const ts = Date.parse(binding.expires_at);
  if (Number.isNaN(ts)) return binding.expires_at;
  if (ts <= now) return `Expired ${binding.expires_at}`;
  return binding.expires_at;
}

export type DenialKind = 'disabled' | 'default-deny' | null;

/**
 * Classify why the resolved catalogue is empty.
 *
 * `disabled` wins: the local kill switch withdraws every role, so the default
 * deny copy would understate the reason. Otherwise an empty catalogue is the
 * ordinary default: no grant resolved (this is not an error state).
 */
export function denialKind(effective: EffectivePermissions | null | undefined): DenialKind {
  if (!effective) return null;
  if (effective.identity?.disabled || effective.denied_reason === 'user_disabled') {
    return 'disabled';
  }
  const hasServer = (effective.servers?.length ?? 0) > 0;
  const hasAllowedVirtual = (effective.virtual ?? []).some((v) => v.allowed);
  return hasServer || hasAllowedVirtual ? null : 'default-deny';
}

/** Tool summary for a server row. `*` means every tool on that server. */
export function toolSummary(tools: EffectiveTool[] | undefined): string {
  if (!tools || tools.length === 0) return '—';
  const names = tools.filter((t) => t.allowed !== false).map((t) => t.tool);
  if (names.length === 0) return '—';
  if (names.includes('*')) return 'All tools (*)';
  return names.join(', ');
}

/** Distinct source roles across a server row's tools, for the "grant source". */
export function sourceSummary(tools: EffectiveTool[] | undefined): string {
  if (!tools) return '—';
  const sources = new Set<string>();
  for (const tool of tools) {
    if (tool.allowed !== false && tool.source) sources.add(tool.source);
  }
  return sources.size > 0 ? Array.from(sources).sort().join(', ') : '—';
}

/** Map resolution sources ("group"/"binding") to a readable phrase. */
export function sourceLabel(source: string): string {
  if (source === 'group') return 'group role';
  if (source === 'binding') return 'local binding';
  return source;
}

/** Server names granted by a scope document, for the role picker hint. */
export function roleServerSummary(role: BindableRole): string {
  const servers = new Set<string>();
  for (const rule of role.server_access ?? []) {
    if (rule.server) servers.add(rule.server);
    if (rule.agent) servers.add(rule.agent);
  }
  if (servers.size === 0) return 'no server access';
  return `${servers.size} server${servers.size === 1 ? '' : 's'}`;
}

/** Shorten long ids for tables while keeping the full value in a title attr. */
export function shortenId(value: string, max = 18): string {
  if (!value || value.length <= max) return value;
  return `${value.slice(0, max - 1)}…`;
}

/**
 * Format an ISO-8601 timestamp without locale or host-timezone dependence, so
 * the same record renders identically in every test and browser.
 * Falls back to the raw value when it is not a recognisable ISO string.
 */
export function formatTimestamp(value: string | null | undefined): string {
  if (!value) return '—';
  const match = /^(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2})(?::\d{2})?/.exec(value);
  return match ? `${match[1]} ${match[2]} UTC` : value;
}
