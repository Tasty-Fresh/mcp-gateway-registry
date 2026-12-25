import {
  BindableRole,
  EffectivePermissions,
  RoleBinding,
  bindingExpiryLabel,
  bindingIsExpired,
  denialKind,
  formatTimestamp,
  localUserPath,
  roleServerSummary,
  shortenId,
  sourceLabel,
  sourceSummary,
  statusLabel,
  toolSummary,
} from '../localRbac';

function effective(overrides: Partial<EffectivePermissions> = {}): EffectivePermissions {
  return {
    identity: {
      tenant_id: 't1',
      object_id: 'o1',
      upn: 'alice@example.com',
      display_name: 'Alice',
      status: 'active',
      disabled: false,
    },
    roles: [],
    denied_reason: '',
    servers: [],
    virtual: [],
    computed_at: '2026-01-02T03:04:05Z',
    ...overrides,
  };
}

const NOW = Date.parse('2026-01-02T00:00:00Z');

describe('localUserPath', () => {
  it('encodes both identity halves', () => {
    expect(localUserPath({ tenant_id: 'tenant a/b', object_id: 'object?1' })).toBe(
      '/api/admin/users/tenant%20a%2Fb/object%3F1',
    );
  });
});

describe('statusLabel', () => {
  it('maps the two known statuses and never calls an unknown value active', () => {
    expect(statusLabel('active')).toBe('Active');
    expect(statusLabel('disabled')).toBe('Disabled');
    expect(statusLabel('unknown')).toBe('Unknown (no local record)');
    expect(statusLabel('quarantined')).toBe('quarantined');
  });
});

describe('binding expiry', () => {
  const base: RoleBinding = {
    tenant_id: 't1',
    object_id: 'o1',
    role: 'gateway-consumer',
    granted_by: 'admin',
    granted_at: '2026-01-01T00:00:00Z',
  };

  it('treats a null expiry as never expiring', () => {
    expect(bindingIsExpired({ ...base, expires_at: null }, NOW)).toBe(false);
    expect(bindingExpiryLabel({ ...base, expires_at: null }, NOW)).toBe('Never');
  });

  it('evaluates expiry at read time', () => {
    expect(bindingIsExpired({ ...base, expires_at: '2025-12-31T00:00:00Z' }, NOW)).toBe(true);
    expect(bindingIsExpired({ ...base, expires_at: '2026-06-01T00:00:00Z' }, NOW)).toBe(false);
    expect(bindingExpiryLabel({ ...base, expires_at: '2025-12-31T00:00:00Z' }, NOW)).toBe(
      'Expired 2025-12-31T00:00:00Z',
    );
  });
});

describe('denialKind', () => {
  it('reports default deny when nothing is granted', () => {
    expect(denialKind(effective())).toBe('default-deny');
  });

  it('reports no denial when a server is granted', () => {
    expect(
      denialKind(
        effective({
          servers: [{ server: '/pdf', tools: [{ tool: '*', allowed: true, source: 'gateway-consumer' }] }],
        }),
      ),
    ).toBeNull();
  });

  it('treats an allowed virtual mapping as access', () => {
    expect(
      denialKind(
        effective({
          virtual: [
            {
              virtual: 'virtual/tasty',
              alias: 'pdf_read',
              backend: '/pdf',
              tool: 'read',
              allowed: true,
              source: 'gateway-consumer',
            },
          ],
        }),
      ),
    ).toBeNull();
  });

  it('lets the disabled kill switch win over default deny', () => {
    expect(
      denialKind(
        effective({ denied_reason: 'user_disabled', identity: { ...effective().identity, disabled: true } }),
      ),
    ).toBe('disabled');
  });

  it('returns null with no data', () => {
    expect(denialKind(null)).toBeNull();
  });
});

describe('permission summaries', () => {
  it('summarises tools and collapses a wildcard', () => {
    expect(toolSummary([{ tool: '*', allowed: true, source: 'r' }])).toBe('All tools (*)');
    expect(
      toolSummary([
        { tool: 'read', allowed: true, source: 'r' },
        { tool: 'write', allowed: true, source: 'r' },
      ]),
    ).toBe('read, write');
    expect(toolSummary([{ tool: 'read', allowed: false, source: 'r' }])).toBe('—');
    expect(toolSummary([])).toBe('—');
  });

  it('lists distinct grant sources', () => {
    expect(
      sourceSummary([
        { tool: 'read', allowed: true, source: 'role-b' },
        { tool: 'write', allowed: true, source: 'role-a' },
        { tool: 'delete', allowed: true, source: 'role-a' },
        { tool: 'denied', allowed: false, source: 'role-z' },
      ]),
    ).toBe('role-a, role-b');
  });

  it('labels resolution sources', () => {
    expect(sourceLabel('group')).toBe('group role');
    expect(sourceLabel('binding')).toBe('local binding');
    expect(sourceLabel('other')).toBe('other');
  });

  it('counts servers and agents a role grants', () => {
    const role: BindableRole = {
      role: 'r',
      server_access: [{ server: '/a' }, { server: '/b' }, { agent: '/c' }],
    };
    expect(roleServerSummary(role)).toBe('3 servers');
    expect(roleServerSummary({ role: 'empty', server_access: [] })).toBe('no server access');
  });
});

describe('formatting', () => {
  it('formats ISO timestamps without locale or timezone dependence', () => {
    expect(formatTimestamp('2026-01-02T03:04:05.123Z')).toBe('2026-01-02 03:04 UTC');
    expect(formatTimestamp('not-a-date')).toBe('not-a-date');
    expect(formatTimestamp(null)).toBe('—');
  });

  it('shortens long ids', () => {
    expect(shortenId('short')).toBe('short');
    expect(shortenId('abcdefghijklmnopqrstuvwxyz', 10)).toBe('abcdefghi…');
  });
});
