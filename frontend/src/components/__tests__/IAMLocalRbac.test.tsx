import React from 'react';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import axios from 'axios';
import IAMLocalRbac from '../IAMLocalRbac';

jest.mock('axios');
// The screen reads is_admin for its admin-only notice; the API enforces it.
jest.mock('../../contexts/AuthContext', () => ({
  useAuth: () => ({ user: { username: 'admin', is_admin: true }, loading: false }),
}));

const mockedAxios = axios as jest.Mocked<typeof axios>;

const ALICE = {
  tenant_id: 'tenant-a',
  object_id: 'object-1',
  upn: 'alice@example.com',
  display_name: 'Alice Example',
  status: 'active',
  last_seen_at: '2026-01-02T03:04:05Z',
  last_groups: ['group-a'],
};

const BOB = {
  tenant_id: 'tenant-a',
  object_id: 'object-2',
  upn: 'bob@example.com',
  display_name: 'Bob Example',
  status: 'disabled',
  last_seen_at: '2026-01-01T00:00:00Z',
  last_groups: [],
};

const CAROL = {
  tenant_id: 'tenant-a',
  object_id: 'object-3',
  upn: 'carol@example.com',
  display_name: 'Carol Example',
  status: 'active',
  last_seen_at: '2026-01-03T00:00:00Z',
  last_groups: [],
};

const BINDABLE_ROLES = [
  {
    role: 'gateway-consumer',
    server_access: [{ server: '/pdf', methods: ['tools/call'], tools: ['*'] }],
  },
  {
    role: 'registry-admins',
    server_access: [{ server: '*', methods: ['tools/call'], tools: ['*'] }],
  },
];

function aliceRoles() {
  return {
    tenant_id: ALICE.tenant_id,
    object_id: ALICE.object_id,
    bindings: [
      {
        _id: 'b1',
        tenant_id: ALICE.tenant_id,
        object_id: ALICE.object_id,
        role: 'gateway-consumer',
        granted_by: 'tenant-a:admin',
        granted_at: '2026-01-02T00:00:00Z',
        expires_at: null,
        note: 'baseline access',
      },
    ],
    roles: [BINDABLE_ROLES[0]],
    group_roles: { 'group-a': ['gateway-consumer'] },
    observed_groups: ['group-a'],
  };
}

function aliceEffective() {
  return {
    identity: {
      tenant_id: ALICE.tenant_id,
      object_id: ALICE.object_id,
      upn: ALICE.upn,
      display_name: ALICE.display_name,
      status: 'active',
      disabled: false,
    },
    roles: [{ role: 'gateway-consumer', sources: ['binding', 'group'] }],
    denied_reason: '',
    servers: [
      { server: '/pdf', tools: [{ tool: '*', allowed: true, source: 'gateway-consumer' }] },
    ],
    virtual: [],
    computed_at: '2026-01-02T05:00:00Z',
  };
}

function bobRoles() {
  return {
    tenant_id: BOB.tenant_id,
    object_id: BOB.object_id,
    bindings: [],
    roles: [],
    group_roles: {},
    observed_groups: [],
  };
}

function bobEffective() {
  return {
    identity: {
      tenant_id: BOB.tenant_id,
      object_id: BOB.object_id,
      upn: BOB.upn,
      display_name: BOB.display_name,
      status: 'disabled',
      disabled: true,
    },
    roles: [],
    denied_reason: 'user_disabled',
    servers: [],
    virtual: [],
    computed_at: '2026-01-02T05:00:00Z',
  };
}

const SELF_EFFECTIVE = {
  identity: {
    tenant_id: 'tenant-a',
    object_id: 'admin-1',
    upn: 'admin@example.com',
    display_name: 'Admin',
    status: 'active',
    disabled: false,
  },
  roles: [{ role: 'gateway-consumer', sources: ['group'] }],
  denied_reason: '',
  servers: [{ server: '*', tools: [{ tool: '*', allowed: true, source: 'wildcard' }] }],
  virtual: [],
  computed_at: '2026-01-02T05:00:00Z',
};

function carolRoles() {
  return {
    tenant_id: CAROL.tenant_id,
    object_id: CAROL.object_id,
    bindings: [],
    roles: [],
    group_roles: {},
    observed_groups: [],
  };
}

function carolEffective() {
  return {
    identity: {
      tenant_id: CAROL.tenant_id,
      object_id: CAROL.object_id,
      upn: CAROL.upn,
      display_name: CAROL.display_name,
      status: 'active',
      disabled: false,
    },
    roles: [],
    denied_reason: '',
    servers: [],
    virtual: [],
    computed_at: '2026-01-02T05:00:00Z',
  };
}

function setupGetMocks() {
  mockedAxios.get.mockImplementation((url: string) => {
    if (url === '/api/admin/users') {
      return Promise.resolve({
        data: { users: [ALICE, BOB, CAROL], total: 3, limit: 50, offset: 0 },
      });
    }
    if (url === '/api/admin/roles') {
      return Promise.resolve({ data: { roles: BINDABLE_ROLES } });
    }
    if (url === '/api/me/effective-permissions') {
      return Promise.resolve({ data: SELF_EFFECTIVE });
    }
    if (url.endsWith('/effective-permissions')) {
      if (url.includes(CAROL.object_id)) return Promise.resolve({ data: carolEffective() });
      if (url.includes(BOB.object_id)) return Promise.resolve({ data: bobEffective() });
      return Promise.resolve({ data: aliceEffective() });
    }
    if (url.endsWith('/roles')) {
      if (url.includes(CAROL.object_id)) return Promise.resolve({ data: carolRoles() });
      if (url.includes(BOB.object_id)) return Promise.resolve({ data: bobRoles() });
      return Promise.resolve({ data: aliceRoles() });
    }
    return Promise.reject(new Error(`Unexpected GET ${url}`));
  });
}

async function openUser(upn: string) {
  const user = userEvent.setup();
  await screen.findByText(upn);
  await user.click(screen.getByRole('button', { name: upn }));
  return user;
}

beforeEach(() => {
  jest.resetAllMocks();
  setupGetMocks();
  mockedAxios.put.mockResolvedValue({ data: { ...ALICE, status: 'disabled' } });
  mockedAxios.post.mockResolvedValue({ data: { role: 'registry-admins' } });
  mockedAxios.delete.mockResolvedValue({ data: { removed: true } });
});

describe('IAMLocalRbac — user list', () => {
  it('lists local users with status, tenant, object id and UPN', async () => {
    render(<IAMLocalRbac onShowToast={jest.fn()} />);

    await screen.findByText('alice@example.com');
    expect(screen.getByText('bob@example.com')).toBeInTheDocument();
    expect(screen.getByText('Alice Example')).toBeInTheDocument();
    // Both statuses are labelled.
    expect(screen.getAllByText('Active').length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText('Disabled').length).toBeGreaterThanOrEqual(1);
    // Tenant and object id columns.
    expect(screen.getAllByText('tenant-a').length).toBeGreaterThanOrEqual(2);
    expect(screen.getByText('object-1')).toBeInTheDocument();
    expect(screen.getByText('Showing 3 of 3 local user(s)')).toBeInTheDocument();
  });

  it('re-queries the admin API with the committed search term', async () => {
    const user = userEvent.setup();
    render(<IAMLocalRbac onShowToast={jest.fn()} />);
    await screen.findByText('alice@example.com');

    await user.type(screen.getByLabelText('Search local users'), 'bob');
    await user.click(screen.getByRole('button', { name: 'Search' }));

    await waitFor(() => {
      expect(mockedAxios.get).toHaveBeenCalledWith('/api/admin/users', {
        params: { search: 'bob', limit: 50, offset: 0 },
      });
    });
  });
});

describe('IAMLocalRbac — role bindings and effective permissions', () => {
  it('shows bindings, observed group roles and the resolved catalogue with grant source', async () => {
    render(<IAMLocalRbac onShowToast={jest.fn()} />);
    await openUser('alice@example.com');

    // Binding row and stored note.
    expect(await screen.findByText('baseline access')).toBeInTheDocument();
    // Observed (non-live) group mapping.
    const observed = await screen.findByTestId('observed-groups');
    expect(within(observed).getByText('group-a')).toBeInTheDocument();

    // Resolved catalogue: server, wildcard tool, source role.
    expect(await screen.findByText('/pdf')).toBeInTheDocument();
    expect(screen.getByText('All tools (*)')).toBeInTheDocument();
    expect(screen.getByText('Resolved 1 server.')).toBeInTheDocument();
    // Role chip records the grant source.
    expect(screen.getByTitle('local binding + group role')).toBeInTheDocument();
  });

  it('surfaces the disabled kill switch in the resolved view', async () => {
    render(<IAMLocalRbac onShowToast={jest.fn()} />);
    await openUser('bob@example.com');

    expect(
      await screen.findByText('Access denied: local user is disabled'),
    ).toBeInTheDocument();
    expect(screen.getByText(/reason: user_disabled/)).toBeInTheDocument();
  });

  it('surfaces default deny when no grant resolves', async () => {
    render(<IAMLocalRbac onShowToast={jest.fn()} />);
    await openUser('carol@example.com');

    expect(await screen.findByText('Default deny — no access')).toBeInTheDocument();
    expect(
      screen.getByText(/No local bindings\. This user is default-denied/),
    ).toBeInTheDocument();
  });

  it('assigns a reusable role through the audited admin endpoint', async () => {
    const toast = jest.fn();
    render(<IAMLocalRbac onShowToast={toast} />);
    const user = await openUser('alice@example.com');
    await screen.findByText('baseline access');

    await user.selectOptions(screen.getByLabelText('Role to assign'), 'registry-admins');
    await user.type(screen.getByPlaceholderText('Why this access exists'), 'incident cover');
    await user.click(screen.getByRole('button', { name: 'Assign role' }));

    await waitFor(() => {
      expect(mockedAxios.post).toHaveBeenCalledWith('/api/admin/users/tenant-a/object-1/roles', {
        role: 'registry-admins',
        note: 'incident cover',
        expires_at: null,
      });
    });
    expect(toast).toHaveBeenCalledWith("Role 'registry-admins' assigned", 'success');
  });

  it('removes a role binding after confirmation', async () => {
    const toast = jest.fn();
    render(<IAMLocalRbac onShowToast={toast} />);
    const user = await openUser('alice@example.com');
    await screen.findByText('baseline access');

    await user.click(screen.getByRole('button', { name: 'Remove role gateway-consumer' }));
    await user.click(screen.getByRole('button', { name: 'Confirm' }));

    await waitFor(() => {
      expect(mockedAxios.delete).toHaveBeenCalledWith(
        '/api/admin/users/tenant-a/object-1/roles/gateway-consumer',
      );
    });
    expect(toast).toHaveBeenCalledWith("Role 'gateway-consumer' removed", 'success');
  });
});

describe('IAMLocalRbac — local status kill switch', () => {
  it('disables a user through the status endpoint', async () => {
    const toast = jest.fn();
    render(<IAMLocalRbac onShowToast={toast} />);
    const user = await openUser('alice@example.com');
    await screen.findByText('baseline access');

    await user.click(screen.getByRole('button', { name: 'Disable user' }));
    await user.type(screen.getByLabelText('Reason (optional, stored in the audit trail)'), 'offboarded');
    await user.click(screen.getByRole('button', { name: 'Confirm' }));

    await waitFor(() => {
      expect(mockedAxios.put).toHaveBeenCalledWith('/api/admin/users/tenant-a/object-1/status', {
        status: 'disabled',
        reason: 'offboarded',
      });
    });
    expect(toast).toHaveBeenCalledWith('Local user alice@example.com is now disabled', 'success');
  });

  it('surfaces the last-admin conflict instead of pretending success', async () => {
    mockedAxios.put.mockRejectedValueOnce({
      response: {
        data: { detail: 'Refusing to disable the last user holding the registry-admins binding' },
      },
    });
    render(<IAMLocalRbac onShowToast={jest.fn()} />);
    const user = await openUser('alice@example.com');
    await screen.findByText('baseline access');

    await user.click(screen.getByRole('button', { name: 'Disable user' }));
    await user.click(screen.getByRole('button', { name: 'Confirm' }));

    expect(
      await screen.findByText('Refusing to disable the last user holding the registry-admins binding'),
    ).toBeInTheDocument();
  });
});

describe('IAMLocalRbac — self view', () => {
  it("loads the signed-in user's resolved catalogue", async () => {
    const user = userEvent.setup();
    render(<IAMLocalRbac onShowToast={jest.fn()} />);
    await screen.findByText('alice@example.com');

    await user.click(screen.getByRole('tab', { name: 'My effective permissions' }));

    expect(await screen.findByText('wildcard')).toBeInTheDocument();
    expect(screen.getByTitle('group role')).toBeInTheDocument();
    expect(mockedAxios.get).toHaveBeenCalledWith('/api/me/effective-permissions');
  });

  it('shows the API message when the session has no canonical Entra identity', async () => {
    mockedAxios.get.mockImplementation((url: string) => {
      if (url === '/api/me/effective-permissions') {
        return Promise.reject({
          response: {
            data: {
              detail:
                'Your session carries no canonical Entra (tid, oid) identity; re-authenticate to view effective permissions',
            },
          },
        });
      }
      return Promise.resolve({ data: { users: [], total: 0, roles: [] } });
    });
    const user = userEvent.setup();
    render(<IAMLocalRbac onShowToast={jest.fn()} />);

    await user.click(screen.getByRole('tab', { name: 'My effective permissions' }));

    expect(
      await screen.findByText(/re-authenticate to view effective permissions/),
    ).toBeInTheDocument();
  });
});
