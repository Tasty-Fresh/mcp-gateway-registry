import React from 'react';
import { render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import SettingsPage from '../../pages/SettingsPage';

// Mock auth context
jest.mock('../../contexts/AuthContext', () => ({
  useAuth: jest.fn(),
}));
import { useAuth } from '../../contexts/AuthContext';

// Mock child components to avoid deep rendering
jest.mock('../../pages/AuditLogsPage', () => () => <div>AuditLogsPage</div>);
jest.mock('../FederationPeers', () => () => <div>FederationPeers</div>);
jest.mock('../FederationPeerForm', () => () => <div>FederationPeerForm</div>);
jest.mock('../ConfigPanel', () => () => <div data-testid="config-panel-mock">ConfigPanel</div>);
// The Local RBAC screen has its own suite; stub it here to test only the
// Settings route wiring (the real component issues admin API calls).
jest.mock('../IAMLocalRbac', () => () => <div>IAMLocalRbac</div>);
// SettingsPage reads the registry config to gate User Groups. Resolve it
// synchronously so the suite does not leave a network request in flight.
jest.mock('../../hooks/useRegistryConfig', () => ({
  useRegistryConfig: () => ({ config: { user_group_management_enabled: false } }),
}));

describe('SettingsPage - System Config category', () => {
  test('shows System Config category for admin users', () => {
    (useAuth as jest.Mock).mockReturnValue({
      user: { username: 'admin', is_admin: true },
      loading: false,
    });

    render(
      <MemoryRouter initialEntries={['/settings']}>
        <SettingsPage />
      </MemoryRouter>
    );

    expect(screen.getByText('System Config')).toBeInTheDocument();
  });

  test('routes to the Local RBAC screen from the IAM category', () => {
    (useAuth as jest.Mock).mockReturnValue({
      user: { username: 'admin', is_admin: true },
      loading: false,
    });

    render(
      <MemoryRouter initialEntries={['/settings/iam/local-rbac']}>
        <SettingsPage />
      </MemoryRouter>
    );

    // The IAM category auto-expands for this path, so the nav entry renders.
    expect(screen.getByText('Local RBAC')).toBeInTheDocument();
    expect(screen.getByText('IAMLocalRbac')).toBeInTheDocument();
  });

  test('hides System Config category for non-admin users', () => {
    (useAuth as jest.Mock).mockReturnValue({
      user: { username: 'viewer', is_admin: false },
      loading: false,
    });

    render(
      <MemoryRouter initialEntries={['/settings']}>
        <SettingsPage />
      </MemoryRouter>
    );

    expect(screen.queryByText('System Config')).not.toBeInTheDocument();
  });
});
