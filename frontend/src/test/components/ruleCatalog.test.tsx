import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { createMemoryRouter, RouterProvider } from 'react-router-dom';
import { beforeEach, expect, it, vi } from 'vitest';
import { apiGet, apiPost } from '@/api/client';
import type { RuleListItem } from '@/api/types';
import { HeaderBar } from '@/components/layout/HeaderBar';
import { RulesPage } from '@/pages/RulesPage';

vi.mock('@/api/client', () => ({ apiGet: vi.fn(), apiPost: vi.fn() }));

const sink: RuleListItem = {
  id: 'javascript.gated_sink.test',
  title: 'fetch (gated sink)',
  language: 'javascript',
  kind: 'sink',
  cap: 'ssrf',
  matchers: ['fetch'],
  enabled: true,
  is_custom: false,
  is_gated: true,
  is_class: false,
  case_sensitive: true,
  finding_count: 0,
  suppression_rate: 0,
};
const findingClass: RuleListItem = {
  ...sink,
  id: 'taint-sql-injection',
  title: 'SQL Injection',
  kind: 'class',
  language: 'all',
  is_class: true,
  is_gated: false,
  matchers: [],
  cap: 'sql_query',
};
const catalog = [findingClass, sink, { ...sink, cap: 'data_exfil' }];

beforeEach(() => {
  vi.clearAllMocks();
  vi.mocked(apiGet).mockImplementation(async (path) =>
    path === '/rules' ? catalog : [],
  );
});

function open(path = '/rules') {
  const router = createMemoryRouter(
    [
      {
        path: '/rules/:id?',
        element: (
          <>
            <HeaderBar />
            <RulesPage />
          </>
        ),
      },
    ],
    { initialEntries: [path] },
  );
  render(
    <QueryClientProvider
      client={
        new QueryClient({ defaultOptions: { queries: { retry: false } } })
      }
    >
      <RouterProvider router={router} />
    </QueryClientProvider>,
  );
  return router;
}

it('filters classes and restores the search, filters, and focused row after closing details', async () => {
  const user = userEvent.setup();
  const router = open();
  await user.click(await screen.findByRole('button', { name: 'Filters' }));
  await user.selectOptions(
    screen.getByRole('combobox', { name: 'Kind' }),
    'class',
  );
  await user.type(screen.getByRole('searchbox'), 'sql');
  const row = screen.getByRole('link', { name: 'SQL Injection' });
  expect(screen.queryByRole('link', { name: /fetch/ })).not.toBeInTheDocument();
  row.focus();
  await user.keyboard('{Enter}');
  expect(router.state.location.pathname).toBe('/rules/taint-sql-injection');
  const detail = screen.getByRole('region', { name: 'SQL Injection' });
  expect(within(detail).getByRole('heading')).toHaveFocus();
  expect(within(detail).queryByText('Matchers')).not.toBeInTheDocument();
  expect(
    within(detail).queryByRole('button', { name: /copy/i }),
  ).not.toBeInTheDocument();
  await user.click(screen.getByRole('link', { name: 'Back to Rules' }));
  expect(screen.getByRole('searchbox')).toHaveValue('sql');
  expect(screen.getByRole('combobox', { name: 'Kind' })).toHaveValue('class');
  expect(row).toHaveFocus();
});

it('keeps shared IDs together and copies the selected capability', async () => {
  const user = userEvent.setup();
  open('/rules/' + sink.id);
  expect(await screen.findAllByRole('link', { name: /fetch/ })).toHaveLength(1);
  await user.selectOptions(
    screen.getByRole('combobox', { name: 'Capability' }),
    '1',
  );
  await user.click(
    screen.getByRole('button', { name: 'Copy to custom rules' }),
  );
  expect(vi.mocked(apiPost)).toHaveBeenCalledWith('/rules/clone', {
    rule_id: sink.id,
    cap: 'data_exfil',
  });
  expect(await screen.findByRole('status')).toHaveTextContent(
    'Saved to custom rules.',
  );
});

it('recovers from empty filters and stale detail links', async () => {
  const user = userEvent.setup();
  open('/rules/missing?custom=1');
  expect(
    await screen.findByRole('heading', { name: 'Rule not found' }),
  ).toBeInTheDocument();
  await user.click(screen.getByRole('link', { name: 'Close rule details' }));
  expect(screen.getByRole('status')).toHaveTextContent('No matching rules.');
  await user.click(
    screen.getByRole('button', { name: 'Remove Custom only filter' }),
  );
  expect(
    await screen.findByRole('link', { name: 'SQL Injection' }),
  ).toBeVisible();
});

it('filters by effective status and keeps that choice when returning from a rule', async () => {
  const user = userEvent.setup();
  const disabled = {
    ...findingClass,
    enabled: false,
    required_setting: 'scanner.example',
  };
  vi.mocked(apiGet).mockImplementation(async (path) =>
    path === '/rules' ? [disabled, sink] : [],
  );
  const router = open();
  await user.click(await screen.findByRole('button', { name: 'Filters' }));
  const status = screen.getByRole('combobox', { name: 'Rule status' });
  await user.selectOptions(status, 'disabled');
  const row = screen.getByRole('link', { name: 'SQL Injection' });
  expect(screen.queryByRole('link', { name: /fetch/ })).not.toBeInTheDocument();
  await user.click(row);
  await user.click(screen.getByRole('link', { name: 'Back to Rules' }));
  expect(router.state.location.search).toBe('?status=disabled');
  expect(status).toHaveValue('disabled');
  await user.selectOptions(status, 'enabled');
  expect(screen.getByRole('link', { name: /fetch/ })).toBeVisible();
  expect(
    screen.queryByRole('link', { name: /SQL Injection/ }),
  ).not.toBeInTheDocument();
  await user.selectOptions(
    screen.getByRole('combobox', { name: 'Kind' }),
    'class',
  );
  expect(screen.getByRole('status')).toHaveTextContent('No matching rules.');
  await user.click(
    screen.getByRole('button', { name: 'Remove Enabled filter' }),
  );
  expect(status).toHaveValue('');
  expect(router.state.location.search).toBe('?kind=class');
  expect(screen.getByRole('link', { name: /SQL Injection Off/ })).toBeVisible();
});
