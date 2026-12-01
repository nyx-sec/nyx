import { useLayoutEffect, useMemo, useRef, useState } from 'react';
import { Link, useLocation, useParams } from 'react-router-dom';
import { useRules } from '../api/queries/rules';
import { useToggleRule, useCloneRule } from '../api/mutations/rules';
import type { RuleListItem } from '../api/types';
import { CloseIcon } from '../components/icons/Icons';
import { LoadingState } from '../components/ui/LoadingState';
import { ErrorState } from '../components/ui/ErrorState';
import { usePageTitle } from '../hooks/usePageTitle';
import { useViewSearchParams } from '../hooks/useViewSearchParams';
import './RulesPage.css';

const groups = new Map([
  ['class', 'Finding classes'],
  ['source', 'Sources'],
  ['sanitizer', 'Sanitizers'],
  ['sink', 'Sinks'],
  ['gated_sink', 'Gated sinks'],
]);

const languageNames: Record<string, string> = {
  all: 'All languages',
  cpp: 'C++',
  javascript: 'JavaScript',
  typescript: 'TypeScript',
  php: 'PHP',
};

function languageName(language: string) {
  return (
    languageNames[language] ??
    language.charAt(0).toUpperCase() + language.slice(1)
  );
}

function ruleName(rule: RuleListItem) {
  // Matcher titles from the registry repeat the kind already shown by the group.
  const matcher = rule.matchers[0];
  return matcher && rule.title.startsWith(matcher + ' (')
    ? matcher
    : rule.title;
}

function catalogById(rules: RuleListItem[]) {
  const catalog = new Map<string, RuleListItem[]>();
  for (const rule of rules) {
    const variants = catalog.get(rule.id);
    if (variants) variants.push(rule);
    else catalog.set(rule.id, [rule]);
  }
  return catalog;
}

function RuleDetail({ variants }: { variants: RuleListItem[] }) {
  const [index, setIndex] = useState(0);
  const rule = variants[index] ?? variants[0];
  const toggle = useToggleRule();
  const clone = useCloneRule();
  const busy = toggle.isPending || clone.isPending;
  const error = toggle.error ?? clone.error;
  const repeatedCaps =
    new Set(variants.map((variant) => variant.cap)).size < variants.length;

  return (
    <>
      <dl className="catalog-metadata">
        <dt>ID</dt>
        <dd>
          <code>{rule.id}</code>
        </dd>
        <dt>Kind</dt>
        <dd>
          {rule.is_class
            ? 'Finding class'
            : rule.is_gated
              ? 'Gated sink'
              : rule.kind}
        </dd>
        <dt>Language</dt>
        <dd>{languageName(rule.language)}</dd>
        <dt>Capability</dt>
        <dd>
          {variants.length > 1 ? (
            <select
              aria-label="Capability"
              value={index}
              onChange={(event) => {
                setIndex(Number(event.target.value));
                clone.reset();
              }}
            >
              {variants.map((variant, i) => (
                <option key={i} value={i}>
                  {variant.cap}
                  {repeatedCaps &&
                    (variant.case_sensitive
                      ? ' (case sensitive)'
                      : ' (case insensitive)')}
                </option>
              ))}
            </select>
          ) : (
            rule.cap
          )}
        </dd>
        {rule.matchers.length > 0 && (
          <>
            <dt>Case sensitive</dt>
            <dd>{rule.case_sensitive ? 'Yes' : 'No'}</dd>
          </>
        )}
      </dl>
      {rule.matchers.length > 0 && (
        <section className="catalog-matchers">
          <h3>Matchers</h3>
          <ul>
            {rule.matchers.map((matcher, i) => (
              <li key={i}>
                <code>{matcher}</code>
              </li>
            ))}
          </ul>
        </section>
      )}
      <div className="catalog-actions">
        {rule.required_setting ? (
          <p>
            Requires <code>{rule.required_setting}</code>.
          </p>
        ) : (
          <button
            type="button"
            className="btn btn-sm"
            disabled={busy}
            onClick={() => toggle.mutate(rule.id)}
          >
            {rule.enabled ? 'Disable rule' : 'Enable rule'}
          </button>
        )}
        {!rule.is_custom && !rule.is_class && (
          <button
            type="button"
            className="btn btn-sm"
            disabled={busy}
            onClick={() => clone.mutate({ rule_id: rule.id, cap: rule.cap })}
          >
            Copy to custom rules
          </button>
        )}
      </div>
      {clone.isSuccess && <p role="status">Saved to custom rules.</p>}
      {error && <p role="alert">{error.message}</p>}
    </>
  );
}

export function RulesPage() {
  usePageTitle('Rules');
  const { id } = useParams<{ id: string }>();
  const { search } = useLocation();
  const [params, update] = useViewSearchParams();
  const { data, isLoading, error } = useRules();
  const [filtersOpen, setFiltersOpen] = useState(false);
  const query = params.get('q') ?? '';
  const language = params.get('language') ?? '';
  const kind = params.get('kind') ?? '';
  const rawStatus = params.get('status');
  const status =
    rawStatus === 'enabled' || rawStatus === 'disabled' ? rawStatus : '';
  const custom = params.get('custom') === '1';
  const catalog = useMemo(() => catalogById(data ?? []), [data]);
  const selected = id ? catalog.get(id) : undefined;
  const languages = useMemo(
    () =>
      [...new Set(data?.map((r) => r.language))]
        .filter((l) => l !== 'all')
        .sort(),
    [data],
  );
  const displayedGroups = useMemo(() => {
    const result = new Map<string, RuleListItem[]>();
    const term = query.trim().toLowerCase();
    for (const variants of catalog.values()) {
      const rule = variants[0];
      if (language && rule.language !== language) continue;
      const group = rule.is_gated ? 'gated_sink' : rule.kind;
      if (kind && group !== kind) continue;
      if (status && rule.enabled !== (status === 'enabled')) continue;
      if (custom && !rule.is_custom) continue;
      if (
        term &&
        ![rule.id, rule.title, ...rule.matchers].some((value) =>
          value.toLowerCase().includes(term),
        )
      )
        continue;
      const rows = result.get(group);
      if (rows) rows.push(rule);
      else result.set(group, [rule]);
    }
    return result;
  }, [catalog, query, language, kind, status, custom]);

  const listRef = useRef<HTMLDivElement>(null);
  const titleRef = useRef<HTMLHeadingElement>(null);
  const searchRef = useRef<HTMLInputElement>(null);
  const previousId = useRef<string | undefined>(undefined);
  // The list remains mounted in the narrow detail view so Back retains its scroll position.
  useLayoutEffect(() => {
    if (isLoading) return;
    if (id) {
      titleRef.current?.focus({ preventScroll: true });
    } else if (previousId.current) {
      const link = document.getElementById('rule-link-' + previousId.current);
      (link ?? searchRef.current)?.focus({ preventScroll: true });
    }
    previousId.current = id;
  }, [id, isLoading]);

  useLayoutEffect(() => {
    if (listRef.current) listRef.current.scrollTop = 0;
  }, [query, language, kind, status, custom]);

  if (isLoading) return <LoadingState message="Loading rules…" />;
  if (error) return <ErrorState error={error} />;

  const chips = [
    { field: 'language', label: language && languageName(language) },
    { field: 'kind', label: kind && (groups.get(kind) ?? kind) },
    {
      field: 'status',
      label: status && (status === 'enabled' ? 'Enabled' : 'Disabled'),
    },
    { field: 'custom', label: custom && 'Custom only' },
  ].filter((chip) => chip.label);
  const listUrl = '/rules' + search;

  return (
    <div className="rules-page page-shell">
      <div className={'catalog' + (id ? ' catalog-selected' : '')}>
        <div className="catalog-list">
          <div className="catalog-controls">
            <div className="catalog-toolbar">
              <input
                type="search"
                ref={searchRef}
                aria-label="Search rules"
                placeholder="Search rules…"
                value={query}
                onChange={(e) => update({ q: e.target.value }, true)}
              />
              <button
                type="button"
                className="btn btn-sm"
                aria-expanded={filtersOpen}
                aria-controls="catalog-filters"
                onClick={() => setFiltersOpen(!filtersOpen)}
              >
                Filters
              </button>
              {chips.map(({ field, label }) => (
                <button
                  type="button"
                  className="catalog-chip"
                  key={field}
                  aria-label={'Remove ' + label + ' filter'}
                  onClick={() => update({ [field]: null }, true)}
                >
                  {label}
                  <CloseIcon size={10} />
                </button>
              ))}
            </div>
            <div id="catalog-filters" hidden={!filtersOpen}>
              <select
                aria-label="Language"
                value={language}
                onChange={(e) => update({ language: e.target.value }, true)}
              >
                <option value="">All languages</option>
                {languages.map((lang) => (
                  <option key={lang} value={lang}>
                    {languageName(lang)}
                  </option>
                ))}
              </select>
              <select
                aria-label="Kind"
                value={kind}
                onChange={(e) => update({ kind: e.target.value }, true)}
              >
                <option value="">All kinds</option>
                {[...groups].map(([key, label]) => (
                  <option key={key} value={key}>
                    {label}
                  </option>
                ))}
              </select>
              <select
                aria-label="Rule status"
                value={status}
                onChange={(e) => update({ status: e.target.value }, true)}
              >
                <option value="">Any status</option>
                <option value="enabled">Enabled</option>
                <option value="disabled">Disabled</option>
              </select>
              <label>
                <input
                  type="checkbox"
                  checked={custom}
                  onChange={(e) =>
                    update({ custom: e.target.checked ? '1' : null }, true)
                  }
                />
                Custom only
              </label>
            </div>
          </div>
          <div ref={listRef} className="catalog-scroll">
            {[...groups].map(([key, label]) => {
              const rows = displayedGroups.get(key);
              if (!rows) return null;
              return (
                <section key={key} aria-labelledby={'catalog-group-' + key}>
                  <h2 id={'catalog-group-' + key}>{label}</h2>
                  <ul>
                    {rows.map((rule) => (
                      <li key={rule.id}>
                        <Link
                          className="catalog-row"
                          id={'rule-link-' + rule.id}
                          to={'/rules/' + encodeURIComponent(rule.id) + search}
                          aria-current={id === rule.id ? 'page' : undefined}
                        >
                          <span className="catalog-name">{ruleName(rule)}</span>{' '}
                          {!rule.enabled && status !== 'disabled' && (
                            <span className="catalog-off">Off</span>
                          )}
                          {!custom && rule.is_custom && <small>Custom</small>}
                          {!language && rule.language !== 'all' && (
                            <span className="catalog-language">
                              {languageName(rule.language)}
                            </span>
                          )}
                        </Link>
                      </li>
                    ))}
                  </ul>
                </section>
              );
            })}
            {!displayedGroups.size && (
              <p className="catalog-empty" role="status">
                {catalog.size ? 'No matching rules.' : 'No rules available.'}
              </p>
            )}
          </div>
        </div>
        {id && (
          <section
            className="catalog-detail"
            aria-labelledby="catalog-title"
            key={id}
          >
            <div className="catalog-detail-heading">
              <h2 id="catalog-title" tabIndex={-1} ref={titleRef}>
                {selected ? ruleName(selected[0]) : 'Rule not found'}
              </h2>
              <Link
                className="catalog-close"
                replace
                to={listUrl}
                title="Close rule details"
                aria-label="Close rule details"
              >
                <CloseIcon />
              </Link>
            </div>
            {selected && <RuleDetail variants={selected} />}
          </section>
        )}
      </div>
    </div>
  );
}
