import React, { useMemo, useRef, useState } from 'react';
import { Download, Plus, RotateCcw, Search, Trash2, Upload } from 'lucide-react';
import { isSuppressionExpired } from '../engine/analyzer';
import { parseAndValidateSuppressionsJson } from '../engine/export';
import { BUILTIN_RULES, DEFAULT_POLICY } from '../engine/rules';
import type {
  AuditPolicy,
  CustomRuleDefinition,
  FindingCategory,
  FindingSeverity,
  SuppressionEntry,
} from '../engine/types';
import { triggerLocalDownload } from '../utils/localFileReader';
import { CategoryText, SeverityText } from './SeverityLabel';

const CUSTOM_RULE_TEMPLATES: CustomRuleDefinition[] = [
  {
    id: 'PCI-001',
    title: 'Potential raw PAN / card number literal',
    category: 'security',
    severity: 'critical',
    pattern: '\\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14})\\b',
    fileExtensions: ['.ts', '.tsx', '.js', '.jsx', '.json', '.sql'],
    remediation: 'Never store or hardcode raw payment card numbers; use tokenized payment references.',
  },
  {
    id: 'GQL-001',
    title: 'GraphQL introspection enabled in production',
    category: 'security',
    severity: 'medium',
    pattern: 'introspection\\s*:\\s*true',
    fileExtensions: ['.ts', '.tsx', '.js', '.jsx'],
    remediation: 'Disable GraphQL introspection when NODE_ENV === "production".',
  },
  {
    id: 'OPS-001',
    title: 'Unstructured console.log in server code',
    category: 'disruption',
    severity: 'low',
    pattern: '\\bconsole\\.(?:log|debug)\\s*\\(',
    fileExtensions: ['.ts', '.js', '.mjs', '.cjs'],
    remediation: 'Replace console.log with a structured logger that redacts PII and secrets.',
  },
];

interface PolicyRulesViewProps {
  policy: AuditPolicy;
  suppressions: SuppressionEntry[];
  onChangePolicy: (next: AuditPolicy) => void;
  onRestoreSuppression: (fingerprint: string) => void;
  onImportSuppressions: (entries: SuppressionEntry[]) => void;
}

export function PolicyRulesView({
  policy,
  suppressions,
  onChangePolicy,
  onRestoreSuppression,
  onImportSuppressions,
}: PolicyRulesViewProps) {
  const [search, setSearch] = useState('');
  const [category, setCategory] = useState<'all' | FindingCategory>('all');
  const [suppressionImportMsg, setSuppressionImportMsg] = useState<{
    kind: 'success' | 'error';
    text: string;
  } | null>(null);
  const suppressionFileRef = useRef<HTMLInputElement>(null);

  // Custom local policy rule builder state
  const [showCustomForm, setShowCustomForm] = useState(false);
  const [customId, setCustomId] = useState('ORG-001');
  const [customTitle, setCustomTitle] = useState('');
  const [customCategory, setCustomCategory] = useState<FindingCategory>('security');
  const [customSeverity, setCustomSeverity] = useState<FindingSeverity>('high');
  const [customPattern, setCustomPattern] = useState('');
  const [customExts, setCustomExts] = useState('.ts,.tsx,.js,.jsx');
  const [customRemediation, setCustomRemediation] = useState('');
  const [customTestLine, setCustomTestLine] = useState('');
  const [customError, setCustomError] = useState<string | null>(null);

  const customRules = policy.customRules ?? [];

  const livePatternPreview = useMemo(() => {
    const pat = customPattern.trim();
    if (!pat) return { valid: true as const, matched: false, message: '' };
    if (pat.length > 240) {
      return { valid: false as const, matched: false, message: 'Pattern exceeds 240-character limit.' };
    }
    try {
      const re = new RegExp(pat, 'gi');
      if (!customTestLine.trim()) {
        return { valid: true as const, matched: false, message: 'Valid regex.' };
      }
      const matched = re.test(customTestLine);
      return {
        valid: true as const,
        matched,
        message: matched ? 'Matches test line.' : 'Does not match test line.',
      };
    } catch (err) {
      return {
        valid: false as const,
        matched: false,
        message: err instanceof Error ? err.message : 'Invalid regular expression.',
      };
    }
  }, [customPattern, customTestLine]);

  function handleAddCustomRule(e: React.FormEvent) {
    e.preventDefault();
    const id = customId.trim().toUpperCase();
    const title = customTitle.trim();
    const pattern = customPattern.trim();
    if (!id || !/^[A-Z0-9_-]{3,24}$/.test(id)) {
      setCustomError('Rule ID must be 3–24 uppercase letters, numbers, hyphens, or underscores (e.g. ORG-001).');
      return;
    }
    if (!title) {
      setCustomError('Provide a concise rule title.');
      return;
    }
    if (!pattern || !livePatternPreview.valid) {
      setCustomError(livePatternPreview.message || 'Enter a valid regular expression.');
      return;
    }
    if (
      BUILTIN_RULES.some((r) => r.id === id) ||
      customRules.some((r) => r.id === id)
    ) {
      setCustomError(`Rule ID ${id} already exists.`);
      return;
    }
    const extensions = customExts
      .split(',')
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean)
      .map((s) => (s.startsWith('.') ? s : `.${s}`));

    const nextRule: CustomRuleDefinition = {
      id,
      title,
      category: customCategory,
      severity: customSeverity,
      pattern,
      caseInsensitive: true,
      fileExtensions: extensions.length > 0 ? extensions : undefined,
      remediation:
        customRemediation.trim() || 'Refactor matched code to comply with internal policy.',
    };
    onChangePolicy({
      ...policy,
      customRules: [...customRules, nextRule],
    });
    setCustomId(`ORG-${String(customRules.length + 2).padStart(3, '0')}`);
    setCustomTitle('');
    setCustomPattern('');
    setCustomRemediation('');
    setCustomTestLine('');
    setCustomError(null);
    setShowCustomForm(false);
  }

  function handleDeleteCustomRule(id: string) {
    onChangePolicy({
      ...policy,
      customRules: customRules.filter((r) => r.id !== id),
      disabledRuleIds: policy.disabledRuleIds.filter((rid) => rid !== id),
    });
  }

  const filteredRules = useMemo(() => {
    const q = search.trim().toLowerCase();
    return BUILTIN_RULES.filter((r) => {
      if (category !== 'all' && r.category !== category) return false;
      if (!q) return true;
      return (
        r.id.toLowerCase().includes(q) ||
        r.title.toLowerCase().includes(q) ||
        r.cweOrPattern.toLowerCase().includes(q)
      );
    });
  }, [search, category]);

  function toggleRule(ruleId: string) {
    const exists = policy.disabledRuleIds.includes(ruleId);
    const nextDisabled = exists
      ? policy.disabledRuleIds.filter((id) => id !== ruleId)
      : [...policy.disabledRuleIds, ruleId];
    onChangePolicy({ ...policy, disabledRuleIds: nextDisabled });
  }

  const securityCount = useMemo(
    () => BUILTIN_RULES.filter((r) => r.category === 'security').length,
    []
  );
  const disruptionCount = useMemo(
    () => BUILTIN_RULES.filter((r) => r.category === 'disruption').length,
    []
  );
  const disabledSet = useMemo(() => new Set(policy.disabledRuleIds), [policy.disabledRuleIds]);
  const enabledBuiltinCount = useMemo(
    () => BUILTIN_RULES.filter((r) => !disabledSet.has(r.id)).length,
    [disabledSet]
  );
  const enabledCustomCount = useMemo(
    () => customRules.filter((r) => !disabledSet.has(r.id)).length,
    [customRules, disabledSet]
  );
  const enabledCount = enabledBuiltinCount;

  return (
    <div className="space-y-6">
      {/* Rollout Gate Threshold Policy */}
      <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 px-6 py-5 border-b border-slate-200">
          <div>
            <h1 className="text-xl font-semibold text-slate-900">
              Local Policy &amp; Audit Rules
            </h1>
            <p className="mt-1 text-xs text-slate-600">
              Changes persist strictly in your local browser storage and re-evaluate active scans immediately.
            </p>
          </div>
          <button
            type="button"
            onClick={() => onChangePolicy(DEFAULT_POLICY)}
            className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-md transition-colors whitespace-nowrap shrink-0 self-start sm:self-auto"
          >
            <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
            Reset Defaults
          </button>
        </div>

        <div className="p-6 grid grid-cols-1 lg:grid-cols-2 gap-6">
          <div className="space-y-3">
            <h2 className="text-sm font-semibold text-slate-900">
              Feature Rollout Blocking Conditions
            </h2>

            <label className="flex items-start gap-3 text-xs text-slate-700 cursor-pointer">
              <input
                type="checkbox"
                checked={policy.blockOnNewCritical}
                onChange={(e) =>
                  onChangePolicy({ ...policy, blockOnNewCritical: e.target.checked })
                }
                className="mt-0.5 rounded border-slate-300 text-[#1D4ED8] focus:ring-[#1D4ED8]"
              />
              <span>
                <strong className="font-medium text-slate-900 block">
                  Block rollout on any new Critical finding
                </strong>
                Prevents releases that introduce hardcoded secrets, SQL injection, TLS bypass, single-replica SPOFs, or destructive migrations.
              </span>
            </label>

            <label className="flex items-start gap-3 text-xs text-slate-700 cursor-pointer">
              <input
                type="checkbox"
                checked={policy.blockOnNewHighSecurity}
                onChange={(e) =>
                  onChangePolicy({
                    ...policy,
                    blockOnNewHighSecurity: e.target.checked,
                  })
                }
                className="mt-0.5 rounded border-slate-300 text-[#1D4ED8] focus:ring-[#1D4ED8]"
              />
              <span>
                <strong className="font-medium text-slate-900 block">
                  Block rollout on new High-severity Security risk
                </strong>
                Blocks new XSS sinks, wildcard CORS policies, weak crypto, or root container regressions.
              </span>
            </label>

            <label className="flex items-start gap-3 text-xs text-slate-700 cursor-pointer">
              <input
                type="checkbox"
                checked={policy.blockOnNewHighDisruption}
                onChange={(e) =>
                  onChangePolicy({
                    ...policy,
                    blockOnNewHighDisruption: e.target.checked,
                  })
                }
                className="mt-0.5 rounded border-slate-300 text-[#1D4ED8] focus:ring-[#1D4ED8]"
              />
              <span>
                <strong className="font-medium text-slate-900 block">
                  Block rollout on new High-severity Service Disruption hazard
                </strong>
                Blocks outbound HTTP calls without timeouts, blocking sync I/O, and infinite retry loops.
              </span>
            </label>

            <label className="flex items-start gap-3 text-xs text-slate-700 cursor-pointer">
              <input
                type="checkbox"
                checked={policy.requireRollbackGuard}
                onChange={(e) =>
                  onChangePolicy({
                    ...policy,
                    requireRollbackGuard: e.target.checked,
                  })
                }
                className="mt-0.5 rounded border-slate-300 text-[#1D4ED8] focus:ring-[#1D4ED8]"
              />
              <span>
                <strong className="font-medium text-slate-900 block">
                  Require rollback guard for schema migrations
                </strong>
                Rejects destructive DROP TABLE, TRUNCATE TABLE, or DROP COLUMN migrations (REL-004) in feature rollouts and pre-push hooks.
              </span>
            </label>
          </div>

          <div className="space-y-4">
            <h2 className="text-sm font-semibold text-slate-900">
              Aggregate Risk Ceilings
            </h2>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <div>
                <label
                  htmlFor="max-total-critical"
                  className="block text-xs font-medium text-slate-700 mb-1"
                >
                  Max Total Critical Findings Allowed
                </label>
                <input
                  id="max-total-critical"
                  type="number"
                  min={0}
                  max={50}
                  value={policy.maxTotalCritical}
                  onChange={(e) =>
                    onChangePolicy({
                      ...policy,
                      maxTotalCritical: Math.max(0, Number(e.target.value) || 0),
                    })
                  }
                  className="w-full px-3 py-2 text-sm font-mono tabular-nums text-slate-900 bg-white border border-slate-300 rounded-md focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]/20 focus:border-[#1D4ED8]"
                />
              </div>

              <div>
                <label
                  htmlFor="max-total-high"
                  className="block text-xs font-medium text-slate-700 mb-1"
                >
                  High Findings Advisory Threshold
                </label>
                <input
                  id="max-total-high"
                  type="number"
                  min={0}
                  max={100}
                  value={policy.maxTotalHigh}
                  onChange={(e) =>
                    onChangePolicy({
                      ...policy,
                      maxTotalHigh: Math.max(0, Number(e.target.value) || 0),
                    })
                  }
                  className="w-full px-3 py-2 text-sm font-mono tabular-nums text-slate-900 bg-white border border-slate-300 rounded-md focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]/20 focus:border-[#1D4ED8]"
                />
              </div>
            </div>
            <p className="text-xs text-slate-500">
              Active rule coverage: <span className="font-mono font-medium text-slate-800 tabular-nums">{enabledCount} / {BUILTIN_RULES.length}</span> built-in rules enabled
              {customRules.length > 0 && (
                <>
                  {' '}· <span className="font-mono font-medium text-slate-800 tabular-nums">{enabledCustomCount} / {customRules.length}</span> custom
                </>
              )}
              .
            </p>
          </div>
        </div>
      </section>

      {/* Rule Catalog Table (Desktop) & Cards (Mobile) */}
      <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 px-4 sm:px-6 py-4 border-b border-slate-200">
          <div className="relative w-full sm:w-72">
            <Search
              className="h-4 w-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
              aria-hidden="true"
            />
            <label htmlFor="rule-search" className="sr-only">
              Search rules
            </label>
            <input
              id="rule-search"
              type="search"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search rule ID, CWE, or hazard..."
              className="w-full pl-9 pr-3 py-2 text-xs text-slate-900 bg-white border border-slate-200 rounded-md focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]/20 focus:border-[#1D4ED8]"
            />
          </div>

          <div
            className="flex flex-wrap items-center gap-0.5 p-0.5 bg-slate-100 border border-slate-200 rounded-md self-start sm:self-auto"
            role="group"
            aria-label="Filter rules by category"
          >
            {(
              [
                ['all', `All (${BUILTIN_RULES.length})`],
                ['security', `Security (${securityCount})`],
                ['disruption', `Disruption (${disruptionCount})`],
              ] as const
            ).map(([val, label]) => (
              <button
                key={val}
                type="button"
                onClick={() => setCategory(val)}
                className={`px-3 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 ${
                  category === val
                    ? 'bg-white text-slate-900 shadow-xs'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                {label}
              </button>
            ))}
          </div>
        </div>

        {/* Mobile Card View */}
        <div className="md:hidden divide-y divide-slate-100">
          {filteredRules.map((rule) => {
            const enabled = !policy.disabledRuleIds.includes(rule.id);
            return (
              <div
                key={rule.id}
                className={`p-4 space-y-2 text-xs ${enabled ? '' : 'opacity-60 bg-slate-50/50'}`}
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <label className="inline-flex items-center gap-2 font-mono font-semibold text-slate-900 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={enabled}
                      onChange={() => toggleRule(rule.id)}
                      aria-label={`Toggle rule ${rule.id}: ${rule.title}`}
                      className="rounded border-slate-300 text-[#1D4ED8] focus:ring-[#1D4ED8] cursor-pointer"
                    />
                    {rule.id}
                  </label>
                  <div className="flex items-center gap-2.5">
                    <SeverityText severity={rule.severity} />
                    <CategoryText category={rule.category} />
                  </div>
                </div>
                <div className="font-medium text-slate-900">{rule.title}</div>
                <p className="text-slate-600 leading-relaxed">{rule.summary}</p>
                <p className="text-[11px] font-mono text-slate-500">
                  Reference: {rule.cweOrPattern}
                </p>
              </div>
            );
          })}
        </div>

        {/* Desktop Table View */}
        <div className="hidden md:block overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-50/80 text-xs font-medium text-slate-600">
                <th className="py-2.5 pl-6 pr-3 whitespace-nowrap">Enabled</th>
                <th className="py-2.5 px-3 whitespace-nowrap">Rule ID</th>
                <th className="py-2.5 px-3 whitespace-nowrap">Severity</th>
                <th className="py-2.5 px-3 whitespace-nowrap">Category</th>
                <th className="py-2.5 pl-3 pr-6">Rule &amp; Rationale</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 text-xs">
              {filteredRules.map((rule) => {
                const enabled = !policy.disabledRuleIds.includes(rule.id);
                return (
                  <tr key={rule.id} className={enabled ? '' : 'opacity-55 bg-slate-50/40'}>
                    <td className="py-3 pl-6 pr-3 align-top">
                      <input
                        type="checkbox"
                        checked={enabled}
                        onChange={() => toggleRule(rule.id)}
                        aria-label={`Toggle rule ${rule.id}: ${rule.title}`}
                        className="mt-0.5 rounded border-slate-300 text-[#1D4ED8] focus:ring-[#1D4ED8] cursor-pointer"
                      />
                    </td>
                    <td className="py-3 px-3 align-top font-mono font-medium text-slate-800 whitespace-nowrap">
                      {rule.id}
                    </td>
                    <td className="py-3 px-3 align-top">
                      <SeverityText severity={rule.severity} />
                    </td>
                    <td className="py-3 px-3 align-top">
                      <CategoryText category={rule.category} />
                    </td>
                    <td className="py-3 pl-3 pr-6 align-top">
                      <div className="font-medium text-slate-900">{rule.title}</div>
                      <div className="mt-0.5 text-slate-600 leading-relaxed">
                        {rule.summary}
                      </div>
                      <div className="mt-1 text-[11px] font-mono text-slate-500">
                        Reference: {rule.cweOrPattern}
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>

      {/* Custom Organization Rules */}
      <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 px-4 sm:px-6 py-4 border-b border-slate-200">
          <div>
            <h2 className="text-sm font-semibold text-slate-900">
              Custom Local Policy Rules ({customRules.length})
            </h2>
            <p className="mt-0.5 text-xs text-slate-600">
              Define organization-specific regex rules stored locally and bundled into <code className="text-slate-800">comply-os.policy.json</code>.
            </p>
          </div>
          <button
            type="button"
            onClick={() => {
              setShowCustomForm((prev) => !prev);
              setCustomError(null);
            }}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-white bg-[#1D4ED8] hover:bg-[#1E40AF] rounded-md whitespace-nowrap shrink-0 self-start sm:self-auto"
          >
            <Plus className="h-3.5 w-3.5" aria-hidden="true" />
            {showCustomForm ? 'Close Builder' : 'Add Custom Rule'}
          </button>
        </div>

        {showCustomForm && (
          <form
            onSubmit={handleAddCustomRule}
            className="p-4 sm:p-6 bg-slate-50/70 border-b border-slate-200 space-y-4 text-xs"
          >
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
              <div>
                <label htmlFor="custom-rule-id" className="block font-medium text-slate-700 mb-1">
                  Rule ID
                </label>
                <input
                  id="custom-rule-id"
                  type="text"
                  value={customId}
                  onChange={(e) => setCustomId(e.target.value)}
                  placeholder="ORG-001"
                  className="w-full px-3 py-2 font-mono text-slate-900 bg-white border border-slate-300 rounded-md focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]/20 focus:border-[#1D4ED8]"
                />
              </div>
              <div className="sm:col-span-2 lg:col-span-1">
                <label htmlFor="custom-rule-category" className="block font-medium text-slate-700 mb-1">
                  Category
                </label>
                <select
                  id="custom-rule-category"
                  value={customCategory}
                  onChange={(e) => setCustomCategory(e.target.value as FindingCategory)}
                  className="w-full px-3 py-2 text-slate-900 bg-white border border-slate-300 rounded-md focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]/20 focus:border-[#1D4ED8]"
                >
                  <option value="security">Security</option>
                  <option value="disruption">Disruption</option>
                </select>
              </div>
              <div>
                <label htmlFor="custom-rule-severity" className="block font-medium text-slate-700 mb-1">
                  Severity
                </label>
                <select
                  id="custom-rule-severity"
                  value={customSeverity}
                  onChange={(e) => setCustomSeverity(e.target.value as FindingSeverity)}
                  className="w-full px-3 py-2 text-slate-900 bg-white border border-slate-300 rounded-md focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]/20 focus:border-[#1D4ED8]"
                >
                  <option value="critical">Critical</option>
                  <option value="high">High</option>
                  <option value="medium">Medium</option>
                  <option value="low">Low</option>
                </select>
              </div>
              <div>
                <label htmlFor="custom-rule-exts" className="block font-medium text-slate-700 mb-1">
                  Extensions (optional)
                </label>
                <input
                  id="custom-rule-exts"
                  type="text"
                  value={customExts}
                  onChange={(e) => setCustomExts(e.target.value)}
                  placeholder=".ts,.js,.yaml"
                  className="w-full px-3 py-2 font-mono text-slate-900 bg-white border border-slate-300 rounded-md focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]/20 focus:border-[#1D4ED8]"
                />
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <label htmlFor="custom-rule-title" className="block font-medium text-slate-700 mb-1">
                  Rule Title
                </label>
                <input
                  id="custom-rule-title"
                  type="text"
                  value={customTitle}
                  onChange={(e) => setCustomTitle(e.target.value)}
                  placeholder="e.g. Disallow deprecated internal auth endpoint"
                  className="w-full px-3 py-2 text-slate-900 bg-white border border-slate-300 rounded-md focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]/20 focus:border-[#1D4ED8]"
                />
              </div>
              <div>
                <label htmlFor="custom-rule-pattern" className="block font-medium text-slate-700 mb-1">
                  Regex Pattern (case-insensitive)
                </label>
                <input
                  id="custom-rule-pattern"
                  type="text"
                  value={customPattern}
                  onChange={(e) => {
                    setCustomPattern(e.target.value);
                    setCustomError(null);
                  }}
                  placeholder="e.g. legacy-auth\.internal/v1"
                  className="w-full px-3 py-2 font-mono text-slate-900 bg-white border border-slate-300 rounded-md focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]/20 focus:border-[#1D4ED8]"
                />
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <label htmlFor="custom-rule-remediation" className="block font-medium text-slate-700 mb-1">
                  Remediation Guidance
                </label>
                <input
                  id="custom-rule-remediation"
                  type="text"
                  value={customRemediation}
                  onChange={(e) => setCustomRemediation(e.target.value)}
                  placeholder="e.g. Migrate callers to https://auth.internal/v2"
                  className="w-full px-3 py-2 text-slate-900 bg-white border border-slate-300 rounded-md focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]/20 focus:border-[#1D4ED8]"
                />
              </div>
              <div>
                <label htmlFor="custom-rule-test" className="block font-medium text-slate-700 mb-1">
                  Live Test Line (optional)
                </label>
                <input
                  id="custom-rule-test"
                  type="text"
                  value={customTestLine}
                  onChange={(e) => setCustomTestLine(e.target.value)}
                  placeholder="Paste a sample line to verify match..."
                  className="w-full px-3 py-2 font-mono text-slate-900 bg-white border border-slate-300 rounded-md focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]/20 focus:border-[#1D4ED8]"
                />
                {customPattern.trim() && (
                  <p
                    className={`mt-1 text-[11px] font-medium ${
                      !livePatternPreview.valid
                        ? 'text-[#DC2626]'
                        : livePatternPreview.matched
                          ? 'text-[#16A34A]'
                          : 'text-slate-500'
                    }`}
                  >
                    {livePatternPreview.message}
                  </p>
                )}
              </div>
            </div>

            {customError && customError !== livePatternPreview.message && (
              <p role="alert" className="text-[#DC2626]">
                {customError}
              </p>
            )}

            <div className="flex items-center justify-end gap-2">
              <button
                type="button"
                onClick={() => setShowCustomForm(false)}
                className="px-3 py-1.5 font-medium text-slate-600 hover:text-slate-900"
              >
                Cancel
              </button>
              <button
                type="submit"
                className="px-4 py-1.5 font-medium text-white bg-[#1D4ED8] hover:bg-[#1E40AF] rounded-md whitespace-nowrap"
              >
                Save Custom Rule
              </button>
            </div>
          </form>
        )}

        {customRules.length === 0 ? (
          <div className="px-6 py-7 text-center space-y-3 text-xs text-slate-500">
            <p>No custom rules configured yet. Add a rule above or load a common template:</p>
            <div className="flex flex-wrap items-center justify-center gap-2">
              {CUSTOM_RULE_TEMPLATES.map((tpl) => (
                <button
                  key={tpl.id}
                  type="button"
                  onClick={() => {
                    onChangePolicy({
                      ...policy,
                      customRules: [...customRules, tpl],
                    });
                  }}
                  className="px-2.5 py-1.5 text-xs font-medium text-[#1D4ED8] bg-[#EFF6FF] hover:bg-[#DBEAFE] border border-[#BFDBFE] rounded-md transition-colors whitespace-nowrap"
                >
                  + {tpl.id}: {tpl.title.split(' ').slice(0, 3).join(' ')}
                </button>
              ))}
            </div>
          </div>
        ) : (
          <div className="divide-y divide-slate-100 text-xs">
            {customRules.map((rule) => {
              const enabled = !policy.disabledRuleIds.includes(rule.id);
              return (
                <div
                  key={rule.id}
                  className={`px-4 sm:px-6 py-3.5 flex flex-col sm:flex-row sm:items-start justify-between gap-3 ${
                    enabled ? '' : 'opacity-60 bg-slate-50/40'
                  }`}
                >
                  <div className="space-y-1 min-w-0">
                    <div className="flex flex-wrap items-center gap-2.5">
                      <label className="inline-flex items-center gap-2 font-mono font-semibold text-slate-900 cursor-pointer">
                        <input
                          type="checkbox"
                          checked={enabled}
                          onChange={() => toggleRule(rule.id)}
                          aria-label={`Toggle custom rule ${rule.id}`}
                          className="rounded border-slate-300 text-[#1D4ED8] focus:ring-[#1D4ED8] cursor-pointer"
                        />
                        {rule.id}
                      </label>
                      <SeverityText severity={rule.severity} />
                      <CategoryText category={rule.category} />
                    </div>
                    <div className="font-medium text-slate-900">{rule.title}</div>
                    <div className="font-mono text-[11px] text-slate-600 break-all">
                      /{rule.pattern}/i
                      {rule.fileExtensions?.length ? ` · ${rule.fileExtensions.join(', ')}` : ' · all files'}
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() => handleDeleteCustomRule(rule.id)}
                    aria-label={`Delete custom rule ${rule.id}`}
                    className="inline-flex items-center gap-1 text-slate-500 hover:text-[#DC2626] whitespace-nowrap shrink-0 self-start"
                  >
                    <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                    Remove
                  </button>
                </div>
              );
            })}
          </div>
        )}
      </section>

      {/* Local Suppressions Ledger */}
      <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="px-4 sm:px-6 py-4 border-b border-slate-200 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div>
            <h2 className="text-sm font-semibold text-slate-900">
              Local Finding Suppressions ({suppressions.length})
            </h2>
            <p className="mt-0.5 text-xs text-slate-600">
              Risk acceptances tracked by fingerprint, owner, and expiry date. Expired entries reactivate automatically.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => suppressionFileRef.current?.click()}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-md whitespace-nowrap"
            >
              <Upload className="h-3.5 w-3.5" aria-hidden="true" />
              Import JSON
            </button>
            {suppressions.length > 0 && (
              <button
                type="button"
                onClick={() =>
                  triggerLocalDownload(
                    'comply-os-suppressions.json',
                    JSON.stringify(
                      {
                        tool: 'Comply OS',
                        exportedAt: new Date().toISOString(),
                        suppressions,
                      },
                      null,
                      2
                    ),
                    'application/json'
                  )
                }
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-md whitespace-nowrap"
              >
                <Download className="h-3.5 w-3.5 text-[#1D4ED8]" aria-hidden="true" />
                Export JSON
              </button>
            )}
            <input
              ref={suppressionFileRef}
              type="file"
              accept=".json,application/json"
              className="hidden"
              onChange={async (e) => {
                const file = e.target.files?.[0];
                e.target.value = '';
                if (!file) return;
                try {
                  const text = await file.text();
                  const entries = parseAndValidateSuppressionsJson(text);
                  onImportSuppressions(entries);
                  setSuppressionImportMsg({
                    kind: 'success',
                    text: `Imported ${entries.length} suppression record(s) from ${file.name}.`,
                  });
                } catch (err) {
                  setSuppressionImportMsg({
                    kind: 'error',
                    text: err instanceof Error ? err.message : 'Invalid suppressions JSON file.',
                  });
                }
              }}
            />
          </div>
        </div>

        {suppressionImportMsg && (
          <div
            role="status"
            className={`mx-4 sm:mx-6 mt-3 px-3 py-2 text-xs rounded-md border ${
              suppressionImportMsg.kind === 'success'
                ? 'bg-emerald-50 border-emerald-200 text-[#047857]'
                : 'bg-red-50 border-red-200 text-[#DC2626]'
            }`}
          >
            {suppressionImportMsg.text}
          </div>
        )}

        {suppressions.length === 0 ? (
          <div className="px-6 py-8 text-center text-xs text-slate-500">
            No findings are currently suppressed.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-200 bg-slate-50/80 font-medium text-slate-600">
                  <th className="py-2.5 pl-6 pr-3 whitespace-nowrap">Rule</th>
                  <th className="py-2.5 px-3">File</th>
                  <th className="py-2.5 px-3">Rationale</th>
                  <th className="py-2.5 px-3 whitespace-nowrap">Owner / Expiry</th>
                  <th className="py-2.5 pl-3 pr-6 text-right whitespace-nowrap">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {suppressions.map((sup) => {
                  const expired = isSuppressionExpired(sup);
                  return (
                    <tr key={sup.fingerprint} className={expired ? 'bg-red-50/40' : ''}>
                      <td className="py-3 pl-6 pr-3 font-mono font-medium text-slate-800 whitespace-nowrap">
                        {sup.ruleId}
                      </td>
                      <td className="py-3 px-3 font-mono text-slate-600 break-all">{sup.filePath}</td>
                      <td className="py-3 px-3 text-slate-700">{sup.reason}</td>
                      <td className="py-3 px-3 font-mono text-[11px] whitespace-nowrap">
                        <div className="text-slate-700">{sup.owner || '—'}</div>
                        <div className={expired ? 'text-[#DC2626] font-semibold' : 'text-slate-500'}>
                          {sup.expiresAt ? (expired ? `Expired (${sup.expiresAt})` : `Until ${sup.expiresAt}`) : 'No expiry'}
                        </div>
                      </td>
                      <td className="py-3 pl-3 pr-6 text-right whitespace-nowrap">
                        <button
                          type="button"
                          onClick={() => onRestoreSuppression(sup.fingerprint)}
                          className="text-xs font-medium text-[#1D4ED8] hover:text-[#1E40AF] whitespace-nowrap"
                        >
                          Restore
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
