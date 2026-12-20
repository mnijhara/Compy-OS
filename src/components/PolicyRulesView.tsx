import React, { useMemo, useState } from 'react';
import { RotateCcw, Search } from 'lucide-react';
import { BUILTIN_RULES, DEFAULT_POLICY } from '../engine/rules';
import type { AuditPolicy, FindingCategory, SuppressionEntry } from '../engine/types';
import { CategoryText, SeverityText } from './SeverityLabel';

interface PolicyRulesViewProps {
  policy: AuditPolicy;
  suppressions: SuppressionEntry[];
  onChangePolicy: (next: AuditPolicy) => void;
  onRestoreSuppression: (fingerprint: string) => void;
}

export function PolicyRulesView({
  policy,
  suppressions,
  onChangePolicy,
  onRestoreSuppression,
}: PolicyRulesViewProps) {
  const [search, setSearch] = useState('');
  const [category, setCategory] = useState<'all' | FindingCategory>('all');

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

  const enabledCount = BUILTIN_RULES.length - policy.disabledRuleIds.length;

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
            className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-md transition-colors whitespace-nowrap shrink-0"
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
              Active rule coverage: <span className="font-mono font-medium text-slate-800 tabular-nums">{enabledCount} / {BUILTIN_RULES.length}</span> local rules enabled.
            </p>
          </div>
        </div>
      </section>

      {/* Rule Catalog Table */}
      <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 px-6 py-4 border-b border-slate-200">
          <div className="relative sm:w-72">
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
            className="inline-flex items-center p-0.5 bg-slate-100 border border-slate-200 rounded-md"
            role="group"
            aria-label="Filter rules by category"
          >
            {(
              [
                ['all', 'All Rules'],
                ['security', 'Security (10)'],
                ['disruption', 'Disruption (8)'],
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

        <div className="overflow-x-auto">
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

      {/* Local Suppressions Ledger */}
      <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-200">
          <h2 className="text-sm font-semibold text-slate-900">
            Local Finding Suppressions ({suppressions.length})
          </h2>
          <p className="mt-0.5 text-xs text-slate-600">
            Findings acknowledged locally by fingerprint. Restoring immediately re-enables them across baseline and rollout scans.
          </p>
        </div>

        {suppressions.length === 0 ? (
          <div className="px-6 py-8 text-center text-xs text-slate-500">
            No findings are currently suppressed.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-200 bg-slate-50/80 font-medium text-slate-600">
                  <th className="py-2.5 pl-6 pr-3">Rule</th>
                  <th className="py-2.5 px-3">File</th>
                  <th className="py-2.5 px-3">Rationale</th>
                  <th className="py-2.5 pl-3 pr-6 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {suppressions.map((sup) => (
                  <tr key={sup.fingerprint}>
                    <td className="py-3 pl-6 pr-3 font-mono font-medium text-slate-800 whitespace-nowrap">
                      {sup.ruleId}
                    </td>
                    <td className="py-3 px-3 font-mono text-slate-600">{sup.filePath}</td>
                    <td className="py-3 px-3 text-slate-700">{sup.reason}</td>
                    <td className="py-3 pl-3 pr-6 text-right">
                      <button
                        type="button"
                        onClick={() => onRestoreSuppression(sup.fingerprint)}
                        className="text-xs font-medium text-[#1D4ED8] hover:text-[#1E40AF] whitespace-nowrap"
                      >
                        Restore
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
