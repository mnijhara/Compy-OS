import React, { useMemo, useState } from 'react';
import { ChevronDown, ChevronUp, Download, FolderOpen, History, Search, Trash2 } from 'lucide-react';
import { sha256Hex } from '../engine/enterprise';
import { RULE_PACK_VERSION } from '../engine/rules';
import {
  exportAuditMarkdown,
  exportHistoryCsv,
  exportRolloutJson,
  exportRolloutMarkdown,
} from '../engine/export';
import type { GateVerdict, HistoryRecord } from '../engine/types';
import { triggerLocalDownload } from '../utils/localFileReader';
import { VerdictText } from './SeverityLabel';

interface AuditHistoryViewProps {
  history: HistoryRecord[];
  onOpenRecord: (record: HistoryRecord) => void;
  onDeleteRecord: (id: string) => void;
  onClearAll: () => void;
  onStartNewAudit: () => void;
}

export function AuditHistoryView({
  history,
  onOpenRecord,
  onDeleteRecord,
  onClearAll,
  onStartNewAudit,
}: AuditHistoryViewProps) {
  const [searchQuery, setSearchQuery] = useState('');
  const [verdictFilter, setVerdictFilter] = useState<'all' | GateVerdict>('all');
  const [confirmClear, setConfirmClear] = useState(false);
  const [expandedRolloutId, setExpandedRolloutId] = useState<string | null>(null);

  const filteredHistory = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return history.filter((item) => {
      if (verdictFilter !== 'all' && item.verdict !== verdictFilter) return false;
      if (!q) return true;
      return (
        item.title.toLowerCase().includes(q) ||
        item.subtitle.toLowerCase().includes(q) ||
        item.kind.toLowerCase().includes(q)
      );
    });
  }, [history, searchQuery, verdictFilter]);

  async function handleExportEvidenceBundle() {
    const core = JSON.stringify(
      {
        schemaVersion: '1.13.0',
        tool: 'Comply OS Compliance Evidence Bundle',
        rulepackVersion: RULE_PACK_VERSION,
        exportedAt: new Date().toISOString(),
        records: history.map(({ report: _r, rollout: _d, ...meta }) => meta),
      },
      null,
      2
    );
    const digest = await sha256Hex(core);
    const bundle = JSON.stringify({ sha256: digest, payload: JSON.parse(core) }, null, 2);
    triggerLocalDownload('comply-os-evidence-bundle.json', bundle, 'application/json');
  }

  function handleExportJson() {
    const payload = JSON.stringify(
      {
        tool: 'Comply OS',
        exportedAt: new Date().toISOString(),
        records: history.map(({ report: _r, rollout: _d, ...meta }) => meta),
      },
      null,
      2
    );
    triggerLocalDownload('comply-os-history.json', payload, 'application/json');
  }

  function handleExportCsv() {
    triggerLocalDownload('comply-os-history.csv', exportHistoryCsv(filteredHistory), 'text/csv');
  }

  function handleExportRecordMarkdown(item: HistoryRecord) {
    const slug = item.title.toLowerCase().replace(/[^a-z0-9]+/g, '-').slice(0, 40) || 'audit';
    if (item.rollout) {
      triggerLocalDownload(`${slug}-rollout.md`, exportRolloutMarkdown(item.rollout), 'text/markdown');
    } else if (item.report) {
      triggerLocalDownload(`${slug}-audit.md`, exportAuditMarkdown(item.report), 'text/markdown');
    }
  }

  return (
    <div className="space-y-6">
      <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 px-6 py-5 border-b border-slate-200">
          <div>
            <h1 className="text-xl font-semibold text-slate-900">
              Local Audit History
            </h1>
            <p className="mt-1 text-xs text-slate-600">
              Chronological log of baseline audits and feature rollout gates stored strictly in your browser&apos;s local storage.
            </p>
          </div>
          {history.length > 0 && (
            <div className="flex flex-wrap items-center gap-2 shrink-0">
              <button
                type="button"
                onClick={handleExportCsv}
                className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-md transition-colors whitespace-nowrap shrink-0"
              >
                <Download className="h-3.5 w-3.5 text-[#0F766E]" aria-hidden="true" />
                Export CSV
              </button>
              <button
                type="button"
                onClick={handleExportJson}
                className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-md transition-colors whitespace-nowrap shrink-0"
              >
                <Download className="h-3.5 w-3.5 text-[#1D4ED8]" aria-hidden="true" />
                Export JSON
              </button>
              <button
                type="button"
                onClick={() => void handleExportEvidenceBundle()}
                className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-[#0F766E] bg-[#F0FDFA] border border-[#99F6E4] hover:bg-[#CCFBF1] rounded-md transition-colors whitespace-nowrap shrink-0"
              >
                <Download className="h-3.5 w-3.5" aria-hidden="true" />
                Evidence Bundle (SHA-256)
              </button>
              {confirmClear ? (
                <div className="inline-flex items-center gap-1.5">
                  <button
                    type="button"
                    onClick={() => {
                      onClearAll();
                      setConfirmClear(false);
                    }}
                    className="inline-flex items-center gap-1 px-3 py-2 text-xs font-medium text-white bg-[#DC2626] hover:bg-[#B91C1C] rounded-md transition-colors whitespace-nowrap shrink-0"
                  >
                    Confirm Clear
                  </button>
                  <button
                    type="button"
                    onClick={() => setConfirmClear(false)}
                    className="px-2.5 py-2 text-xs font-medium text-slate-600 hover:text-slate-900 whitespace-nowrap"
                  >
                    Cancel
                  </button>
                </div>
              ) : (
                <button
                  type="button"
                  onClick={() => setConfirmClear(true)}
                  className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-md transition-colors whitespace-nowrap shrink-0"
                >
                  <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                  Clear Local History
                </button>
              )}
            </div>
          )}
        </div>

        {/* Inline SVG Findings Trend Chart across dated reports */}
        {history.length >= 2 && (() => {
          const ordered = [...history].slice(0, 12).reverse();
          const maxVal = Math.max(
            1,
            ...ordered.map((r) => r.criticalCount + r.highCount + r.mediumCount + r.lowCount)
          );
          const w = 640;
          const h = 110;
          const pad = 16;
          const step = ordered.length > 1 ? (w - pad * 2) / (ordered.length - 1) : 0;
          const pt = (val: number, idx: number) =>
            `${(pad + idx * step).toFixed(1)},${(h - pad - (val / maxVal) * (h - pad * 2)).toFixed(1)}`;
          const totalPts = ordered
            .map((r, i) => pt(r.criticalCount + r.highCount + r.mediumCount + r.lowCount, i))
            .join(' ');
          const chPts = ordered
            .map((r, i) => pt(r.criticalCount + r.highCount, i))
            .join(' ');
          return (
            <div className="px-6 py-4 bg-white border-b border-slate-200">
              <div className="flex flex-wrap items-center justify-between gap-2 mb-2">
                <span className="text-xs font-semibold text-slate-800">
                  Findings Trend Over Time ({ordered.length} runs)
                </span>
                <div className="flex items-center gap-4 text-[11px] text-slate-500">
                  <span className="inline-flex items-center gap-1.5">
                    <span className="h-2 w-2 rounded-full bg-[#1D4ED8]" aria-hidden="true" />
                    Total Findings
                  </span>
                  <span className="inline-flex items-center gap-1.5">
                    <span className="h-2 w-2 rounded-full bg-[#DC2626]" aria-hidden="true" />
                    Critical + High
                  </span>
                </div>
              </div>
              <svg viewBox={`0 0 ${w} ${h}`} className="w-full h-24 overflow-visible" role="img" aria-label="Findings trend over time">
                <line x1={pad} y1={h - pad} x2={w - pad} y2={h - pad} stroke="#E2E8F0" strokeWidth="1" />
                <polyline fill="none" stroke="#1D4ED8" strokeWidth="2.5" strokeLinejoin="round" points={totalPts} />
                <polyline fill="none" stroke="#DC2626" strokeWidth="2" strokeDasharray="4 3" strokeLinejoin="round" points={chPts} />
                {ordered.map((r, i) => {
                  const total = r.criticalCount + r.highCount + r.mediumCount + r.lowCount;
                  const [cx, cy] = pt(total, i).split(',');
                  return <circle key={r.id} cx={cx} cy={cy} r="3.5" fill="#1D4ED8" />;
                })}
              </svg>
            </div>
          );
        })()}

        {history.length > 0 && (
          <div className="px-4 sm:px-6 py-3.5 bg-slate-50/70 border-b border-slate-200 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div className="relative w-full sm:w-72">
              <Search
                className="h-4 w-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
                aria-hidden="true"
              />
              <label htmlFor="history-search" className="sr-only">
                Search audit history
              </label>
              <input
                id="history-search"
                type="search"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Filter by repo, branch, or note..."
                className="w-full pl-9 pr-3 py-1.5 text-xs text-slate-900 bg-white border border-slate-200 rounded-md focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]/20 focus:border-[#1D4ED8]"
              />
            </div>

            <div
              className="flex flex-wrap items-center gap-0.5 p-0.5 bg-white border border-slate-200 rounded-md self-start sm:self-auto"
              role="group"
              aria-label="Filter history by verdict"
            >
              {(
                [
                  ['all', `All (${history.length})`],
                  ['block', 'Blocked'],
                  ['warn', 'Warnings'],
                  ['pass', 'Passed'],
                ] as const
              ).map(([val, label]) => (
                <button
                  key={val}
                  type="button"
                  onClick={() => setVerdictFilter(val)}
                  className={`px-2.5 py-1 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 ${
                    verdictFilter === val
                      ? 'bg-[#1D4ED8]/10 text-[#1D4ED8]'
                      : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  {label}
                </button>
              ))}
            </div>
          </div>
        )}

        {history.length === 0 ? (
          <div className="px-6 py-14 text-center">
            <History className="h-8 w-8 mx-auto text-slate-400" aria-hidden="true" />
            <h2 className="mt-3 text-base font-semibold text-slate-900">
              No local audit runs logged yet
            </h2>
            <p className="mt-1 text-xs text-slate-600 max-w-md mx-auto">
              Scan a local repository folder or log a feature rollout gate decision to maintain a local compliance trail.
            </p>
            <button
              type="button"
              onClick={onStartNewAudit}
              className="mt-4 inline-flex items-center gap-2 px-4 py-2 text-xs font-medium text-white bg-[#1D4ED8] hover:bg-[#1E40AF] rounded-md transition-colors whitespace-nowrap"
            >
              <FolderOpen className="h-3.5 w-3.5" aria-hidden="true" />
              Run First Local Audit
            </button>
          </div>
        ) : filteredHistory.length === 0 ? (
          <div className="px-6 py-10 text-center text-xs text-slate-600">
            No history records match your current filter.
          </div>
        ) : (
          <>
            {/* Mobile Card Layout */}
            <div className="md:hidden divide-y divide-slate-100 text-xs">
              {filteredHistory.map((item) => {
                const isExpanded = expandedRolloutId === item.id;
                return (
                  <div key={item.id} className="p-4 space-y-2.5">
                    <div className="flex items-start justify-between gap-2">
                      <div className="min-w-0">
                        <div className="text-[11px] font-medium text-slate-500">
                          {item.kind === 'baseline' ? 'Baseline Audit' : 'Rollout Gate'}
                        </div>
                        <div className="font-semibold text-slate-900 break-words">
                          {item.title}
                        </div>
                        <div className="mt-0.5 text-[11px] text-slate-500 break-words">
                          {item.subtitle}
                        </div>
                      </div>
                      <VerdictText verdict={item.verdict} />
                    </div>
                    <div className="flex flex-wrap items-center gap-x-4 gap-y-1 font-mono tabular-nums text-[11px] text-slate-600">
                      <span>
                        Critical:{' '}
                        <strong className={item.criticalCount > 0 ? 'text-[#DC2626]' : 'text-slate-800'}>
                          {item.criticalCount}
                        </strong>
                      </span>
                      <span>High: {item.highCount}</span>
                      <span>Files: {item.filesScanned}</span>
                    </div>
                    <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
                      <span className="font-mono text-[11px] text-slate-500">
                        {new Date(item.createdAt).toLocaleString()}
                      </span>
                      <div className="inline-flex items-center gap-3">
                        {item.report && (
                          <button
                            type="button"
                            onClick={() => onOpenRecord(item)}
                            className="font-medium text-[#1D4ED8] hover:text-[#1E40AF]"
                          >
                            Inspect
                          </button>
                        )}
                        {item.rollout && (
                          <button
                            type="button"
                            onClick={() =>
                              setExpandedRolloutId(isExpanded ? null : item.id)
                            }
                            className="inline-flex items-center gap-0.5 font-medium text-[#1D4ED8] hover:text-[#1E40AF]"
                          >
                            Details
                            {isExpanded ? (
                              <ChevronUp className="h-3 w-3" aria-hidden="true" />
                            ) : (
                              <ChevronDown className="h-3 w-3" aria-hidden="true" />
                            )}
                          </button>
                        )}
                        {(item.report || item.rollout) && (
                          <button
                            type="button"
                            onClick={() => handleExportRecordMarkdown(item)}
                            className="text-slate-600 hover:text-slate-900"
                          >
                            .md
                          </button>
                        )}
                        <button
                          type="button"
                          onClick={() => onDeleteRecord(item.id)}
                          aria-label={`Delete history record ${item.title}`}
                          className="text-slate-500 hover:text-[#DC2626] transition-colors"
                        >
                          Delete
                        </button>
                      </div>
                    </div>
                    {isExpanded && item.rollout && (
                      <div className="p-3 bg-slate-50 border border-slate-200 rounded-md space-y-2 text-[11px]">
                        <div className="font-mono text-slate-700 break-words">
                          {item.rollout.baselineName} → {item.rollout.candidateName}
                        </div>
                        <ul className="list-disc pl-4 space-y-0.5 text-slate-700">
                          {item.rollout.reasons.map((r, i) => (
                            <li key={i}>{r}</li>
                          ))}
                        </ul>
                        <button
                          type="button"
                          onClick={() =>
                            triggerLocalDownload(
                              'rollout-gate-verdict.json',
                              exportRolloutJson(item.rollout!),
                              'application/json'
                            )
                          }
                          className="inline-flex items-center gap-1 font-medium text-[#1D4ED8] hover:text-[#1E40AF]"
                        >
                          <Download className="h-3 w-3" aria-hidden="true" />
                          Export Rollout JSON
                        </button>
                      </div>
                    )}
                  </div>
                );
              })}
            </div>

            {/* Desktop Table Layout */}
            <div className="hidden md:block overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-slate-200 bg-slate-50/80 font-medium text-slate-600">
                    <th className="py-2.5 pl-6 pr-3 whitespace-nowrap">Type</th>
                    <th className="py-2.5 px-3">Target</th>
                    <th className="py-2.5 px-3 whitespace-nowrap">Outcome</th>
                    <th className="py-2.5 px-3 text-right whitespace-nowrap">Critical</th>
                    <th className="py-2.5 px-3 text-right whitespace-nowrap">High</th>
                    <th className="py-2.5 px-3 text-right whitespace-nowrap">Files</th>
                    <th className="py-2.5 px-3 whitespace-nowrap">Timestamp</th>
                    <th className="py-2.5 pl-3 pr-6 text-right whitespace-nowrap">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {filteredHistory.map((item) => {
                    const isExpanded = expandedRolloutId === item.id;
                    return (
                      <React.Fragment key={item.id}>
                        <tr className="hover:bg-slate-50/80">
                          <td className="py-3 pl-6 pr-3 whitespace-nowrap font-medium text-slate-700">
                            {item.kind === 'baseline' ? 'Baseline Audit' : 'Rollout Gate'}
                          </td>
                          <td className="py-3 px-3 min-w-[200px]">
                            <div className="font-medium text-slate-900">{item.title}</div>
                            <div className="mt-0.5 text-[11px] text-slate-500">
                              {item.subtitle}
                            </div>
                          </td>
                          <td className="py-3 px-3 whitespace-nowrap">
                            <VerdictText verdict={item.verdict} />
                          </td>
                          <td
                            className={`py-3 px-3 text-right font-mono tabular-nums ${
                              item.criticalCount > 0
                                ? 'text-[#DC2626] font-semibold'
                                : 'text-slate-600'
                            }`}
                          >
                            {item.criticalCount}
                          </td>
                          <td className="py-3 px-3 text-right font-mono tabular-nums text-slate-700">
                            {item.highCount}
                          </td>
                          <td className="py-3 px-3 text-right font-mono tabular-nums text-slate-600">
                            {item.filesScanned}
                          </td>
                          <td className="py-3 px-3 whitespace-nowrap font-mono tabular-nums text-slate-500">
                            {new Date(item.createdAt).toLocaleString()}
                          </td>
                          <td className="py-3 pl-3 pr-6 text-right whitespace-nowrap">
                            <div className="inline-flex items-center gap-3">
                              {item.report && (
                                <button
                                  type="button"
                                  onClick={() => onOpenRecord(item)}
                                  className="font-medium text-[#1D4ED8] hover:text-[#1E40AF]"
                                >
                                  Inspect
                                </button>
                              )}
                              {item.rollout && (
                                <button
                                  type="button"
                                  onClick={() =>
                                    setExpandedRolloutId(isExpanded ? null : item.id)
                                  }
                                  aria-expanded={isExpanded}
                                  className="inline-flex items-center gap-0.5 font-medium text-[#1D4ED8] hover:text-[#1E40AF]"
                                >
                                  Details
                                  {isExpanded ? (
                                    <ChevronUp className="h-3.5 w-3.5" aria-hidden="true" />
                                  ) : (
                                    <ChevronDown className="h-3.5 w-3.5" aria-hidden="true" />
                                  )}
                                </button>
                              )}
                              {(item.report || item.rollout) && (
                                <button
                                  type="button"
                                  onClick={() => handleExportRecordMarkdown(item)}
                                  aria-label={`Export markdown for ${item.title}`}
                                  className="text-slate-600 hover:text-slate-900"
                                >
                                  .md
                                </button>
                              )}
                              <button
                                type="button"
                                onClick={() => onDeleteRecord(item.id)}
                                aria-label={`Delete history record ${item.title}`}
                                className="text-slate-500 hover:text-[#DC2626] transition-colors"
                              >
                                Delete
                              </button>
                            </div>
                          </td>
                        </tr>
                        {isExpanded && item.rollout && (
                          <tr className="bg-slate-50/70">
                            <td colSpan={8} className="px-6 py-4 text-xs">
                              <div className="flex flex-col lg:flex-row lg:items-start justify-between gap-4">
                                <div className="space-y-1.5 min-w-0">
                                  <div className="font-mono text-[11px] font-medium text-slate-700">
                                    {item.rollout.baselineName} → {item.rollout.candidateName}
                                  </div>
                                  <div className="text-[11px] text-slate-600 tabular-nums">
                                    Introduced: <strong className="text-[#DC2626]">{item.rollout.introduced.length}</strong> · Resolved: <strong className="text-[#16A34A]">{item.rollout.resolved.length}</strong> · Carried over: <strong>{item.rollout.carriedOver.length}</strong> · Files changed/added/removed: {item.rollout.filesChanged}/{item.rollout.filesAdded}/{item.rollout.filesRemoved}
                                  </div>
                                  <ul className="list-disc pl-4 space-y-0.5 text-slate-700">
                                    {item.rollout.reasons.map((r, i) => (
                                      <li key={i}>{r}</li>
                                    ))}
                                  </ul>
                                </div>
                                <div className="flex flex-wrap items-center gap-2 shrink-0">
                                  <button
                                    type="button"
                                    onClick={() =>
                                      triggerLocalDownload(
                                        'rollout-gate-verdict.json',
                                        exportRolloutJson(item.rollout!),
                                        'application/json'
                                      )
                                    }
                                    className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-md whitespace-nowrap"
                                  >
                                    <Download className="h-3.5 w-3.5 text-[#1D4ED8]" aria-hidden="true" />
                                    Export JSON
                                  </button>
                                  <button
                                    type="button"
                                    onClick={() => handleExportRecordMarkdown(item)}
                                    className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-md whitespace-nowrap"
                                  >
                                    <Download className="h-3.5 w-3.5" aria-hidden="true" />
                                    Export .md
                                  </button>
                                </div>
                              </div>
                            </td>
                          </tr>
                        )}
                      </React.Fragment>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </>
        )}
      </section>
    </div>
  );
}
