import React from 'react';
import { FolderOpen, Trash2, History } from 'lucide-react';
import type { HistoryRecord } from '../engine/types';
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
            <button
              type="button"
              onClick={onClearAll}
              className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-md transition-colors whitespace-nowrap shrink-0"
            >
              <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
              Clear Local History
            </button>
          )}
        </div>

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
        ) : (
          <div className="overflow-x-auto">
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
                {history.map((item) => (
                  <tr key={item.id} className="hover:bg-slate-50/80">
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
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
