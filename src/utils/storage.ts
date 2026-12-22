import { DEFAULT_POLICY } from '../engine/rules';
import {
  DEFAULT_SCOPE_CHARTER,
  SAMPLE_WEAK_HEADERS,
  type ChecklistStateMap,
  type ScopeCharter,
} from '../engine/selfAssessment';
import type { AuditPolicy, HistoryRecord, SuppressionEntry } from '../engine/types';

const KEYS = {
  policy: 'comply_os_policy_v1',
  suppressions: 'comply_os_suppressions_v1',
  history: 'comply_os_history_v1',
  charter: 'comply_os_self_charter_v1',
  headers: 'comply_os_self_headers_v1',
  checklist: 'comply_os_self_checklist_v1',
} as const;

const LEGACY_KEYS: Record<keyof typeof KEYS, string> = {
  policy: 'localgate_policy_v1',
  suppressions: 'localgate_suppressions_v1',
  history: 'localgate_history_v1',
  charter: 'localgate_self_charter_v1',
  headers: 'localgate_self_headers_v1',
  checklist: 'localgate_self_checklist_v1',
};

function getItemWithLegacyFallback(name: keyof typeof KEYS): string | null {
  const current = localStorage.getItem(KEYS[name]);
  if (current !== null) return current;
  return localStorage.getItem(LEGACY_KEYS[name]);
}

export function loadPolicy(): AuditPolicy {
  try {
    const raw = getItemWithLegacyFallback('policy');
    if (!raw) return DEFAULT_POLICY;
    const parsed = JSON.parse(raw) as Partial<AuditPolicy>;
    return {
      ...DEFAULT_POLICY,
      ...parsed,
      disabledRuleIds: Array.isArray(parsed.disabledRuleIds) ? parsed.disabledRuleIds : [],
      customRules: Array.isArray(parsed.customRules) ? parsed.customRules : [],
    };
  } catch {
    return DEFAULT_POLICY;
  }
}

export function savePolicy(policy: AuditPolicy): void {
  try {
    localStorage.setItem(KEYS.policy, JSON.stringify(policy));
  } catch {
    // Ignore storage quota errors gracefully
  }
}

export function loadSuppressions(): SuppressionEntry[] {
  try {
    const raw = getItemWithLegacyFallback('suppressions');
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

export function saveSuppressions(suppressions: SuppressionEntry[]): void {
  try {
    localStorage.setItem(KEYS.suppressions, JSON.stringify(suppressions));
  } catch {
    // Ignore storage quota errors gracefully
  }
}

export function loadHistory(): HistoryRecord[] {
  try {
    const raw = getItemWithLegacyFallback('history');
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

export function saveHistory(history: HistoryRecord[]): void {
  try {
    // Cap stored history to 25 recent records without raw file bodies if oversized
    const trimmed = history.slice(0, 25).map((item) => ({
      ...item,
      report: item.report
        ? {
            ...item.report,
            files: item.report.files.slice(0, 40),
          }
        : undefined,
    }));
    localStorage.setItem(KEYS.history, JSON.stringify(trimmed));
  } catch {
    try {
      const compact = history.slice(0, 15).map((item) => ({
        ...item,
        report: undefined,
        rollout: undefined,
      }));
      localStorage.setItem(KEYS.history, JSON.stringify(compact));
    } catch {
      // Ignore if completely full
    }
  }
}

export function loadScopeCharter(): ScopeCharter {
  try {
    const raw = getItemWithLegacyFallback('charter');
    if (!raw) return DEFAULT_SCOPE_CHARTER;
    const parsed = JSON.parse(raw) as Partial<ScopeCharter>;
    return {
      ...DEFAULT_SCOPE_CHARTER,
      ...parsed,
    };
  } catch {
    return DEFAULT_SCOPE_CHARTER;
  }
}

export function saveScopeCharter(charter: ScopeCharter): void {
  try {
    localStorage.setItem(KEYS.charter, JSON.stringify(charter));
  } catch {
    // Ignore quota errors
  }
}

export function loadSavedHeaders(): string {
  try {
    const raw = getItemWithLegacyFallback('headers');
    return raw !== null ? raw : SAMPLE_WEAK_HEADERS;
  } catch {
    return SAMPLE_WEAK_HEADERS;
  }
}

export function saveSavedHeaders(headers: string): void {
  try {
    localStorage.setItem(KEYS.headers, headers);
  } catch {
    // Ignore quota errors
  }
}

export function loadChecklistState(): ChecklistStateMap {
  try {
    const raw = getItemWithLegacyFallback('checklist');
    if (!raw) return {};
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === 'object' ? (parsed as ChecklistStateMap) : {};
  } catch {
    return {};
  }
}

export function saveChecklistState(state: ChecklistStateMap): void {
  try {
    localStorage.setItem(KEYS.checklist, JSON.stringify(state));
  } catch {
    // Ignore quota errors
  }
}

export function estimateLocalStorageBytes(): number {
  let total = 0;
  try {
    const allKeys = [...Object.values(KEYS), 'comply_os_briefing_notes_v1'];
    for (const key of allKeys) {
      const val = localStorage.getItem(key);
      if (val) total += val.length * 2;
    }
  } catch {
    return 0;
  }
  return total;
}

export function exportAllLocalDataJson(): string {
  const dump: Record<string, unknown> = {
    tool: 'Comply OS',
    exportedAt: new Date().toISOString(),
    data: {},
  };
  const dataMap = dump.data as Record<string, unknown>;
  try {
    const allKeys = [...Object.values(KEYS), 'comply_os_briefing_notes_v1'];
    for (const key of allKeys) {
      const raw = localStorage.getItem(key);
      if (raw === null) continue;
      try {
        dataMap[key] = JSON.parse(raw);
      } catch {
        dataMap[key] = raw;
      }
    }
  } catch {
    // Ignore storage read restrictions
  }
  return JSON.stringify(dump, null, 2);
}

export function clearAllLocalData(): void {
  try {
    const allKeys = [
      ...Object.values(KEYS),
      ...Object.values(LEGACY_KEYS),
      'comply_os_briefing_notes_v1',
    ];
    for (const key of allKeys) {
      localStorage.removeItem(key);
    }
  } catch {
    // Ignore storage removal errors
  }
}
