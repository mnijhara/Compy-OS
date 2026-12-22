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

export interface RestoredLocalBundle {
  restoredKeyCount: number;
  policy?: AuditPolicy;
  suppressions?: SuppressionEntry[];
  history?: HistoryRecord[];
  charter?: ScopeCharter;
  headers?: string;
  checklist?: ChecklistStateMap;
}

export function importAllLocalDataJson(raw: string): RestoredLocalBundle {
  const parsed = JSON.parse(raw) as unknown;
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('Backup file must be a valid Comply OS JSON object.');
  }
  const obj = parsed as Record<string, unknown>;
  const data = obj.data;
  if (!data || typeof data !== 'object' || Array.isArray(data)) {
    throw new Error('Backup file is missing the "data" object.');
  }
  const dataMap = data as Record<string, unknown>;
  const result: RestoredLocalBundle = { restoredKeyCount: 0 };

  if (dataMap[KEYS.policy] && typeof dataMap[KEYS.policy] === 'object' && !Array.isArray(dataMap[KEYS.policy])) {
    const p = dataMap[KEYS.policy] as Partial<AuditPolicy>;
    result.policy = {
      ...DEFAULT_POLICY,
      ...p,
      disabledRuleIds: Array.isArray(p.disabledRuleIds) ? p.disabledRuleIds : [],
      customRules: Array.isArray(p.customRules) ? p.customRules : [],
    };
    savePolicy(result.policy);
    result.restoredKeyCount++;
  }
  if (Array.isArray(dataMap[KEYS.suppressions])) {
    result.suppressions = dataMap[KEYS.suppressions] as SuppressionEntry[];
    saveSuppressions(result.suppressions);
    result.restoredKeyCount++;
  }
  if (Array.isArray(dataMap[KEYS.history])) {
    result.history = dataMap[KEYS.history] as HistoryRecord[];
    saveHistory(result.history);
    result.restoredKeyCount++;
  }
  if (dataMap[KEYS.charter] && typeof dataMap[KEYS.charter] === 'object' && !Array.isArray(dataMap[KEYS.charter])) {
    result.charter = {
      ...DEFAULT_SCOPE_CHARTER,
      ...(dataMap[KEYS.charter] as Partial<ScopeCharter>),
    };
    saveScopeCharter(result.charter);
    result.restoredKeyCount++;
  }
  if (typeof dataMap[KEYS.headers] === 'string') {
    result.headers = dataMap[KEYS.headers] as string;
    saveSavedHeaders(result.headers);
    result.restoredKeyCount++;
  }
  if (dataMap[KEYS.checklist] && typeof dataMap[KEYS.checklist] === 'object' && !Array.isArray(dataMap[KEYS.checklist])) {
    result.checklist = dataMap[KEYS.checklist] as ChecklistStateMap;
    saveChecklistState(result.checklist);
    result.restoredKeyCount++;
  }
  if (typeof dataMap.comply_os_briefing_notes_v1 === 'string') {
    try {
      localStorage.setItem('comply_os_briefing_notes_v1', dataMap.comply_os_briefing_notes_v1);
      result.restoredKeyCount++;
    } catch {
      // Ignore storage errors
    }
  }
  if (result.restoredKeyCount === 0) {
    throw new Error('No recognized Comply OS backup keys were found in this file.');
  }
  return result;
}
