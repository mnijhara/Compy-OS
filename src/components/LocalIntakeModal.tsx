import React, { useEffect, useRef, useState } from 'react';
import { FolderOpen, Upload, Code2, X, Lock, Layers } from 'lucide-react';
import type { AuditReport, LocalFile, SkippedFileInfo } from '../engine/types';
import { SAMPLE_WORKSPACES } from '../data/samples';
import {
  pickLocalDirectory,
  readFileListLocally,
  supportsDirectoryPicker,
} from '../utils/localFileReader';

interface LocalIntakeModalProps {
  open: boolean;
  title?: string;
  subtitle?: string;
  onClose: () => void;
  onFilesReady: (payload: {
    projectName: string;
    sourceType: AuditReport['sourceType'];
    files: LocalFile[];
    skippedCount?: number;
    skippedFiles?: SkippedFileInfo[];
  }) => void;
}

type IntakeTab = 'folder' | 'paste' | 'samples';

export function LocalIntakeModal({
  open,
  title = 'Run Local Codebase Audit',
  subtitle = 'Files are read directly into browser memory on your machine. Nothing is uploaded.',
  onClose,
  onFilesReady,
}: LocalIntakeModalProps) {
  const [tab, setTab] = useState<IntakeTab>('folder');
  const [pasteProjectName, setPasteProjectName] = useState('Local Snippet Audit');
  const [pasteFilePath, setPasteFilePath] = useState('src/api/checkoutService.ts');
  const [pasteCode, setPasteCode] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [isReading, setIsReading] = useState(false);
  const [isDragging, setIsDragging] = useState(false);

  const fileInputRef = useRef<HTMLInputElement>(null);
  const folderInputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (!open) return;
    function handleKeyDown(e: KeyboardEvent) {
      if (e.key === 'Escape') {
        onClose();
      }
    }
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [open, onClose]);

  if (!open) return null;

  async function handleDirectoryPicker() {
    setError(null);
    setIsReading(true);
    try {
      const result = await pickLocalDirectory();
      if (result.files.length === 0) {
        setError('No readable source or configuration files were found in that directory.');
        setIsReading(false);
        return;
      }
      onFilesReady({
        projectName: result.projectName,
        sourceType: 'folder',
        files: result.files,
        skippedCount: result.skippedCount,
        skippedFiles: result.skippedFiles,
      });
      onClose();
    } catch (err) {
      if ((err as Error)?.name !== 'AbortError') {
        setError(
          err instanceof Error
            ? err.message
            : 'Unable to open folder. Try choosing files directly instead.'
        );
      }
    } finally {
      setIsReading(false);
    }
  }

  async function handleFileSelection(fileList: FileList | null, sourceType: 'folder' | 'files') {
    if (!fileList || fileList.length === 0) return;
    setError(null);
    setIsReading(true);
    try {
      const result = await readFileListLocally(fileList);
      if (result.files.length === 0) {
        setError('No scannable text or config files found in selection.');
        setIsReading(false);
        return;
      }
      onFilesReady({
        projectName: result.projectName,
        sourceType,
        files: result.files,
        skippedCount: result.skippedCount,
        skippedFiles: result.skippedFiles,
      });
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to read selected local files.');
    } finally {
      setIsReading(false);
    }
  }

  function handlePasteSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    const trimmedPath = pasteFilePath.trim();
    const trimmedCode = pasteCode.trim();
    if (!trimmedPath) {
      setError('Enter a file path with extension (for example, src/api/auth.ts or deploy/app.yaml).');
      return;
    }
    if (!trimmedCode) {
      setError('Paste source code, Kubernetes YAML, Dockerfile, or SQL migration content to audit.');
      return;
    }
    onFilesReady({
      projectName: pasteProjectName.trim() || trimmedPath,
      sourceType: 'paste',
      files: [{ path: trimmedPath, content: pasteCode }],
    });
    setPasteCode('');
    onClose();
  }

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/45 p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="intake-modal-title"
      onClick={(e) => {
        if (e.target === e.currentTarget) {
          onClose();
        }
      }}
    >
      <div className="w-full max-w-2xl bg-white border border-slate-200 rounded-lg shadow-xl overflow-hidden max-h-[90vh] flex flex-col">
        <div className="flex items-start justify-between gap-4 px-6 py-4 border-b border-slate-200">
          <div>
            <h2
              id="intake-modal-title"
              className="text-base font-semibold text-slate-900"
            >
              {title}
            </h2>
            <p className="mt-1 text-xs text-slate-600">{subtitle}</p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close audit intake dialog"
            className="p-1.5 text-slate-500 hover:text-slate-900 hover:bg-slate-100 rounded-md transition-colors"
          >
            <X className="h-4 w-4" aria-hidden="true" />
          </button>
        </div>

        <div className="px-4 sm:px-6 pt-4 border-b border-slate-200 bg-slate-50/70 overflow-x-auto">
          <div className="flex items-center gap-1 min-w-max" role="tablist" aria-label="Audit source method">
            <button
              type="button"
              role="tab"
              aria-selected={tab === 'folder'}
              onClick={() => {
                setTab('folder');
                setError(null);
              }}
              className={`inline-flex items-center gap-2 px-3.5 py-2 text-xs font-medium border-b-2 transition-colors whitespace-nowrap shrink-0 ${
                tab === 'folder'
                  ? 'border-[#1D4ED8] text-[#1D4ED8]'
                  : 'border-transparent text-slate-600 hover:text-slate-900'
              }`}
            >
              <FolderOpen className="h-3.5 w-3.5" aria-hidden="true" />
              Local Folder & Files
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={tab === 'paste'}
              onClick={() => {
                setTab('paste');
                setError(null);
              }}
              className={`inline-flex items-center gap-2 px-3.5 py-2 text-xs font-medium border-b-2 transition-colors whitespace-nowrap shrink-0 ${
                tab === 'paste'
                  ? 'border-[#1D4ED8] text-[#1D4ED8]'
                  : 'border-transparent text-slate-600 hover:text-slate-900'
              }`}
            >
              <Code2 className="h-3.5 w-3.5" aria-hidden="true" />
              Paste Code / Config
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={tab === 'samples'}
              onClick={() => {
                setTab('samples');
                setError(null);
              }}
              className={`inline-flex items-center gap-2 px-3.5 py-2 text-xs font-medium border-b-2 transition-colors whitespace-nowrap shrink-0 ${
                tab === 'samples'
                  ? 'border-[#1D4ED8] text-[#1D4ED8]'
                  : 'border-transparent text-slate-600 hover:text-slate-900'
              }`}
            >
              <Layers className="h-3.5 w-3.5" aria-hidden="true" />
              Sample Repositories
            </button>
          </div>
        </div>

        <div className="p-6 overflow-y-auto">
          {error && (
            <div
              role="alert"
              className="mb-4 px-3.5 py-2.5 text-xs text-[#DC2626] bg-red-50 border border-red-200 rounded-md"
            >
              {error}
            </div>
          )}

          {tab === 'folder' && (
            <div className="space-y-4">
              <div
                onDragOver={(e) => {
                  e.preventDefault();
                  setIsDragging(true);
                }}
                onDragLeave={() => setIsDragging(false)}
                onDrop={(e) => {
                  e.preventDefault();
                  setIsDragging(false);
                  void handleFileSelection(e.dataTransfer.files, 'files');
                }}
                className={`p-6 border border-dashed rounded-lg text-center transition-colors ${
                  isDragging
                    ? 'border-[#1D4ED8] bg-blue-50/50'
                    : 'border-slate-300 bg-slate-50/50'
                }`}
              >
                <Upload className="h-6 w-6 mx-auto text-slate-500" aria-hidden="true" />
                <p className="mt-2 text-sm font-medium text-slate-900">
                  Select a local project directory or drop files here
                </p>
                <p className="mt-1 text-xs text-slate-600">
                  Scans TypeScript, JavaScript, Python, Go, Java, Kotlin, Ruby, PHP, SQL, YAML, Terraform, Dockerfile, and package.json. Automatically skips node_modules, .git, and binaries.
                </p>

                <div className="mt-4 flex flex-wrap items-center justify-center gap-3">
                  {supportsDirectoryPicker() ? (
                    <button
                      type="button"
                      disabled={isReading}
                      onClick={() => void handleDirectoryPicker()}
                      className="px-4 py-2 text-xs font-medium text-white bg-[#1D4ED8] hover:bg-[#1E40AF] rounded-md transition-colors whitespace-nowrap shrink-0 disabled:opacity-50"
                    >
                      {isReading ? 'Reading Local Folder...' : 'Select Local Folder'}
                    </button>
                  ) : (
                    <button
                      type="button"
                      disabled={isReading}
                      onClick={() => folderInputRef.current?.click()}
                      className="px-4 py-2 text-xs font-medium text-white bg-[#1D4ED8] hover:bg-[#1E40AF] rounded-md transition-colors whitespace-nowrap shrink-0 disabled:opacity-50"
                    >
                      {isReading ? 'Reading Local Folder...' : 'Select Local Folder'}
                    </button>
                  )}

                  <button
                    type="button"
                    disabled={isReading}
                    onClick={() => fileInputRef.current?.click()}
                    className="px-4 py-2 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-md transition-colors whitespace-nowrap shrink-0"
                  >
                    Select Individual Files
                  </button>
                </div>

                <input
                  ref={fileInputRef}
                  type="file"
                  multiple
                  className="hidden"
                  onChange={(e) => void handleFileSelection(e.target.files, 'files')}
                />
                <input
                  ref={folderInputRef}
                  type="file"
                  multiple
                  webkitdirectory=""
                  className="hidden"
                  onChange={(e) => void handleFileSelection(e.target.files, 'folder')}
                />
              </div>

              <div className="flex items-center gap-2 text-xs text-slate-600">
                <Lock className="h-3.5 w-3.5 text-slate-500 shrink-0" aria-hidden="true" />
                <span>
                  Read-only local access. Source contents remain strictly in your local browser memory.
                </span>
              </div>
            </div>
          )}

          {tab === 'paste' && (
            <form onSubmit={handlePasteSubmit} className="space-y-4">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div>
                  <label
                    htmlFor="paste-project-name"
                    className="block text-xs font-medium text-slate-700 mb-1"
                  >
                    Audit Name
                  </label>
                  <input
                    id="paste-project-name"
                    type="text"
                    value={pasteProjectName}
                    onChange={(e) => setPasteProjectName(e.target.value)}
                    placeholder="e.g. Checkout API Patch"
                    className="w-full px-3 py-2 text-sm text-slate-900 bg-white border border-slate-300 rounded-md focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]/25 focus:border-[#1D4ED8]"
                  />
                </div>
                <div>
                  <label
                    htmlFor="paste-file-path"
                    className="block text-xs font-medium text-slate-700 mb-1"
                  >
                    File Path (used for rule matching)
                  </label>
                  <input
                    id="paste-file-path"
                    type="text"
                    value={pasteFilePath}
                    onChange={(e) => setPasteFilePath(e.target.value)}
                    placeholder="src/api/checkout.ts"
                    className="w-full px-3 py-2 text-sm font-mono text-slate-900 bg-white border border-slate-300 rounded-md focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]/25 focus:border-[#1D4ED8]"
                  />
                </div>
              </div>

              <div>
                <label
                  htmlFor="paste-code-content"
                  className="block text-xs font-medium text-slate-700 mb-1"
                >
                  Source Code or Configuration Content
                </label>
                <textarea
                  id="paste-code-content"
                  rows={8}
                  value={pasteCode}
                  onChange={(e) => setPasteCode(e.target.value)}
                  placeholder="Paste TypeScript, Dockerfile, Kubernetes YAML, Terraform, or SQL migration code..."
                  className="w-full px-3 py-2 text-xs font-mono text-slate-900 bg-slate-50 border border-slate-300 rounded-md focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]/25 focus:border-[#1D4ED8]"
                />
              </div>

              <div className="flex items-center justify-end gap-3 pt-1">
                <button
                  type="button"
                  onClick={onClose}
                  className="px-4 py-2 text-xs font-medium text-slate-700 hover:text-slate-900 rounded-md"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="px-4 py-2 text-xs font-medium text-white bg-[#1D4ED8] hover:bg-[#1E40AF] rounded-md transition-colors whitespace-nowrap shrink-0"
                >
                  Run Local Scan
                </button>
              </div>
            </form>
          )}

          {tab === 'samples' && (
            <div className="space-y-3">
              <p className="text-xs text-slate-600">
                Load an offline built-in repository snapshot to inspect real security and service-disruption detections locally.
              </p>
              {SAMPLE_WORKSPACES.map((sample) => (
                <div
                  key={sample.id}
                  className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 p-4 border border-slate-200 rounded-md hover:border-slate-300 transition-colors"
                >
                  <div className="min-w-0">
                    <h3 className="text-sm font-semibold text-slate-900">{sample.name}</h3>
                    <p className="mt-0.5 text-xs text-slate-600">{sample.description}</p>
                    <p className="mt-1 text-xs font-mono text-slate-500 tabular-nums">
                      {sample.files.length} files · Local preset
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={() => {
                      onFilesReady({
                        projectName: sample.name,
                        sourceType: 'sample',
                        files: sample.files,
                      });
                      onClose();
                    }}
                    className="px-3.5 py-2 text-xs font-medium text-white bg-[#1D4ED8] hover:bg-[#1E40AF] rounded-md transition-colors whitespace-nowrap shrink-0"
                  >
                    Scan Repository
                  </button>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
