import { shouldSkipFile } from '../engine/analyzer';
import type { LocalFile } from '../engine/types';

const MAX_FILE_SIZE_BYTES = 512 * 1024; // 512 KB per text source file
const MAX_TOTAL_FILES = 400;

interface DirectoryHandleLike {
  name: string;
  entries(): AsyncIterable<[string, FileSystemHandleLike]>;
}

interface FileSystemHandleLike {
  kind: 'file' | 'directory';
  name: string;
  getFile?: () => Promise<File>;
  entries?: () => AsyncIterable<[string, FileSystemHandleLike]>;
}

declare global {
  interface Window {
    showDirectoryPicker?: (options?: {
      mode?: 'read' | 'readwrite';
    }) => Promise<DirectoryHandleLike>;
  }
}

export function supportsDirectoryPicker(): boolean {
  return typeof window !== 'undefined' && typeof window.showDirectoryPicker === 'function';
}

export async function pickLocalDirectory(): Promise<{
  projectName: string;
  files: LocalFile[];
  skippedCount: number;
}> {
  if (!window.showDirectoryPicker) {
    throw new Error('Directory Picker API is not supported in this browser. Use file selection instead.');
  }

  const rootHandle = await window.showDirectoryPicker({ mode: 'read' });
  const files: LocalFile[] = [];
  let skippedCount = 0;

  async function walk(handle: DirectoryHandleLike, prefix: string): Promise<void> {
    for await (const [name, entry] of handle.entries()) {
      if (files.length >= MAX_TOTAL_FILES) {
        skippedCount++;
        continue;
      }
      const relativePath = prefix ? `${prefix}/${name}` : name;
      if (entry.kind === 'directory') {
        if (shouldSkipFile(`${relativePath}/`)) {
          skippedCount++;
          continue;
        }
        if (entry.entries) {
          await walk(entry as DirectoryHandleLike, relativePath);
        }
      } else if (entry.kind === 'file' && entry.getFile) {
        if (shouldSkipFile(relativePath)) {
          skippedCount++;
          continue;
        }
        const file = await entry.getFile();
        if (file.size > MAX_FILE_SIZE_BYTES) {
          skippedCount++;
          continue;
        }
        const content = await file.text();
        if (content.includes('\u0000')) {
          skippedCount++;
          continue;
        }
        files.push({ path: relativePath, content, sizeBytes: file.size });
      }
    }
  }

  await walk(rootHandle, '');
  return {
    projectName: rootHandle.name,
    files,
    skippedCount,
  };
}

export async function readFileListLocally(fileList: FileList | File[]): Promise<{
  projectName: string;
  files: LocalFile[];
  skippedCount: number;
}> {
  const arr = Array.from(fileList);
  const files: LocalFile[] = [];
  let skippedCount = 0;
  let inferredRoot = '';

  for (const file of arr) {
    if (files.length >= MAX_TOTAL_FILES) {
      skippedCount++;
      continue;
    }
    const rawPath = (file as File & { webkitRelativePath?: string }).webkitRelativePath || file.name;
    const segments = rawPath.split('/');
    if (!inferredRoot && segments.length > 1) {
      inferredRoot = segments[0];
    }
    const relativePath = segments.length > 1 ? segments.slice(1).join('/') : rawPath;
    if (shouldSkipFile(relativePath) || file.size > MAX_FILE_SIZE_BYTES) {
      skippedCount++;
      continue;
    }
    const content = await file.text();
    if (content.includes('\u0000')) {
      skippedCount++;
      continue;
    }
    files.push({ path: relativePath, content, sizeBytes: file.size });
  }

  return {
    projectName: inferredRoot || (arr.length === 1 ? arr[0].name : `Local Files (${files.length})`),
    files,
    skippedCount,
  };
}

export function triggerLocalDownload(filename: string, content: string, mimeType = 'text/plain') {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(url);
}
