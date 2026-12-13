import type { Finding, FindingCategory, FileGroup, ResultsTab, Severity } from "./types";

const NUMBER_FMT = new Intl.NumberFormat("ko-KR");
const DATE_SHORT_FMT = new Intl.DateTimeFormat("ko-KR", {
  dateStyle: "short",
});

export const CATEGORY_LABELS: Record<FindingCategory, string> = {
  secret_pattern: "API·인증키",
  credential_file: "자격증명",
  remote_db_tool: "원격·DB 툴",
  private_key_cert: "개인키",
  encrypted_file: "암호화 파일",
  password_document: "문서·메모",
  shell_history: "셸 기록",
  manual_review_memo: "일반 메모",
};

export const SEVERITY_LABELS: Record<Severity, string> = {
  critical: "긴급",
  high: "주의",
  medium: "점검",
  info: "확인",
};

const DOC_EXTS = new Set([
  "txt",
  "md",
  "xlsx",
  "xls",
  "docx",
  "doc",
  "pptx",
  "ppt",
  "hwp",
  "hwpx",
  "pdf",
  "csv",
  "tsv",
  "rtf",
  "odt",
  "ods",
]);

export function formatCount(value: number): string {
  return NUMBER_FMT.format(value);
}

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${NUMBER_FMT.format(bytes)} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

export function formatDateShort(epoch: number | null): string {
  if (!epoch) return "";
  return DATE_SHORT_FMT.format(new Date(epoch * 1000));
}

export function severityRank(severity: Severity): number {
  switch (severity) {
    case "critical":
      return 4;
    case "high":
      return 3;
    case "medium":
      return 2;
    case "info":
      return 1;
  }
}

export function statusDotVariant(
  group: Pick<FileGroup, "removed" | "acknowledged" | "maxSeverity">,
): "success" | "error" | "warning" | "neutral" {
  if (group.removed || group.acknowledged) return "success";
  switch (group.maxSeverity) {
    case "critical":
      return "error";
    case "high":
    case "medium":
      return "warning";
    case "info":
      return "neutral";
  }
}

export function isDocumentPriorityGroup(group: FileGroup): boolean {
  if (
    group.items.some(
      (i) =>
        i.category === "password_document" ||
        i.category === "encrypted_file" ||
        i.category === "manual_review_memo",
    )
  ) {
    return true;
  }
  const dotIdx = group.fileName.lastIndexOf(".");
  if (dotIdx === -1) return false;
  return DOC_EXTS.has(group.fileName.slice(dotIdx + 1).toLowerCase());
}

export function isResolvedFinding(
  f: Finding,
  acknowledgedPaths: ReadonlySet<string>,
): boolean {
  return f.removed || acknowledgedPaths.has(f.path);
}

export function isDocumentCategory(cat: FindingCategory): boolean {
  return cat === "password_document" || cat === "manual_review_memo";
}

export function computeTabCounts(
  findings: readonly Finding[],
  acknowledgedPaths: ReadonlySet<string>,
): Record<ResultsTab, number> {
  const unresolvedFiles = new Set<string>();
  const docFiles = new Set<string>();
  const encryptedFiles = new Set<string>();
  const resolvedFiles = new Set<string>();

  for (const f of findings) {
    const resolved = isResolvedFinding(f, acknowledgedPaths);
    if (resolved) {
      resolvedFiles.add(f.path);
      continue;
    }
    if (f.category !== "manual_review_memo") {
      unresolvedFiles.add(f.path);
    }
    if (isDocumentCategory(f.category)) {
      docFiles.add(f.path);
    }
    if (f.category === "encrypted_file") {
      encryptedFiles.add(f.path);
    }
  }

  return {
    unresolved: unresolvedFiles.size,
    documents: docFiles.size,
    encrypted: encryptedFiles.size,
    resolved: resolvedFiles.size,
  };
}

export function groupFindings(
  findings: readonly Finding[],
  tab: ResultsTab,
  query: string,
  acknowledgedPaths: ReadonlySet<string>,
): FileGroup[] {
  const q = query.trim().toLowerCase();
  const map = new Map<string, FileGroup>();

  for (const f of findings) {
    const resolved = isResolvedFinding(f, acknowledgedPaths);
    if (tab === "unresolved" && (resolved || f.category === "manual_review_memo")) {
      continue;
    }
    if (tab === "documents" && (resolved || !isDocumentCategory(f.category))) {
      continue;
    }
    if (tab === "encrypted" && (resolved || f.category !== "encrypted_file")) {
      continue;
    }
    if (tab === "resolved" && !resolved) {
      continue;
    }

    if (q) {
      const hay = `${f.path} ${f.file_name} ${f.rule_name} ${f.location}`.toLowerCase();
      if (!hay.includes(q)) {
        continue;
      }
    }

    const existing = map.get(f.path);
    if (!existing) {
      map.set(f.path, {
        path: f.path,
        fileName: f.file_name,
        sizeBytes: f.size_bytes,
        modifiedEpoch: f.modified_epoch,
        removed: f.removed,
        acknowledged: acknowledgedPaths.has(f.path),
        maxSeverity: f.severity,
        firstId: f.id,
        items: [f],
      });
    } else {
      if (severityRank(f.severity) > severityRank(existing.maxSeverity)) {
        existing.maxSeverity = f.severity;
      }
      existing.removed = existing.removed && f.removed;
      existing.items.push(f);
    }
  }

  return Array.from(map.values());
}
