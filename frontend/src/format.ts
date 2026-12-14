import type {
  Finding,
  FindingCategory,
  FileGroup,
  ResultsTab,
  ScanSnapshot,
  Severity,
  SeveritySection,
} from "./types";

const NUMBER_FMT = new Intl.NumberFormat("ko-KR");
const DATE_SHORT_FMT = new Intl.DateTimeFormat("ko-KR", {
  dateStyle: "short",
});
const RECEIPT_TIME_FMT = new Intl.DateTimeFormat("ko-KR", {
  dateStyle: "medium",
  timeStyle: "short",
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

const SEVERITY_SECTION_ORDER: readonly Severity[] = [
  "critical",
  "high",
  "medium",
  "info",
];

const SEVERITY_SECTION_HINTS: Record<Severity, string> = {
  critical: "즉시 조치",
  high: "우선 확인",
  medium: "직접 검토",
  info: "참고 메모",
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

export function severityStatusDotVariant(
  severity: Severity,
): "error" | "warning" | "neutral" {
  switch (severity) {
    case "critical":
      return "error";
    case "high":
      return "warning";
    case "medium":
    case "info":
      return "neutral";
  }
}

export function statusDotVariant(
  group: Pick<FileGroup, "removed" | "maxSeverity">,
): "success" | "error" | "warning" | "neutral" {
  if (group.removed) return "success";
  return severityStatusDotVariant(group.maxSeverity);
}

export function severityBadgeVariant(
  severity: Severity,
): "red" | "orange" | "yellow" | "neutral" {
  switch (severity) {
    case "critical":
      return "red";
    case "high":
      return "orange";
    case "medium":
      return "yellow";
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

export function isResolvedFinding(f: Finding): boolean {
  return f.removed;
}

export function isDocumentCategory(cat: FindingCategory): boolean {
  return cat === "password_document" || cat === "manual_review_memo";
}

export function isConfigCategory(cat: FindingCategory): boolean {
  return (
    cat === "secret_pattern" ||
    cat === "credential_file" ||
    cat === "remote_db_tool" ||
    cat === "private_key_cert" ||
    cat === "shell_history"
  );
}

export function computeTabCounts(
  findings: readonly Finding[],
): Record<ResultsTab, number> {
  const unresolvedFiles = new Set<string>();
  const docFiles = new Set<string>();
  const configFiles = new Set<string>();
  const encryptedFiles = new Set<string>();

  for (const f of findings) {
    if (isResolvedFinding(f)) {
      continue;
    }
    if (f.category !== "manual_review_memo") {
      unresolvedFiles.add(f.path);
    }
    if (isDocumentCategory(f.category)) {
      docFiles.add(f.path);
    }
    if (isConfigCategory(f.category)) {
      configFiles.add(f.path);
    }
    if (f.category === "encrypted_file") {
      encryptedFiles.add(f.path);
    }
  }

  return {
    unresolved: unresolvedFiles.size,
    documents: docFiles.size,
    configs: configFiles.size,
    encrypted: encryptedFiles.size,
  };
}

function isAiCliOnlyGroup(group: FileGroup): boolean {
  return (
    group.items.length > 0 &&
    group.items.every((item) => item.rule_id === "secret.ai_cli_session_token")
  );
}

export function groupFindings(
  findings: readonly Finding[],
  tab: ResultsTab,
  query: string,
): FileGroup[] {
  const q = query.trim().toLowerCase();
  const map = new Map<string, FileGroup>();

  for (const f of findings) {
    if (isResolvedFinding(f)) {
      continue;
    }
    if (tab === "unresolved" && f.category === "manual_review_memo") {
      continue;
    }
    if (tab === "documents" && !isDocumentCategory(f.category)) {
      continue;
    }
    if (tab === "configs" && !isConfigCategory(f.category)) {
      continue;
    }
    if (tab === "encrypted" && f.category !== "encrypted_file") {
      continue;
    }

    if (q) {
      const displayName = formatDisplayFileName(f.path, f.file_name);
      const alias =
        displayName === "Windows 스티커 메모"
          ? " 스티커노트 sticky notes onenote notes.sdk"
          : "";
      const hay = `${f.path} ${f.file_name} ${displayName}${alias} ${f.rule_name} ${f.location} ${f.paired_id ?? ""}`.toLowerCase();
      if (!hay.includes(q)) {
        continue;
      }
    }

    const pairedId = f.paired_id?.trim() || null;
    const reuseGroup = f.reuse_group?.trim() || null;
    const existing = map.get(f.path);
    if (!existing) {
      map.set(f.path, {
        path: f.path,
        fileName: f.file_name,
        sizeBytes: f.size_bytes,
        modifiedEpoch: f.modified_epoch,
        removed: f.removed,
        maxSeverity: f.severity,
        firstId: f.id,
        hasPairedId: pairedId !== null,
        pairedIds: pairedId ? [pairedId] : [],
        reuseGroups: reuseGroup ? [reuseGroup] : [],
        items: [f],
      });
    } else {
      if (severityRank(f.severity) > severityRank(existing.maxSeverity)) {
        existing.maxSeverity = f.severity;
      }
      if (pairedId) {
        existing.hasPairedId = true;
        if (!existing.pairedIds.includes(pairedId)) {
          existing.pairedIds.push(pairedId);
        }
      }
      if (reuseGroup && !existing.reuseGroups.includes(reuseGroup)) {
        existing.reuseGroups.push(reuseGroup);
      }
      existing.removed = existing.removed && f.removed;
      existing.items.push(f);
    }
  }

  const groups = Array.from(map.values());
  for (const g of groups) {
    if (g.items.length > 1) {
      g.items.sort((a, b) => {
        const sevDiff = severityRank(b.severity) - severityRank(a.severity);
        if (sevDiff !== 0) return sevDiff;
        return Number(Boolean(b.paired_id)) - Number(Boolean(a.paired_id));
      });
    }
    if (g.items[0]) {
      g.firstId = g.items[0].id;
    }
  }
  groups.sort((a, b) => {
    const sevDiff = severityRank(b.maxSeverity) - severityRank(a.maxSeverity);
    if (sevDiff !== 0) return sevDiff;
    const pairedDiff = Number(b.hasPairedId) - Number(a.hasPairedId);
    if (pairedDiff !== 0) return pairedDiff;
    const docDiff =
      Number(isDocumentPriorityGroup(b)) - Number(isDocumentPriorityGroup(a));
    if (docDiff !== 0) return docDiff;
    const aiDiff = Number(isAiCliOnlyGroup(a)) - Number(isAiCliOnlyGroup(b));
    if (aiDiff !== 0) return aiDiff;
    const countDiff = b.items.length - a.items.length;
    if (countDiff !== 0) return countDiff;
    const modDiff = (b.modifiedEpoch ?? 0) - (a.modifiedEpoch ?? 0);
    if (modDiff !== 0) return modDiff;
    return a.fileName.localeCompare(b.fileName, "ko-KR");
  });
  return groups;
}

export function groupBySeveritySection(
  groups: readonly FileGroup[],
): SeveritySection[] {
  const buckets: Record<Severity, FileGroup[]> = {
    critical: [],
    high: [],
    medium: [],
    info: [],
  };

  for (const group of groups) {
    buckets[group.maxSeverity].push(group);
  }

  const sections: SeveritySection[] = [];
  for (const severity of SEVERITY_SECTION_ORDER) {
    const items = buckets[severity];
    if (items.length === 0) continue;
    sections.push({
      severity,
      label: SEVERITY_LABELS[severity],
      hint: SEVERITY_SECTION_HINTS[severity],
      groups: items,
    });
  }
  return sections;
}

export function isAppNoteDatabasePath(path: string, fileName: string): boolean {
  const lowerPath = path.replace(/\\/g, "/").toLowerCase();
  const lowerName = fileName.toLowerCase();
  const isDbLike =
    lowerName.endsWith(".db") ||
    lowerName.endsWith(".db-wal") ||
    lowerName.endsWith(".sqlite") ||
    lowerName.endsWith(".sqlite-wal") ||
    lowerName.endsWith(".sqlite3") ||
    lowerName.endsWith(".sqlite3-wal");
  return (
    lowerPath.includes("microsoft.microsoftstickynotes_") ||
    lowerName.startsWith("plum.sqlite") ||
    lowerName.startsWith("notes.sdk") ||
    lowerName === "stickynotes.snt" ||
    (isDbLike &&
      (lowerPath.includes("microsoft.office.onenote_") ||
        lowerPath.includes("/microsoft/onenote/") ||
        lowerPath.includes("/microsoft/stickynotes/") ||
        lowerPath.includes("/microsoft/sticky notes/"))) ||
    lowerPath.includes("group.com.apple.notes") ||
    lowerName.startsWith("notestore.sqlite") ||
    (lowerPath.includes("microsoft.windowsnotepad_") && lowerPath.includes("/tabstate/"))
  );
}

export function formatDisplayFileName(path: string, fileName: string): string {
  const lowerPath = path.replace(/\\/g, "/").toLowerCase();
  const lowerName = fileName.toLowerCase();
  const isDbLike =
    lowerName.endsWith(".db") ||
    lowerName.endsWith(".db-wal") ||
    lowerName.endsWith(".sqlite") ||
    lowerName.endsWith(".sqlite-wal") ||
    lowerName.endsWith(".sqlite3") ||
    lowerName.endsWith(".sqlite3-wal");
  if (
    lowerPath.includes("microsoft.microsoftstickynotes_") ||
    lowerName.startsWith("plum.sqlite") ||
    lowerName.startsWith("notes.sdk") ||
    lowerName === "stickynotes.snt" ||
    (isDbLike &&
      (lowerPath.includes("microsoft.office.onenote_") ||
        lowerPath.includes("/microsoft/onenote/") ||
        lowerPath.includes("/microsoft/stickynotes/") ||
        lowerPath.includes("/microsoft/sticky notes/")))
  ) {
    return "Windows 스티커 메모";
  }
  if (
    lowerPath.includes("group.com.apple.notes") ||
    lowerName.startsWith("notestore.sqlite")
  ) {
    return "Apple 메모";
  }
  if (
    lowerPath.includes("microsoft.windowsnotepad_") &&
    lowerPath.includes("/tabstate/")
  ) {
    return "Windows 메모장 임시탭";
  }
  return fileName;
}

export function compactParentPath(fullPath: string): string {
  const sep = fullPath.includes("\\") ? "\\" : "/";
  const idx = fullPath.lastIndexOf(sep);
  if (idx <= 0) return fullPath;
  const parent = fullPath.slice(0, idx);
  const parts = parent.split(/[/\\]/).filter(Boolean);
  if (parts.length <= 3) return parent;
  return `${parts[0]}${sep}…${sep}${parts.slice(-2).join(sep)}`;
}

export function summarizeGroupReason(group: FileGroup): string {
  const firstRule = group.items[0]?.rule_name || "";
  const distinctRules = new Set(group.items.map((item) => item.rule_name)).size;
  if (distinctRules <= 1) {
    return firstRule;
  }
  return `${firstRule} 외 ${formatCount(distinctRules - 1)}건`;
}

export function parseLineNumber(location: string): number | null {
  const match = location.match(/(\d+)행/);
  if (!match) return null;
  const num = Number.parseInt(match[1], 10);
  return Number.isFinite(num) && num >= 1 ? num : null;
}

function formatDisplayRoot(root: string): string {
  const mntDrive = root.match(/^\/mnt\/([a-zA-Z])\/?$/);
  if (mntDrive) {
    return `${mntDrive[1].toUpperCase()}:\\`;
  }
  if (/^\/home\/[^/]+\/?$/.test(root)) {
    return "WSL 홈";
  }
  return root;
}

export function formatTargetRootsSummary(roots: readonly string[]): string {
  if (roots.length === 0) return "";
  const formatted = roots.map(formatDisplayRoot);
  if (formatted.length <= 3) return formatted.join(", ");
  return `${formatted.slice(0, 3).join(", ")} 외 ${formatCount(formatted.length - 3)}개`;
}

export interface ReuseSibling {
  path: string;
  fileName: string;
  displayName: string;
  parentPath: string;
  sharedCount: number;
}

export function getActiveReuseSiblings(
  allFindings: readonly Finding[],
  targetPath: string,
  targetGroups: readonly string[],
): ReuseSibling[] {
  if (targetGroups.length === 0) return [];
  const targetSet = new Set(targetGroups);
  const byPath = new Map<
    string,
    { fileName: string; displayName: string; parentPath: string; shared: Set<string> }
  >();

  for (const f of allFindings) {
    if (isResolvedFinding(f) || f.path === targetPath) continue;
    const rg = f.reuse_group?.trim();
    if (!rg || !targetSet.has(rg)) continue;
    let entry = byPath.get(f.path);
    if (!entry) {
      entry = {
        fileName: f.file_name,
        displayName: formatDisplayFileName(f.path, f.file_name),
        parentPath: compactParentPath(f.path),
        shared: new Set<string>(),
      };
      byPath.set(f.path, entry);
    }
    entry.shared.add(rg);
  }

  return Array.from(byPath.entries())
    .map(([path, info]) => ({
      path,
      fileName: info.fileName,
      displayName: info.displayName,
      parentPath: info.parentPath,
      sharedCount: info.shared.size,
    }))
    .sort((a, b) => a.displayName.localeCompare(b.displayName, "ko-KR"));
}

export function countCleanedFiles(findings: readonly Finding[]): number {
  const byPath = new Map<string, boolean>();
  for (const f of findings) {
    const prev = byPath.get(f.path);
    const resolved = isResolvedFinding(f);
    byPath.set(f.path, prev === undefined ? resolved : prev && resolved);
  }
  let cleaned = 0;
  for (const allRemoved of byPath.values()) {
    if (allRemoved) cleaned += 1;
  }
  return cleaned;
}

export function buildZeroSecretReceipt(params: {
  scopeLabel: string;
  snapshot: ScanSnapshot;
  binarySha256?: string;
}): string {
  const { scopeLabel, snapshot, binarySha256 } = params;
  const counts = computeTabCounts(snapshot.findings);
  const cleanedFiles = countCleanedFiles(snapshot.findings);

  const unresolvedCritFiles = new Set<string>();
  const unresolvedHighFiles = new Set<string>();
  for (const f of snapshot.findings) {
    if (isResolvedFinding(f) || f.category === "manual_review_memo") continue;
    if (f.severity === "critical") unresolvedCritFiles.add(f.path);
    else if (f.severity === "high") unresolvedHighFiles.add(f.path);
  }

  const lines = [
    "[로컬 보안 점검 요약]",
    `점검 일시: ${RECEIPT_TIME_FMT.format(new Date())}`,
    `점검 범위: ${scopeLabel}`,
    `검사 파일: ${formatCount(snapshot.scanned_files)}개 (${(snapshot.elapsed_ms / 1000).toFixed(2)}초)`,
    `점검 상태: ${
      counts.unresolved === 0
        ? `전체 조치 완료${cleanedFiles > 0 ? ` (${formatCount(cleanedFiles)}개 파일 정리 확인)` : " (위험 파일 0개)"}`
        : `미조치 ${formatCount(counts.unresolved)}개 (긴급 ${formatCount(unresolvedCritFiles.size)} · 주의 ${formatCount(unresolvedHighFiles.size)} · 암호화 ${formatCount(counts.encrypted)} / 정리됨 ${formatCount(cleanedFiles)}개)`
    }`,
  ];
  if (binarySha256 && binarySha256 !== "unavailable") {
    lines.push(`검증 바이너리(SHA-256 앞 16자리): ${binarySha256.slice(0, 16)}`);
  }
  lines.push("* 파일 경로·파일명·계정 정보는 포함되지 않았습니다.");
  return lines.join("\n");
}
