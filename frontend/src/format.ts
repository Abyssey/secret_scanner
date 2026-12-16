import type {
  FileGroup,
  FileIconKind,
  Finding,
  FindingCategory,
  ResultsTab,
  ScanSnapshot,
  Severity,
  SeverityFilter,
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
  personal_info: "개인정보·명부",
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
  critical: "우선 조치",
  high: "추가 확인",
  medium: "직접 검토",
  info: "참고 메모",
};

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

function collectFileMaxSeverity(
  findings: readonly Finding[],
): Map<string, Severity> {
  const fileMaxSeverity = new Map<string, Severity>();
  for (const f of findings) {
    if (isResolvedFinding(f) || f.category === "manual_review_memo") {
      continue;
    }
    const prev = fileMaxSeverity.get(f.path);
    if (!prev || severityRank(f.severity) > severityRank(prev)) {
      fileMaxSeverity.set(f.path, f.severity);
    }
  }
  return fileMaxSeverity;
}

export function computeTabCounts(
  findings: readonly Finding[],
): Record<ResultsTab, number> {
  const docFiles = new Set<string>();
  const piiFiles = new Set<string>();
  const configFiles = new Set<string>();
  const encryptedFiles = new Set<string>();
  const fileMaxSeverity = collectFileMaxSeverity(findings);

  for (const f of findings) {
    if (isResolvedFinding(f)) {
      continue;
    }
    if (isDocumentCategory(f.category)) {
      docFiles.add(f.path);
    }
    if (f.category === "personal_info") {
      piiFiles.add(f.path);
    }
    if (isConfigCategory(f.category)) {
      configFiles.add(f.path);
    }
    if (f.category === "encrypted_file") {
      encryptedFiles.add(f.path);
    }
  }

  return {
    unresolved: fileMaxSeverity.size,
    documents: docFiles.size,
    pii: piiFiles.size,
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
  const activeFilesMap = new Map<string, string>();

  for (const f of findings) {
    if (isResolvedFinding(f)) {
      continue;
    }
    if (!activeFilesMap.has(f.path)) {
      activeFilesMap.set(f.path, f.file_name);
    }
  }

  const displayTitleMap = buildDisambiguatedTitles(
    Array.from(activeFilesMap, ([path, fileName]) => ({ path, fileName })),
  );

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
    if (tab === "pii" && f.category !== "personal_info") {
      continue;
    }
    if (tab === "configs" && !isConfigCategory(f.category)) {
      continue;
    }
    if (tab === "encrypted" && f.category !== "encrypted_file") {
      continue;
    }

    const disambiguatedTitle =
      displayTitleMap.get(f.path) ?? formatDisplayFileName(f.path, f.file_name);

    if (q) {
      const displayName = formatDisplayFileName(f.path, f.file_name);
      const noteAlias =
        displayName === "Windows 스티커 메모"
          ? " 스티커노트 sticky notes onenote notes.sdk"
          : "";
      const piiAlias =
        f.category === "personal_info"
          ? " 개인정보 주민번호 주민등록번호 외국인등록번호 명부 비상연락망 인사 급여 이력서 계좌 카드 여권 운전면허 건강보험 pii"
          : "";
      const hay = `${f.path} ${f.file_name} ${displayName} ${disambiguatedTitle}${noteAlias}${piiAlias} ${f.rule_name} ${f.location} ${f.paired_id ?? ""}`.toLowerCase();
      if (!hay.includes(q)) {
        continue;
      }
    }

    const pairedId = f.paired_id?.trim() || null;
    const isPii = f.category === "personal_info";
    const existing = map.get(f.path);
    if (!existing) {
      map.set(f.path, {
        path: f.path,
        fileName: f.file_name,
        displayTitle: disambiguatedTitle,
        sizeBytes: f.size_bytes,
        modifiedEpoch: f.modified_epoch,
        removed: f.removed,
        maxSeverity: f.severity,
        firstId: f.id,
        hasPairedId: pairedId !== null,
        pairedIds: pairedId ? [pairedId] : [],
        hasPersonalInfo: isPii,
        isEncryptedOnly: false,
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
      if (isPii) {
        existing.hasPersonalInfo = true;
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
    g.isEncryptedOnly =
      g.items.length > 0 &&
      g.items.every((item) => item.category === "encrypted_file");
  }

  groups.sort((a, b) => {
    const sevDiff = severityRank(b.maxSeverity) - severityRank(a.maxSeverity);
    if (sevDiff !== 0) return sevDiff;

    const encDiff = Number(a.isEncryptedOnly) - Number(b.isEncryptedOnly);
    if (encDiff !== 0) return encDiff;

    const pairedDiff = Number(b.hasPairedId) - Number(a.hasPairedId);
    if (pairedDiff !== 0) return pairedDiff;

    const piiDiff = Number(b.hasPersonalInfo) - Number(a.hasPersonalInfo);
    if (piiDiff !== 0) return piiDiff;

    const aiDiff = Number(isAiCliOnlyGroup(a)) - Number(isAiCliOnlyGroup(b));
    if (aiDiff !== 0) return aiDiff;

    const itemCountDiff = b.items.length - a.items.length;
    if (itemCountDiff !== 0) return itemCountDiff;

    const nameDiff = a.fileName
      .toLowerCase()
      .localeCompare(b.fileName.toLowerCase(), "ko-KR", { numeric: true });
    if (nameDiff !== 0) return nameDiff;

    const titleDiff = a.displayTitle
      .toLowerCase()
      .localeCompare(b.displayTitle.toLowerCase(), "ko-KR", { numeric: true });
    if (titleDiff !== 0) return titleDiff;

    const parentDiff = rawParentPath(a.path)
      .toLowerCase()
      .localeCompare(rawParentPath(b.path).toLowerCase(), "ko-KR", {
        numeric: true,
      });
    if (parentDiff !== 0) return parentDiff;

    return a.path.localeCompare(b.path, "ko-KR", { numeric: true });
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

export function computeSeverityFilterCounts(
  groups: readonly FileGroup[],
): Record<SeverityFilter, number> {
  let critical = 0;
  let warning = 0;
  for (const group of groups) {
    if (group.maxSeverity === "critical") {
      critical += 1;
    } else {
      warning += 1;
    }
  }
  return {
    all: groups.length,
    critical,
    warning,
  };
}

export function filterGroupsBySeverity(
  groups: readonly FileGroup[],
  filter: SeverityFilter,
): FileGroup[] {
  if (filter === "all") {
    return groups.slice();
  }
  if (filter === "critical") {
    return groups.filter((g) => g.maxSeverity === "critical");
  }
  return groups.filter((g) => g.maxSeverity !== "critical");
}

export function resolveFileIconKind(group: FileGroup): FileIconKind {
  if (isAppNoteDatabasePath(group.path, group.fileName)) {
    return "sticky_note";
  }
  if (group.isEncryptedOnly) {
    return "lock";
  }
  if (group.items.some((i) => i.category === "private_key_cert")) {
    return "key";
  }
  const lower = group.fileName.toLowerCase();
  const dot = lower.lastIndexOf(".");
  const ext = dot >= 0 ? lower.slice(dot + 1) : "";
  if (ext === "xlsx" || ext === "xls" || ext === "csv" || ext === "tsv") {
    return "table";
  }
  if (ext === "zip" || ext === "7z" || ext === "rar" || ext === "tar" || ext === "gz") {
    return "archive";
  }
  if (ext === "log") {
    return "log";
  }
  if (
    lower.startsWith(".env") ||
    [
      "env",
      "yaml",
      "yml",
      "json",
      "toml",
      "xml",
      "ini",
      "conf",
      "cfg",
      "properties",
      "sh",
      "py",
      "ts",
      "tsx",
      "js",
      "jsx",
      "rs",
      "go",
      "sql",
    ].includes(ext) ||
    group.items.some(
      (i) => i.category === "credential_file" || i.category === "remote_db_tool",
    )
  ) {
    return "code";
  }
  return "document";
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

const GENERIC_FILENAMES = new Set([
  "config",
  "config.json",
  "config.yaml",
  "config.yml",
  "config.toml",
  "credentials",
  "credentials.json",
  "auth.json",
  "settings.json",
  "secrets.json",
  "secrets.yaml",
  "secrets.yml",
  "secret.json",
  "application.properties",
  "application.yml",
  "application.yaml",
  "id_rsa",
  "id_ed25519",
  "id_ecdsa",
  "docker-compose.yml",
  "docker-compose.yaml",
]);

const MONOREPO_CONTAINERS = new Set([
  "apps",
  "app",
  "services",
  "service",
  "packages",
  "pkg",
  "libs",
  "modules",
  "workspaces",
  "projects",
  "clients",
  "servers",
  "functions",
  "workers",
  "crates",
  "cmd",
]);

const GENERIC_SUBDIRS = new Set([
  "web",
  "api",
  "server",
  "client",
  "frontend",
  "backend",
  "app",
  "src",
  "config",
  "configs",
  "conf",
  "env",
  "envs",
  "secrets",
  "keys",
  "certs",
  "core",
  "shared",
  "common",
  "ui",
  "db",
  "admin",
  "worker",
  "mobile",
  "bot",
  "docs",
  "scripts",
  "deploy",
  "infra",
  "docker",
  "k8s",
  "helm",
  "terraform",
]);

const USER_ROOT_DIRS = new Set([
  "users",
  "home",
  "desktop",
  "documents",
  "downloads",
  "onedrive",
  "바탕 화면",
  "문서",
  "다운로드",
]);

function extractParentSegments(fullPath: string): string[] {
  const parts = fullPath.replace(/\\/g, "/").split("/").filter(Boolean);
  if (parts.length <= 1) return [];
  parts.pop();
  while (parts.length > 0) {
    const headLower = parts[0].toLowerCase();
    if (
      parts[0] === "?" ||
      headLower === "unc" ||
      headLower === "wsl.localhost" ||
      headLower === "wsl$"
    ) {
      parts.shift();
      continue;
    }
    if (parts.length > 1 && /^[a-z]:$/i.test(parts[0])) {
      parts.shift();
      continue;
    }
    break;
  }
  return parts;
}

function rawParentPath(fullPath: string): string {
  const idx = Math.max(fullPath.lastIndexOf("/"), fullPath.lastIndexOf("\\"));
  return idx > 0 ? fullPath.slice(0, idx) : "";
}

export function buildDisambiguatedTitles(
  entries: readonly { path: string; fileName: string }[],
): Map<string, string> {
  const unique = new Map<string, string>();
  for (const entry of entries) {
    if (!unique.has(entry.path)) {
      unique.set(entry.path, entry.fileName);
    }
  }

  const nameCounts = new Map<string, number>();
  for (const [path, fileName] of unique) {
    if (isAppNoteDatabasePath(path, fileName)) continue;
    const key = fileName.toLowerCase();
    nameCounts.set(key, (nameCounts.get(key) ?? 0) + 1);
  }

  const states: Array<{
    path: string;
    fileName: string;
    segs: string[];
    depth: number;
    title: string;
  }> = [];
  const result = new Map<string, string>();

  for (const [path, fileName] of unique) {
    if (isAppNoteDatabasePath(path, fileName)) {
      result.set(path, formatDisplayFileName(path, fileName));
      continue;
    }
    const lowerName = fileName.toLowerCase();
    const needsContext =
      fileName.startsWith(".") ||
      GENERIC_FILENAMES.has(lowerName) ||
      (nameCounts.get(lowerName) ?? 0) >= 2;
    const segs = extractParentSegments(path);

    let depth = 0;
    let title = fileName;
    if (needsContext && segs.length > 0) {
      depth = 1;
      if (segs.length >= 2) {
        const last = segs[segs.length - 1].toLowerCase();
        const prev = segs[segs.length - 2].toLowerCase();
        if (
          MONOREPO_CONTAINERS.has(prev) ||
          (GENERIC_SUBDIRS.has(last) && !USER_ROOT_DIRS.has(prev))
        ) {
          depth = 2;
        }
      }
      title = `${segs.slice(-depth).join("/")}/${fileName}`;
    }

    states.push({ path, fileName, segs, depth, title });
  }

  for (let pass = 0; pass < 3; pass += 1) {
    const buckets = new Map<string, number[]>();
    for (let i = 0; i < states.length; i += 1) {
      const key = states[i].title.toLowerCase();
      let indices = buckets.get(key);
      if (!indices) {
        indices = [];
        buckets.set(key, indices);
      }
      indices.push(i);
    }

    let changed = false;
    for (const indices of buckets.values()) {
      if (indices.length < 2) continue;
      for (const idx of indices) {
        const st = states[idx];
        const maxDepth = Math.min(4, st.segs.length);
        if (st.depth < maxDepth) {
          st.depth += 1;
          st.title = `${st.segs.slice(-st.depth).join("/")}/${st.fileName}`;
          changed = true;
        }
      }
    }
    if (!changed) break;
  }

  for (const st of states) {
    result.set(st.path, st.title);
  }
  return result;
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
  version?: string;
}): string {
  const { scopeLabel, snapshot, binarySha256, version } = params;
  const counts = computeTabCounts(snapshot.findings);
  const cleanedFiles = countCleanedFiles(snapshot.findings);

  const unresolvedCritFiles = new Set<string>();
  const unresolvedHighFiles = new Set<string>();
  for (const f of snapshot.findings) {
    if (isResolvedFinding(f) || f.category === "manual_review_memo") continue;
    if (f.severity === "critical") unresolvedCritFiles.add(f.path);
    else if (f.severity === "high") unresolvedHighFiles.add(f.path);
  }

  const header = version
    ? `[Secret Scanner v${version} 점검 요약]`
    : "[Secret Scanner 점검 요약]";

  const lines = [
    header,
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
  lines.push("* 파일 경로·파일명·계정·개인정보는 포함되지 않았습니다.");
  return lines.join("\n");
}

export interface HighlightedSnippetParts {
  prefix: string;
  highlight: string;
  suffix: string;
}

export function splitMaskedSecretSnippet(
  snippet: string,
): HighlightedSnippetParts | null {
  if (!snippet || snippet.includes("\n")) {
    return null;
  }
  const match = /([^\s=:"'`,;()[\]{}]*\*{4,}[^\s"'`,;()[\]{}]*)/.exec(snippet);
  if (!match || match.index === undefined) {
    return null;
  }
  const highlight = match[1];
  return {
    prefix: snippet.slice(0, match.index),
    highlight,
    suffix: snippet.slice(match.index + highlight.length),
  };
}
