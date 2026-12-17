import {
  memo,
  startTransition,
  useCallback,
  useDeferredValue,
  useMemo,
  useRef,
  useState,
  type KeyboardEvent,
} from "react";
import {
  ArchiveBoxIcon,
  ClipboardDocumentCheckIcon,
  ClipboardDocumentIcon,
  CodeBracketIcon,
  CommandLineIcon,
  DocumentTextIcon,
  KeyIcon,
  LockClosedIcon,
  ShieldCheckIcon,
  TableCellsIcon,
} from "@heroicons/react/24/outline";
import { Badge } from "@astryxdesign/core/Badge";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Card } from "@astryxdesign/core/Card";
import { Center } from "@astryxdesign/core/Center";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Icon } from "@astryxdesign/core/Icon";
import { InputGroup, InputGroupText } from "@astryxdesign/core/InputGroup";
import { Kbd } from "@astryxdesign/core/Kbd";
import {
  HStack,
  Layout,
  LayoutContent,
  LayoutHeader,
  LayoutPanel,
  VStack,
} from "@astryxdesign/core/Layout";
import { List, ListItem } from "@astryxdesign/core/List";
import { ResizeHandle, useResizable } from "@astryxdesign/core/Resizable";
import { Tab, TabList } from "@astryxdesign/core/TabList";
import { StatusDot } from "@astryxdesign/core/StatusDot";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { Token } from "@astryxdesign/core/Token";
import { useHotkeys } from "@astryxdesign/core/hooks";
import {
  compactParentPath,
  computeSeverityFilterCounts,
  computeTabCounts,
  countCleanedFiles,
  formatCount,
  groupBySeveritySection,
  groupFindings,
  resolveFileIconKind,
  summarizeGroupReason,
} from "@/format";
import type {
  FileGroup,
  FileIconKind,
  ResultsTab,
  ScanPreset,
  ScanSnapshot,
  Severity,
  SeverityFilter,
} from "@/types";
import { FileDetailInspector } from "./FileDetailInspector";

const FILE_ICON_MAP: Record<FileIconKind, typeof DocumentTextIcon> = {
  sticky_note: ClipboardDocumentIcon,
  document: DocumentTextIcon,
  table: TableCellsIcon,
  archive: ArchiveBoxIcon,
  log: CommandLineIcon,
  code: CodeBracketIcon,
  key: KeyIcon,
  lock: LockClosedIcon,
};

const INITIAL_RENDER_BATCH = 48;
const RENDER_CHUNK_SIZE = 80;
const ABOVE_FOLD_ROW_COUNT = 14;
const SEVERITY_ORDER: readonly SeverityFilter[] = [
  "all",
  "critical",
  "warning",
];

interface PreparedFileRow {
  group: FileGroup;
  rowDescription: string;
  fileIcon: typeof DocumentTextIcon;
  badgeKind: "removed" | "paired" | "pii" | "count" | "none";
  badgeLabel: string;
}

interface PreparedSection {
  severity: Severity;
  label: string;
  hint: string;
  rows: PreparedFileRow[];
  pathSet: Set<string>;
}

const FileListRow = memo(function FileListRow({
  row,
  isSelected,
  isDeferred,
  onSelectPath,
}: {
  row: PreparedFileRow;
  isSelected: boolean;
  isDeferred: boolean;
  onSelectPath: (path: string) => void;
}) {
  const { group, rowDescription, fileIcon, badgeKind, badgeLabel } = row;
  const handleClick = useCallback(() => {
    onSelectPath(group.path);
  }, [onSelectPath, group.path]);

  const endContent =
    badgeKind === "removed" ? (
      <Token size="sm" color="green" label={badgeLabel} />
    ) : badgeKind === "paired" ? (
      <Token size="sm" color="red" label={badgeLabel} />
    ) : badgeKind === "pii" ? (
      <Token size="sm" color="purple" label={badgeLabel} />
    ) : badgeKind === "count" ? (
      <Badge variant="neutral" label={badgeLabel} />
    ) : undefined;

  return (
    <ListItem
      itemKey={group.path}
      isSelected={isSelected}
      align="center"
      data-list-deferred={isDeferred ? "true" : undefined}
      onClick={handleClick}
      startContent={
        <HStack
          data-scanner-role="file-icon-tile"
          hAlign="center"
          vAlign="center"
        >
          <Icon
            icon={fileIcon}
            size="sm"
            color={isSelected ? "inherit" : "secondary"}
          />
        </HStack>
      }
      label={
        <Text type="label" weight="semibold" maxLines={1}>
          {group.displayTitle}
        </Text>
      }
      description={
        <Text
          type="supporting"
          color={isSelected ? "primary" : "secondary"}
          maxLines={1}
        >
          {rowDescription}
        </Text>
      }
      endContent={endContent}
    />
  );
});

const SeveritySectionGroup = memo(function SeveritySectionGroup({
  section,
  isHidden,
  selectedPath,
  renderedLimit,
  onSelectPath,
  onLoadMore,
}: {
  section: PreparedSection;
  isHidden: boolean;
  selectedPath: string | null;
  renderedLimit: number;
  onSelectPath: (path: string) => void;
  onLoadMore: () => void;
}) {
  const bandDotVariant =
    section.severity === "critical"
      ? "error"
      : section.severity === "high" || section.severity === "medium"
        ? "warning"
        : "accent";
  const visibleRows =
    section.rows.length > renderedLimit
      ? section.rows.slice(0, renderedLimit)
      : section.rows;

  return (
    <VStack
      gap={2}
      data-section-hidden={isHidden ? "true" : "false"}
      aria-hidden={isHidden || undefined}
      inert={isHidden ? true : undefined}
    >
      <HStack hAlign="between" vAlign="center" paddingInline={1}>
        <HStack gap={1.5} vAlign="center">
          <StatusDot variant={bandDotVariant} label={section.label} />
          <Text type="label" weight="semibold" color="primary">
            {section.label}
          </Text>
          <Text type="supporting" color="secondary">
            {section.hint}
          </Text>
        </HStack>
        <Text type="supporting" color="secondary" hasTabularNumbers>
          {formatCount(section.rows.length)}
        </Text>
      </HStack>
      <Card padding={0} data-scanner-role="inset-group-card">
        <List edge="bleed" hasDividers={false} density="balanced">
          {visibleRows.map((row, idx) => (
            <FileListRow
              key={row.group.path}
              row={row}
              isSelected={selectedPath === row.group.path}
              isDeferred={idx >= ABOVE_FOLD_ROW_COUNT}
              onSelectPath={onSelectPath}
            />
          ))}
        </List>
      </Card>
      {section.rows.length > renderedLimit ? (
        <Center paddingBlock={1}>
          <Button
            variant="ghost"
            size="sm"
            label={`나머지 ${formatCount(section.rows.length - renderedLimit)}개 더 보기`}
            onClick={onLoadMore}
          />
        </Center>
      ) : null}
    </VStack>
  );
});

interface ResultsSectionProps {
  snapshot: ScanSnapshot;
  preset: ScanPreset;
  isWsl: boolean;
  os: string;
  tab: ResultsTab;
  onTabChange: (tab: ResultsTab) => void;
  query: string;
  onQueryChange: (q: string) => void;
  selectedPath: string | null;
  onSelectPath: (path: string) => void;
  tabCounts?: Record<ResultsTab, number>;
  cleanedFileCount?: number;
  isHotkeyDisabled?: boolean;
  onOpenFile: (findingId: string) => void;
  onReveal: (findingId: string) => void;
  onCopyPath: (path: string) => void;
  onCopyReceipt: (scopeLabel: string) => void;
  onChangeScope: () => void;
  onRescan: () => void;
}

export function ResultsSection({
  snapshot,
  preset,
  isWsl,
  os,
  tab,
  query,
  onQueryChange,
  selectedPath,
  onSelectPath,
  tabCounts: tabCountsProp,
  cleanedFileCount: cleanedFileCountProp,
  isHotkeyDisabled = false,
  onOpenFile,
  onReveal,
  onCopyPath,
  onCopyReceipt,
  onRescan,
}: ResultsSectionProps) {
  const searchRef = useRef<HTMLInputElement>(null);
  const listScrollRef = useRef<HTMLDivElement>(null);

  const [severityFilter, setSeverityFilter] = useState<SeverityFilter>("all");
  const [prevTab, setPrevTab] = useState<ResultsTab>(tab);
  if (prevTab !== tab) {
    setPrevTab(tab);
    setSeverityFilter("all");
  }

  const handleSeverityFilterChange = useCallback((next: SeverityFilter) => {
    setSeverityFilter(next);
    if (listScrollRef.current && listScrollRef.current.scrollTop > 0) {
      listScrollRef.current.scrollTo({ top: 0 });
    }
  }, []);

  const handleSeverityKeyDown = useCallback(
    (e: KeyboardEvent<HTMLElement>) => {
      const idx = SEVERITY_ORDER.indexOf(severityFilter);
      if (e.key === "ArrowRight") {
        handleSeverityFilterChange(
          SEVERITY_ORDER[(idx + 1) % SEVERITY_ORDER.length],
        );
      } else if (e.key === "ArrowLeft") {
        handleSeverityFilterChange(
          SEVERITY_ORDER[
            (idx - 1 + SEVERITY_ORDER.length) % SEVERITY_ORDER.length
          ],
        );
      } else if (e.key === "Home") {
        handleSeverityFilterChange("all");
      } else if (e.key === "End") {
        handleSeverityFilterChange("warning");
      }
    },
    [handleSeverityFilterChange, severityFilter],
  );

  const leftPane = useResizable({
    defaultSize: 392,
    minSize: 336,
    maxSize: 480,
    collapsible: false,
  });

  const showWslLabel = isWsl || os === "windows";
  const scopeLabel =
    preset === "full_audit"
      ? "전체 검사"
      : preset === "wsl_environment"
        ? showWslLabel
          ? "WSL 환경 검사"
          : "개발·접속 설정"
        : "특정 경로";

  const deferredQuery = useDeferredValue(query);
  const counts = useMemo(
    () => tabCountsProp ?? computeTabCounts(snapshot.findings),
    [tabCountsProp, snapshot.findings],
  );
  const cleanedFileCount = useMemo(
    () => cleanedFileCountProp ?? countCleanedFiles(snapshot.findings),
    [cleanedFileCountProp, snapshot.findings],
  );
  const { allSections, severityCounts, orderedByFilter, maxSectionRows } =
    useMemo(() => {
      const categoryGroups = groupFindings(
        snapshot.findings,
        tab,
        deferredQuery,
      );
      const countsBySeverity = computeSeverityFilterCounts(categoryGroups);
      const rawSections = groupBySeveritySection(categoryGroups);

      const preparedSections: PreparedSection[] = rawSections.map((section) => {
        const pathSet = new Set<string>();
        const rows: PreparedFileRow[] = section.groups.map((group) => {
          pathSet.add(group.path);
          const rowDescription =
            group.hasPairedId && !group.removed
              ? `ID: ${group.pairedIds[0]}${
                  group.pairedIds.length > 1
                    ? ` 외 ${formatCount(group.pairedIds.length - 1)}`
                    : ""
                } · ${compactParentPath(group.path)}`
              : `${compactParentPath(group.path)} · ${summarizeGroupReason(group)}`;
          const badgeKind: PreparedFileRow["badgeKind"] = group.removed
            ? "removed"
            : group.hasPairedId
              ? "paired"
              : group.hasPersonalInfo
                ? "pii"
                : group.items.length > 1
                  ? "count"
                  : "none";
          const badgeLabel =
            badgeKind === "removed"
              ? "정리됨"
              : badgeKind === "paired"
                ? "ID/PW"
                : badgeKind === "pii"
                  ? "개인정보"
                  : badgeKind === "count"
                    ? formatCount(group.items.length)
                    : "";
          return {
            group,
            rowDescription,
            fileIcon: FILE_ICON_MAP[resolveFileIconKind(group)],
            badgeKind,
            badgeLabel,
          };
        });
        return {
          severity: section.severity,
          label: section.label,
          hint: section.hint,
          rows,
          pathSet,
        };
      });

      const orderedAll = rawSections.flatMap((s) => s.groups);
      const orderedCritical = rawSections
        .filter((s) => s.severity === "critical")
        .flatMap((s) => s.groups);
      const orderedWarning = rawSections
        .filter((s) => s.severity !== "critical")
        .flatMap((s) => s.groups);
      const maxRows = preparedSections.reduce(
        (m, s) => Math.max(m, s.rows.length),
        0,
      );

      return {
        allSections: preparedSections,
        severityCounts: countsBySeverity,
        orderedByFilter: {
          all: orderedAll,
          critical: orderedCritical,
          warning: orderedWarning,
        } as Record<SeverityFilter, FileGroup[]>,
        maxSectionRows: maxRows,
      };
    }, [snapshot.findings, tab, deferredQuery]);

  const [renderedLimit, setRenderedLimit] = useState(INITIAL_RENDER_BATCH);
  const [prevSections, setPrevSections] = useState(allSections);
  if (prevSections !== allSections) {
    setPrevSections(allSections);
    setRenderedLimit(INITIAL_RENDER_BATCH);
  }

  const handleLoadMore = useCallback(() => {
    startTransition(() => {
      setRenderedLimit((prev) =>
        prev < maxSectionRows
          ? Math.min(prev + RENDER_CHUNK_SIZE, maxSectionRows)
          : prev,
      );
    });
  }, [maxSectionRows]);

  const handleListScroll = useCallback(() => {
    const el = listScrollRef.current;
    if (!el || renderedLimit >= maxSectionRows) {
      return;
    }
    if (el.scrollHeight - el.scrollTop - el.clientHeight < 600) {
      startTransition(() => {
        setRenderedLimit((prev) =>
          prev < maxSectionRows
            ? Math.min(prev + RENDER_CHUNK_SIZE, maxSectionRows)
            : prev,
        );
      });
    }
  }, [maxSectionRows, renderedLimit]);

  const orderedGroups = orderedByFilter[severityFilter];
  const activeGroup = useMemo(
    () =>
      orderedGroups.find((g) => g.path === selectedPath) ??
      orderedGroups[0] ??
      null,
    [orderedGroups, selectedPath],
  );
  const deferredActiveGroup = useDeferredValue(activeGroup);

  const renderSegmentCount = (
    count: number,
    tone: "neutral" | "error" | "warning",
  ) => (
    <HStack
      data-scanner-role="seg-count"
      data-tone={count > 0 ? tone : "muted"}
      data-empty={count === 0 ? "true" : "false"}
      hAlign="center"
      vAlign="center"
    >
      <Text type="supporting" hasTabularNumbers>
        {formatCount(count)}
      </Text>
    </HStack>
  );

  useHotkeys([
    {
      keys: "/",
      isDisabled: isHotkeyDisabled,
      onPress: () => searchRef.current?.focus(),
    },
    {
      keys: "mod+k",
      isDisabled: isHotkeyDisabled,
      onPress: () => searchRef.current?.focus(),
    },
    {
      keys: "escape",
      isDisabled: isHotkeyDisabled || !query,
      onPress: () => onQueryChange(""),
    },
    {
      keys: "ArrowDown",
      isDisabled: isHotkeyDisabled,
      onPress: () => {
        if (orderedGroups.length === 0) return;
        const curIdx = orderedGroups.findIndex((g) => g.path === activeGroup?.path);
        const nextIdx =
          curIdx >= 0 ? Math.min(curIdx + 1, orderedGroups.length - 1) : 0;
        setRenderedLimit((prev) => Math.max(prev, nextIdx + 24));
        onSelectPath(orderedGroups[nextIdx].path);
      },
    },
    {
      keys: "ArrowUp",
      isDisabled: isHotkeyDisabled,
      onPress: () => {
        if (orderedGroups.length === 0) return;
        const curIdx = orderedGroups.findIndex((g) => g.path === activeGroup?.path);
        const prevIdx = curIdx > 0 ? curIdx - 1 : 0;
        onSelectPath(orderedGroups[prevIdx].path);
      },
    },
  ]);

  const isAllClear =
    counts.unresolved === 0 &&
    !deferredQuery.trim() &&
    tab === "unresolved" &&
    severityFilter === "all" &&
    !snapshot.error_message;
  const allClearDescriptionBase =
    cleanedFileCount > 0
      ? `탐지된 ${formatCount(cleanedFileCount)}개 파일의 정리를 확인했습니다. 사용한 계정 비밀번호 변경과 휴지통 비우기까지 마치면 점검이 끝납니다.`
      : `${formatCount(snapshot.scanned_files)}개 파일을 점검한 결과 평문 비밀번호·인증키·개인정보나 암호화 파일이 발견되지 않았습니다.`;
  const allClearDescription =
    counts.documents > 0
      ? `${allClearDescriptionBase} ('문서·메모' 보기에서 일반 메모 항목도 함께 확인해 보세요.)`
      : allClearDescriptionBase;

  const emptyDescription =
    severityFilter !== "all"
      ? "선택한 위험도 조건에 해당하는 파일이 없습니다."
      : tab === "encrypted"
        ? "암호화된 파일이 탐지되지 않았습니다. 비밀번호로 잠긴 파일은 유출 시 오프라인 크래킹 표적이 되므로 별도 관리가 필요합니다."
        : tab === "pii"
          ? "탐지된 개인정보·임직원 명부 파일이 없습니다."
          : tab === "unresolved" && counts.documents > 0
            ? "좌측 사이드바의 '문서·메모' 항목에서 일반 메모 내역도 함께 확인해 보세요."
            : "다른 필터를 선택하거나 검색어를 지워 보세요.";

  return (
    <Layout
      height="fill"
      padding={0}
      header={
        snapshot.error_message ? (
          <LayoutHeader hasDivider padding={3}>
            <Banner
              status="error"
              title="검사 오류"
              description={snapshot.error_message}
              collapsible={false}
            />
          </LayoutHeader>
        ) : undefined
      }
      start={
        !isAllClear ? (
          <>
            <LayoutPanel
              width={leftPane.size}
              hasDivider={false}
              isScrollable={false}
              padding={0}
              label="탐지된 파일 목록"
              data-scanner-role="list-pane"
            >
              <Layout
                height="fill"
                padding={0}
                header={
                  <LayoutHeader
                    hasDivider={false}
                    padding={3}
                    paddingBlockEnd={2}
                  >
                    <VStack gap={2} width="100%">
                      <HStack data-scanner-role="search-pill" width="100%">
                        <InputGroup label="파일 검색" isLabelHidden size="sm">
                          <TextInput
                            ref={searchRef}
                            type="search"
                            size="sm"
                            label="파일 검색"
                            isLabelHidden
                            startIcon="search"
                            hasClear
                            width="100%"
                            placeholder="파일·경로·규칙 검색"
                            value={query}
                            onChange={onQueryChange}
                            onKeyDown={(e) => {
                              if (e.key === "Escape") {
                                e.preventDefault();
                                if (query) {
                                  onQueryChange("");
                                } else {
                                  searchRef.current?.blur();
                                }
                              }
                            }}
                            autoComplete="off"
                            hasSpellCheck={false}
                          />
                          {!query ? (
                            <InputGroupText>
                              <Kbd keys="/" />
                            </InputGroupText>
                          ) : null}
                        </InputGroup>
                      </HStack>
                      <TabList
                        value={severityFilter}
                        onChange={(next) =>
                          handleSeverityFilterChange(next as SeverityFilter)
                        }
                        onKeyDown={handleSeverityKeyDown}
                        role="tablist"
                        aria-label="심각도 필터"
                        size="sm"
                        layout="fill"
                        overflow="visible"
                        data-scanner-role="severity-segmented"
                      >
                        <Tab
                          value="all"
                          label="전체"
                          panelId="results-file-list-panel"
                          endContent={renderSegmentCount(
                            severityCounts.all,
                            "neutral",
                          )}
                        />
                        <Tab
                          value="critical"
                          label="긴급"
                          panelId="results-file-list-panel"
                          endContent={renderSegmentCount(
                            severityCounts.critical,
                            "error",
                          )}
                        />
                        <Tab
                          value="warning"
                          label="주의"
                          panelId="results-file-list-panel"
                          endContent={renderSegmentCount(
                            severityCounts.warning,
                            "warning",
                          )}
                        />
                      </TabList>
                    </VStack>
                  </LayoutHeader>
                }
                content={
                  <LayoutContent
                    ref={listScrollRef}
                    onScroll={handleListScroll}
                    isScrollable
                    padding={3}
                    label="파일 목록"
                  >
                    <VStack
                      id="results-file-list-panel"
                      role="tabpanel"
                      gap={0}
                      paddingBlockEnd={orderedGroups.length > 0 ? 3 : 0}
                      data-scanner-role="severity-sections"
                    >
                      {allSections.map((section) => {
                        const isHidden =
                          severityFilter === "critical"
                            ? section.severity !== "critical"
                            : severityFilter === "warning"
                              ? section.severity === "critical"
                              : false;
                        const sectionSelectedPath =
                          !isHidden &&
                          activeGroup &&
                          section.pathSet.has(activeGroup.path)
                            ? activeGroup.path
                            : null;
                        return (
                          <SeveritySectionGroup
                            key={section.severity}
                            section={section}
                            isHidden={isHidden}
                            selectedPath={sectionSelectedPath}
                            renderedLimit={renderedLimit}
                            onSelectPath={onSelectPath}
                            onLoadMore={handleLoadMore}
                          />
                        );
                      })}
                    </VStack>
                    {orderedGroups.length === 0 ? (
                      <VStack padding={3}>
                        <Text type="supporting" color="secondary">
                          조건에 맞는 파일이 없습니다.
                        </Text>
                      </VStack>
                    ) : null}
                  </LayoutContent>
                }
              />
            </LayoutPanel>
            <ResizeHandle
              direction="horizontal"
              hasDivider
              isAlwaysVisible
              resizable={leftPane.props}
              label="파일 목록 패널 크기 조절"
            />
          </>
        ) : undefined
      }
      content={
        orderedGroups.length === 0 ? (
          <LayoutContent isScrollable padding={6} label="선택된 파일 상세">
            {isAllClear ? (
              <Center axis="both" height="100%" minHeight={340} padding={4}>
                <VStack gap={3} width={520} maxWidth="100%">
                  <EmptyState
                    icon={<Icon icon={ShieldCheckIcon} color="accent" />}
                    title={
                      cleanedFileCount > 0
                        ? "모든 위험 항목 정리가 완료되었습니다"
                        : "위험 파일이 발견되지 않았습니다"
                    }
                    description={allClearDescription}
                    actions={
                      <HStack gap={2} wrap="wrap">
                        <Button
                          variant="primary"
                          size="md"
                          icon={<Icon icon={ClipboardDocumentCheckIcon} />}
                          label="점검 요약 복사"
                          onClick={() => onCopyReceipt(scopeLabel)}
                        />
                        <Button
                          variant="secondary"
                          size="md"
                          label="재검사"
                          onClick={onRescan}
                        />
                      </HStack>
                    }
                  />
                  <Center>
                    <Text type="supporting" color="secondary">
                      점검 요약에는 파일 경로·파일명·계정 정보가 전혀 포함되지 않습니다.
                    </Text>
                  </Center>
                </VStack>
              </Center>
            ) : (
              <Center axis="both" height="100%" minHeight={320} padding={4}>
                <EmptyState
                  isCompact
                  title="표시할 파일이 없습니다"
                  description={emptyDescription}
                  actions={
                    query.trim().length > 0 ? (
                      <Button
                        variant="secondary"
                        size="sm"
                        label="검색어 지우기"
                        onClick={() => onQueryChange("")}
                      />
                    ) : undefined
                  }
                />
              </Center>
            )}
          </LayoutContent>
        ) : (
          <LayoutContent isScrollable={false} padding={0} label="선택된 파일 상세">
            <FileDetailInspector
              group={deferredActiveGroup}
              onOpenFile={onOpenFile}
              onReveal={onReveal}
              onCopyPath={onCopyPath}
            />
          </LayoutContent>
        )
      }
    />
  );
}
