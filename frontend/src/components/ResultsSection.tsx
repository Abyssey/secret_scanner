import { useRef } from "react";
import { Badge } from "@astryxdesign/core/Badge";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Center } from "@astryxdesign/core/Center";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import {
  HStack,
  Layout,
  LayoutContent,
  LayoutHeader,
  LayoutPanel,
  StackItem,
  VStack,
} from "@astryxdesign/core/Layout";
import { List, ListItem } from "@astryxdesign/core/List";
import { ResizeHandle, useResizable } from "@astryxdesign/core/Resizable";
import { StatusDot } from "@astryxdesign/core/StatusDot";
import { Tab, TabList } from "@astryxdesign/core/TabList";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useHotkeys } from "@astryxdesign/core/hooks";
import {
  CATEGORY_LABELS,
  SEVERITY_LABELS,
  compactParentPath,
  computeTabCounts,
  formatCount,
  formatTargetRootsSummary,
  groupFindings,
  isResolvedFinding,
  statusDotVariant,
  summarizeGroupReason,
} from "@/format";
import type { ResultsTab, ScanPreset, ScanSnapshot } from "@/types";
import { FileDetailInspector } from "./FileDetailInspector";

interface ResultsSectionProps {
  snapshot: ScanSnapshot;
  preset: ScanPreset;
  isWsl: boolean;
  os: string;
  tab: ResultsTab;
  onTabChange: (tab: ResultsTab) => void;
  query: string;
  onQueryChange: (q: string) => void;
  acknowledgedPaths: ReadonlySet<string>;
  selectedPath: string | null;
  onSelectPath: (path: string) => void;
  onOpenFile: (findingId: string) => void;
  onReveal: (findingId: string) => void;
  onToggleAck: (path: string) => void;
  onCopyPath: (path: string) => void;
  onRecheck: () => void;
  onChangeScope: () => void;
  onRescan: () => void;
}

export function ResultsSection({
  snapshot,
  preset,
  isWsl,
  os,
  tab,
  onTabChange,
  query,
  onQueryChange,
  acknowledgedPaths,
  selectedPath,
  onSelectPath,
  onOpenFile,
  onReveal,
  onToggleAck,
  onCopyPath,
  onRecheck,
  onChangeScope,
  onRescan,
}: ResultsSectionProps) {
  const searchRef = useRef<HTMLInputElement>(null);

  const leftPane = useResizable({
    defaultSize: 380,
    minSize: 280,
    maxSize: 560,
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
  const rootsSummary = formatTargetRootsSummary(snapshot.target_roots);

  const counts = computeTabCounts(snapshot.findings, acknowledgedPaths);
  const unresolvedPairedFiles = new Set(
    snapshot.findings
      .filter((f) => Boolean(f.paired_id) && !isResolvedFinding(f, acknowledgedPaths))
      .map((f) => f.path),
  ).size;
  const groups = groupFindings(snapshot.findings, tab, query, acknowledgedPaths);
  const activeGroup =
    groups.find((g) => g.path === selectedPath) ?? groups[0] ?? null;

  useHotkeys([
    {
      keys: "/",
      onPress: () => searchRef.current?.focus(),
    },
    {
      keys: "ArrowDown",
      onPress: () => {
        if (groups.length === 0) return;
        const curIdx = groups.findIndex((g) => g.path === activeGroup?.path);
        const nextIdx = curIdx >= 0 ? Math.min(curIdx + 1, groups.length - 1) : 0;
        onSelectPath(groups[nextIdx].path);
      },
    },
    {
      keys: "ArrowUp",
      onPress: () => {
        if (groups.length === 0) return;
        const curIdx = groups.findIndex((g) => g.path === activeGroup?.path);
        const prevIdx = curIdx > 0 ? curIdx - 1 : 0;
        onSelectPath(groups[prevIdx].path);
      },
    },
  ]);

  const headerMetaParts = [
    scopeLabel,
    ...(rootsSummary ? [rootsSummary] : []),
    `${formatCount(snapshot.scanned_files)}개 파일`,
    `${(snapshot.elapsed_ms / 1000).toFixed(2)}초`,
  ];

  return (
    <Layout
      height="fill"
      padding={0}
      header={
        <LayoutHeader hasDivider padding={4} paddingBlockEnd={0}>
          <VStack gap={3}>
            {snapshot.error_message ? (
              <Banner
                status="error"
                title="검사 오류"
                description={snapshot.error_message}
                collapsible={false}
              />
            ) : null}

            <HStack hAlign="between" vAlign="center" gap={3} wrap="wrap">
              <VStack gap={0.5}>
                <HStack gap={2} vAlign="center" wrap="wrap">
                  <Heading level={2}>{`확인할 파일 ${formatCount(counts.unresolved)}개`}</Heading>
                  {unresolvedPairedFiles > 0 ? (
                    <Badge
                      variant="error"
                      label={`ID/PW 동시 노출 ${formatCount(unresolvedPairedFiles)}건`}
                    />
                  ) : null}
                </HStack>
                <Text type="supporting" color="secondary" hasTabularNumbers maxLines={1}>
                  {headerMetaParts.join(" · ")}
                </Text>
              </VStack>

              <HStack gap={1.5} vAlign="center">
                <Button
                  variant="ghost"
                  size="sm"
                  label="삭제 재확인"
                  isDisabled={snapshot.findings.length === 0}
                  onClick={onRecheck}
                />
                <Button variant="ghost" size="sm" label="범위 변경" onClick={onChangeScope} />
                <Button variant="secondary" size="sm" label="다시 검사" onClick={onRescan} />
              </HStack>
            </HStack>

            <HStack hAlign="between" vAlign="end" gap={3} wrap="wrap">
              <TabList
                value={tab}
                onChange={(val) => onTabChange(val as ResultsTab)}
                role="tablist"
              >
                <Tab
                  value="unresolved"
                  label="미해결"
                  endContent={<Badge variant="neutral" label={formatCount(counts.unresolved)} />}
                />
                <Tab
                  value="documents"
                  label="문서 · 메모"
                  endContent={<Badge variant="neutral" label={formatCount(counts.documents)} />}
                />
                <Tab
                  value="configs"
                  label="환경 · 설정"
                  endContent={<Badge variant="neutral" label={formatCount(counts.configs)} />}
                />
                <Tab
                  value="encrypted"
                  label="암호화 파일"
                  endContent={<Badge variant="neutral" label={formatCount(counts.encrypted)} />}
                />
                <Tab
                  value="resolved"
                  label="해결됨"
                  endContent={<Badge variant="neutral" label={formatCount(counts.resolved)} />}
                />
              </TabList>

              <StackItem size="static">
                <TextInput
                  ref={searchRef}
                  type="search"
                  label="파일 검색"
                  isLabelHidden
                  startIcon="search"
                  hasClear
                  width={240}
                  placeholder="파일·경로·규칙 검색 (/)"
                  value={query}
                  onChange={onQueryChange}
                  autoComplete="off"
                  hasSpellCheck={false}
                />
              </StackItem>
            </HStack>
          </VStack>
        </LayoutHeader>
      }
      start={
        groups.length > 0 ? (
          <>
            <LayoutPanel
              width={leftPane.size}
              hasDivider={false}
              isScrollable
              padding={3}
              label="탐지된 파일 목록"
            >
              <List edge="outset" hasDividers density="balanced">
                {groups.map((group) => {
                  const isSelected = activeGroup?.path === group.path;
                  const primaryCat =
                    CATEGORY_LABELS[group.items[0]?.category] ||
                    group.items[0]?.category ||
                    "";
                  const statusLabel = group.removed
                    ? "삭제됨"
                    : group.acknowledged
                      ? "확인됨"
                      : SEVERITY_LABELS[group.maxSeverity];
                  const endText =
                    group.items.length > 1
                      ? `${primaryCat} · ${formatCount(group.items.length)}`
                      : primaryCat;
                  const pairedSummary =
                    group.pairedIds.length === 1
                      ? `ID: ${group.pairedIds[0]}`
                      : group.pairedIds.length > 1
                        ? `ID: ${group.pairedIds[0]} 외 ${formatCount(group.pairedIds.length - 1)}`
                        : null;

                  return (
                    <ListItem
                      key={group.path}
                      itemKey={group.path}
                      isSelected={isSelected}
                      align="first-line"
                      onClick={() => onSelectPath(group.path)}
                      startContent={
                        <StatusDot variant={statusDotVariant(group)} label={statusLabel} />
                      }
                      label={
                        <HStack gap={1.5} vAlign="center" wrap="wrap">
                          <Text type="label" weight="semibold" maxLines={1}>
                            {group.fileName}
                          </Text>
                          {group.hasPairedId && !group.removed && !group.acknowledged ? (
                            <StackItem size="static">
                              <HStack gap={1} vAlign="center">
                                <Badge variant="error" label="ID/PW 동시 노출" />
                                {pairedSummary ? (
                                  <Badge variant="warning" label={pairedSummary} />
                                ) : null}
                              </HStack>
                            </StackItem>
                          ) : null}
                          {group.removed ? (
                            <Badge variant="green" label="삭제됨" />
                          ) : group.acknowledged ? (
                            <Badge variant="green" label="완료" />
                          ) : null}
                        </HStack>
                      }
                      description={
                        <Text
                          type="supporting"
                          color={isSelected ? "primary" : "secondary"}
                          maxLines={1}
                        >
                          {`${compactParentPath(group.path)} · ${summarizeGroupReason(group)}`}
                        </Text>
                      }
                      endContent={<Badge variant="neutral" label={endText} />}
                    />
                  );
                })}
              </List>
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
        <LayoutContent isScrollable padding={5} label="선택된 파일 상세">
          {groups.length === 0 ? (
            <Center axis="both" height="100%" minHeight={320}>
              <EmptyState
                isCompact
                title={
                  tab === "resolved"
                    ? "아직 해결된 파일이 없습니다"
                    : snapshot.findings.length === 0
                      ? "위험 파일이 발견되지 않았습니다"
                      : "표시할 파일이 없습니다"
                }
                description={
                  tab === "unresolved" && counts.documents > 0
                    ? "문서 · 메모 탭에서 일반 메모 항목도 함께 확인해 보세요."
                    : "다른 탭을 선택하거나 검색어를 지워 보세요."
                }
              />
            </Center>
          ) : (
            <FileDetailInspector
              group={activeGroup}
              onOpenFile={onOpenFile}
              onReveal={onReveal}
              onToggleAck={onToggleAck}
              onCopyPath={onCopyPath}
            />
          )}
        </LayoutContent>
      }
    />
  );
}
