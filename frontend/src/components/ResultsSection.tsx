import { useDeferredValue, useMemo, useRef } from "react";
import {
  ClipboardDocumentCheckIcon,
  ShieldCheckIcon,
} from "@heroicons/react/24/outline";
import { Badge } from "@astryxdesign/core/Badge";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Card } from "@astryxdesign/core/Card";
import { Center } from "@astryxdesign/core/Center";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { Icon } from "@astryxdesign/core/Icon";
import { IconButton } from "@astryxdesign/core/IconButton";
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
import { Token } from "@astryxdesign/core/Token";
import { useHotkeys } from "@astryxdesign/core/hooks";
import {
  compactParentPath,
  computeTabCounts,
  countCleanedFiles,
  formatCount,
  formatDisplayFileName,
  formatTargetRootsSummary,
  getActiveReuseSiblings,
  groupBySeveritySection,
  groupFindings,
  isResolvedFinding,
  severityStatusDotVariant,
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
  selectedPath: string | null;
  onSelectPath: (path: string) => void;
  isHotkeyDisabled?: boolean;
  onOpenFile: (findingId: string) => void;
  onReveal: (findingId: string) => void;
  onCopyPath: (path: string) => void;
  onSelectSibling: (path: string) => void;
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
  onTabChange,
  query,
  onQueryChange,
  selectedPath,
  onSelectPath,
  isHotkeyDisabled = false,
  onOpenFile,
  onReveal,
  onCopyPath,
  onSelectSibling,
  onCopyReceipt,
  onChangeScope,
  onRescan,
}: ResultsSectionProps) {
  const searchRef = useRef<HTMLInputElement>(null);

  const leftPane = useResizable({
    defaultSize: 340,
    minSize: 260,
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
  const rootsSummary = formatTargetRootsSummary(snapshot.target_roots);

  const deferredQuery = useDeferredValue(query);
  const counts = useMemo(
    () => computeTabCounts(snapshot.findings),
    [snapshot.findings],
  );
  const unresolvedPairedFiles = useMemo(
    () =>
      new Set(
        snapshot.findings
          .filter((f) => Boolean(f.paired_id) && !isResolvedFinding(f))
          .map((f) => f.path),
      ).size,
    [snapshot.findings],
  );
  const cleanedFileCount = useMemo(
    () => countCleanedFiles(snapshot.findings),
    [snapshot.findings],
  );
  const activeReuseGroupPaths = useMemo(() => {
    const map = new Map<string, Set<string>>();
    for (const f of snapshot.findings) {
      if (isResolvedFinding(f)) continue;
      const rg = f.reuse_group?.trim();
      if (!rg) continue;
      let paths = map.get(rg);
      if (!paths) {
        paths = new Set<string>();
        map.set(rg, paths);
      }
      paths.add(f.path);
    }
    return map;
  }, [snapshot.findings]);
  const { groups, sections, orderedGroups } = useMemo(() => {
    const grouped = groupFindings(snapshot.findings, tab, deferredQuery);
    const bySeverity = groupBySeveritySection(grouped);
    return {
      groups: grouped,
      sections: bySeverity,
      orderedGroups: bySeverity.flatMap((section) => section.groups),
    };
  }, [snapshot.findings, tab, deferredQuery]);
  const activeGroup = useMemo(
    () =>
      orderedGroups.find((g) => g.path === selectedPath) ??
      orderedGroups[0] ??
      null,
    [orderedGroups, selectedPath],
  );
  const activeReuseSiblings = useMemo(
    () =>
      activeGroup
        ? getActiveReuseSiblings(
            snapshot.findings,
            activeGroup.path,
            activeGroup.reuseGroups,
          )
        : [],
    [snapshot.findings, activeGroup],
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

  const headerMetaParts = [
    scopeLabel,
    ...(rootsSummary ? [rootsSummary] : []),
    `${formatCount(snapshot.scanned_files)}개 파일`,
    `${(snapshot.elapsed_ms / 1000).toFixed(2)}초`,
  ];

  const isAllClear =
    counts.unresolved === 0 &&
    !deferredQuery.trim() &&
    tab === "unresolved" &&
    !snapshot.error_message;
  const allClearDescriptionBase =
    cleanedFileCount > 0
      ? `탐지된 ${formatCount(cleanedFileCount)}개 파일의 정리를 확인했습니다. 사용한 계정 비밀번호 변경과 휴지통 비우기까지 마치면 점검이 끝납니다.`
      : `${formatCount(snapshot.scanned_files)}개 파일을 점검한 결과 평문 비밀번호·인증키나 암호화 파일이 발견되지 않았습니다.`;
  const allClearDescription =
    counts.documents > 0
      ? `${allClearDescriptionBase} ('문서 · 메모' 탭의 참고 메모도 함께 확인해 보세요.)`
      : allClearDescriptionBase;

  const emptyDescription =
    tab === "encrypted"
      ? "암호화된 파일이 탐지되지 않았습니다. 비밀번호로 잠긴 파일은 유출 시 오프라인 크래킹 표적이 되므로 별도 관리가 필요합니다."
      : tab === "unresolved" && counts.documents > 0
        ? "문서 · 메모 탭에서 일반 메모 항목도 함께 확인해 보세요."
        : "다른 탭을 선택하거나 검색어를 지워 보세요.";

  return (
    <Layout
      height="fill"
      padding={0}
      header={
        <LayoutHeader hasDivider padding={3} paddingBlockEnd={2}>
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
                    <Token
                      size="sm"
                      color="red"
                      label={`ID/PW 동시 노출 ${formatCount(unresolvedPairedFiles)}건`}
                    />
                  ) : null}
                  {cleanedFileCount > 0 ? (
                    <Token
                      size="sm"
                      color="green"
                      label={`${formatCount(cleanedFileCount)}개 정리됨`}
                    />
                  ) : null}
                </HStack>
                <Text type="supporting" color="secondary" hasTabularNumbers maxLines={1}>
                  {headerMetaParts.join(" · ")}
                </Text>
              </VStack>

              <HStack gap={1.5} vAlign="center">
                <IconButton
                  variant="ghost"
                  size="sm"
                  icon={<Icon icon={ClipboardDocumentCheckIcon} />}
                  label="점검 요약 복사"
                  tooltip="점검 요약 복사 (경로·계정 정보 제외)"
                  onClick={() => onCopyReceipt(scopeLabel)}
                />
                <Button variant="ghost" size="sm" label="검사 설정" onClick={onChangeScope} />
                <Button variant="secondary" size="sm" label="재검사" onClick={onRescan} />
              </HStack>
            </HStack>

            <HStack hAlign="between" vAlign="center" gap={3} wrap="wrap">
              <TabList
                value={tab}
                onChange={(val) => onTabChange(val as ResultsTab)}
                role="tablist"
              >
                <Tab
                  value="unresolved"
                  label="전체"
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
              </TabList>

              <StackItem size="static">
                <TextInput
                  ref={searchRef}
                  type="search"
                  label="파일 검색"
                  isLabelHidden
                  startIcon="search"
                  hasClear
                  width={220}
                  placeholder="파일·경로·규칙 검색 (/)"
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
              <VStack gap={4}>
                {sections.map((section) => (
                  <VStack key={section.severity} gap={1.5}>
                    <HStack
                      hAlign="between"
                      vAlign="center"
                      gap={2}
                      paddingInline={1}
                    >
                      <StackItem size="fill">
                        <HStack gap={1.5} vAlign="center">
                          <StatusDot
                            variant={severityStatusDotVariant(section.severity)}
                            label={section.label}
                          />
                          <Text
                            as="h3"
                            type="supporting"
                            weight="semibold"
                            color="primary"
                            maxLines={1}
                          >
                            {section.label}
                          </Text>
                          <Text type="supporting" color="secondary" maxLines={1}>
                            {section.hint}
                          </Text>
                        </HStack>
                      </StackItem>
                      <StackItem size="static">
                        <Text
                          type="supporting"
                          color="secondary"
                          hasTabularNumbers
                        >
                          {formatCount(section.groups.length)}
                        </Text>
                      </StackItem>
                    </HStack>

                    <Card padding={0}>
                      <List
                        edge="bleed"
                        hasDividers={section.groups.length > 1}
                        density="balanced"
                      >
                        {section.groups.map((group) => {
                          const isSelected = activeGroup?.path === group.path;
                          let activeSiblingCount = 0;
                          if (!group.removed && !group.hasPairedId && group.reuseGroups.length > 0) {
                            const others = new Set<string>();
                            for (const rg of group.reuseGroups) {
                              const paths = activeReuseGroupPaths.get(rg);
                              if (!paths) continue;
                              for (const p of paths) {
                                if (p !== group.path) others.add(p);
                              }
                            }
                            activeSiblingCount = others.size;
                          }
                          const rowDescription =
                            group.hasPairedId && !group.removed
                              ? `ID: ${group.pairedIds[0]}${
                                  group.pairedIds.length > 1
                                    ? ` 외 ${formatCount(group.pairedIds.length - 1)}`
                                    : ""
                                } · ${compactParentPath(group.path)}`
                              : `${compactParentPath(group.path)} · ${summarizeGroupReason(group)}`;

                          return (
                            <ListItem
                              key={group.path}
                              itemKey={group.path}
                              isSelected={isSelected}
                              align="first-line"
                              onClick={() => onSelectPath(group.path)}
                              label={
                                <Text type="label" weight="semibold" maxLines={1}>
                                  {formatDisplayFileName(group.path, group.fileName)}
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
                              endContent={
                                group.removed ? (
                                  <Token size="sm" color="green" label="정리됨" />
                                ) : group.hasPairedId ? (
                                  <Token size="sm" color="red" label="ID/PW" />
                                ) : activeSiblingCount > 0 ? (
                                  <Token
                                    size="sm"
                                    color="orange"
                                    label={`중복 ${formatCount(activeSiblingCount + 1)}`}
                                  />
                                ) : group.items.length > 1 ? (
                                  <Badge
                                    variant="neutral"
                                    label={formatCount(group.items.length)}
                                  />
                                ) : undefined
                              }
                            />
                          );
                        })}
                      </List>
                    </Card>
                  </VStack>
                ))}
              </VStack>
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
            isAllClear ? (
              <Center axis="both" height="100%" minHeight={340}>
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
              <Center axis="both" height="100%" minHeight={320}>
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
            )
          ) : (
            <FileDetailInspector
              group={activeGroup}
              reuseSiblings={activeReuseSiblings}
              onOpenFile={onOpenFile}
              onReveal={onReveal}
              onCopyPath={onCopyPath}
              onSelectSibling={onSelectSibling}
            />
          )}
        </LayoutContent>
      }
    />
  );
}
