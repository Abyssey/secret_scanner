import { useDeferredValue, useMemo, useRef } from "react";
import {
  ClipboardDocumentCheckIcon,
  ShieldCheckIcon,
} from "@heroicons/react/24/outline";
import { Badge } from "@astryxdesign/core/Badge";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Center } from "@astryxdesign/core/Center";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Icon } from "@astryxdesign/core/Icon";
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
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { Token } from "@astryxdesign/core/Token";
import { useHotkeys } from "@astryxdesign/core/hooks";
import {
  SEVERITY_LABELS,
  compactParentPath,
  computeTabCounts,
  countCleanedFiles,
  formatCount,
  groupBySeveritySection,
  groupFindings,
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
  selectedPath: string | null;
  onSelectPath: (path: string) => void;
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
  isHotkeyDisabled = false,
  onOpenFile,
  onReveal,
  onCopyPath,
  onCopyReceipt,
  onRescan,
}: ResultsSectionProps) {
  const searchRef = useRef<HTMLInputElement>(null);

  const leftPane = useResizable({
    defaultSize: 368,
    minSize: 320,
    maxSize: 460,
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
    () => computeTabCounts(snapshot.findings),
    [snapshot.findings],
  );
  const cleanedFileCount = useMemo(
    () => countCleanedFiles(snapshot.findings),
    [snapshot.findings],
  );
  const { groups, severitySections, orderedGroups } = useMemo(() => {
    const grouped = groupFindings(snapshot.findings, tab, deferredQuery);
    const bySeverity = groupBySeveritySection(grouped);
    return {
      groups: grouped,
      severitySections: bySeverity,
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

  const isAllClear =
    counts.unresolved === 0 &&
    !deferredQuery.trim() &&
    tab === "unresolved" &&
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
    tab === "encrypted"
      ? "암호화된 파일이 탐지되지 않았습니다. 비밀번호로 잠긴 파일은 유출 시 오프라인 크래킹 표적이 되므로 별도 관리가 필요합니다."
      : tab === "pii"
        ? "탐지된 개인정보·임직원 명부 파일이 없습니다."
        : tab === "critical" || tab === "warning"
          ? "해당 등급의 탐지 항목이 없습니다."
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
            >
              <Layout
                height="fill"
                padding={0}
                header={
                  <LayoutHeader
                    hasDivider={false}
                    padding={3}
                    paddingBlockEnd={2}
                    data-scanner-role="search-header"
                  >
                    <TextInput
                      ref={searchRef}
                      type="search"
                      size="sm"
                      label="파일 검색"
                      isLabelHidden
                      startIcon="search"
                      hasClear
                      width="100%"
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
                  </LayoutHeader>
                }
                content={
                  <LayoutContent isScrollable padding={2} label="파일 목록">
                    {severitySections.length > 0 ? (
                      <VStack
                        key={tab}
                        gap={4}
                        paddingBlockEnd={2}
                        data-results-role="list-enter"
                      >
                        {severitySections.map((section) => {
                          const bandDotVariant =
                            section.severity === "critical"
                              ? "error"
                              : section.severity === "high" || section.severity === "medium"
                                ? "warning"
                                : "accent";
                          const bandTokenColor =
                            section.severity === "critical"
                              ? "red"
                              : section.severity === "high"
                                ? "orange"
                                : section.severity === "medium"
                                  ? "yellow"
                                  : "blue";

                          return (
                            <VStack key={section.severity} gap={1.5}>
                              <HStack
                                data-severity-band={section.severity}
                                hAlign="between"
                                vAlign="center"
                                paddingInline={2}
                                paddingBlock={1.5}
                              >
                                <HStack gap={1.5} vAlign="center">
                                  <StatusDot
                                    variant={bandDotVariant}
                                    label={section.label}
                                  />
                                  <Text
                                    type="label"
                                    weight="semibold"
                                    color="primary"
                                  >
                                    {section.label}
                                  </Text>
                                  <Text type="supporting" color="secondary">
                                    {section.hint}
                                  </Text>
                                </HStack>
                                <Token
                                  size="sm"
                                  color={bandTokenColor}
                                  label={formatCount(section.groups.length)}
                                />
                              </HStack>
                              <List
                                edge="padded"
                                hasDividers={section.groups.length > 1}
                                density="balanced"
                              >
                                {section.groups.map((group) => {
                                  const isSelected = activeGroup?.path === group.path;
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
                                        <HStack gap={1.5} vAlign="center">
                                          <StackItem size="static">
                                            <StatusDot
                                              variant={statusDotVariant(group)}
                                              label={SEVERITY_LABELS[group.maxSeverity]}
                                            />
                                          </StackItem>
                                          <StackItem size="fill">
                                            <Text type="label" weight="semibold" maxLines={1}>
                                              {group.displayTitle}
                                            </Text>
                                          </StackItem>
                                        </HStack>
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
                                        ) : group.hasPersonalInfo ? (
                                          <Token size="sm" color="purple" label="개인정보" />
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
                            </VStack>
                          );
                        })}
                      </VStack>
                    ) : (
                      <VStack padding={3}>
                        <Text type="supporting" color="secondary">
                          조건에 맞는 파일이 없습니다.
                        </Text>
                      </VStack>
                    )}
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
        groups.length === 0 ? (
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
              group={activeGroup}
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
