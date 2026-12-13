import { Fragment, useRef } from "react";
import { Badge } from "@astryxdesign/core/Badge";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Card } from "@astryxdesign/core/Card";
import { Divider } from "@astryxdesign/core/Divider";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack, VStack } from "@astryxdesign/core/Layout";
import { Tab, TabList } from "@astryxdesign/core/TabList";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useHotkeys } from "@astryxdesign/core/hooks";
import {
  computeTabCounts,
  formatCount,
  groupFindings,
  isDocumentPriorityGroup,
} from "@/format";
import type { FileGroup, ResultsTab, ScanPreset, ScanSnapshot } from "@/types";
import { FileResultRow } from "./FileResultRow";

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
  expandedPaths: ReadonlySet<string>;
  onToggleExpand: (path: string) => void;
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
  expandedPaths,
  onToggleExpand,
  onReveal,
  onToggleAck,
  onCopyPath,
  onRecheck,
  onChangeScope,
  onRescan,
}: ResultsSectionProps) {
  const searchRef = useRef<HTMLInputElement>(null);

  useHotkeys([
    {
      keys: "/",
      onPress: () => searchRef.current?.focus(),
    },
  ]);

  const showWslLabel = isWsl || os === "windows";
  const scopeLabel =
    preset === "full_audit"
      ? "전체 검사"
      : preset === "wsl_environment"
        ? showWslLabel
          ? "WSL 환경 검사"
          : "개발·접속 설정"
        : "특정 경로";

  const counts = computeTabCounts(snapshot.findings, acknowledgedPaths);
  const groups = groupFindings(snapshot.findings, tab, query, acknowledgedPaths);

  const docGroups =
    tab === "unresolved" ? groups.filter(isDocumentPriorityGroup) : [];
  const otherGroups =
    tab === "unresolved" ? groups.filter((g) => !isDocumentPriorityGroup(g)) : [];
  const showSplitSections =
    tab === "unresolved" && docGroups.length > 0 && otherGroups.length > 0;

  const renderGroupCard = (items: FileGroup[]) => (
    <Card padding={0}>
      <VStack gap={0}>
        {items.map((group, idx) => (
          <Fragment key={group.path}>
            {idx > 0 ? <Divider /> : null}
            <FileResultRow
              group={group}
              isExpanded={expandedPaths.has(group.path)}
              onToggleExpand={onToggleExpand}
              onReveal={onReveal}
              onToggleAck={onToggleAck}
              onCopyPath={onCopyPath}
            />
          </Fragment>
        ))}
      </VStack>
    </Card>
  );

  return (
    <VStack gap={4}>
      {snapshot.error_message ? (
        <Banner status="error" title="검사 오류" description={snapshot.error_message} />
      ) : null}

      <HStack hAlign="between" vAlign="center" gap={3} wrap="wrap">
        <VStack gap={0.5}>
          <Heading level={2}>{`확인할 파일 ${formatCount(counts.unresolved)}개`}</Heading>
          <Text type="supporting" color="secondary" hasTabularNumbers>
            {`${scopeLabel} · ${formatCount(snapshot.scanned_files)}개 파일 · ${(snapshot.elapsed_ms / 1000).toFixed(2)}초`}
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

      <VStack gap={0}>
        <HStack hAlign="between" vAlign="center" gap={3} wrap="wrap">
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

          <TextInput
            ref={searchRef}
            type="search"
            label="파일 검색"
            isLabelHidden
            startIcon="search"
            hasClear
            width={240}
            placeholder="파일·경로 검색 (/)"
            value={query}
            onChange={onQueryChange}
            autoComplete="off"
            hasSpellCheck={false}
          />
        </HStack>
        <Divider />
      </VStack>

      {groups.length === 0 ? (
        <Card padding={5}>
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
                ? "문서 · 메모 탭에서 일반 텍스트 메모 여부도 함께 확인해 보세요."
                : "다른 탭을 선택하거나 검색어를 지워 보세요."
            }
          />
        </Card>
      ) : showSplitSections ? (
        <VStack gap={4}>
          <VStack gap={2}>
            <HStack gap={2} vAlign="center">
              <Text type="label" weight="semibold" color="secondary">
                문서 · 메모 · 암호화 파일
              </Text>
              <Text type="supporting" color="secondary" hasTabularNumbers>
                {formatCount(docGroups.length)}
              </Text>
            </HStack>
            {renderGroupCard(docGroups)}
          </VStack>

          <VStack gap={2}>
            <HStack gap={2} vAlign="center">
              <Text type="label" weight="semibold" color="secondary">
                환경·접속 설정 및 기타
              </Text>
              <Text type="supporting" color="secondary" hasTabularNumbers>
                {formatCount(otherGroups.length)}
              </Text>
            </HStack>
            {renderGroupCard(otherGroups)}
          </VStack>
        </VStack>
      ) : (
        renderGroupCard(groups)
      )}
    </VStack>
  );
}
