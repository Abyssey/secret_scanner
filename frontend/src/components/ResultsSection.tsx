import { useEffect, useRef } from "react";
import { Badge } from "@astryxdesign/core/Badge";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Card } from "@astryxdesign/core/Card";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { Kbd } from "@astryxdesign/core/Kbd";
import { HStack, StackItem, VStack } from "@astryxdesign/core/Layout";
import { Tab, TabList } from "@astryxdesign/core/TabList";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useHotkeys } from "@astryxdesign/core/hooks";
import { computeTabCounts, formatCount, groupFindings } from "@/format";
import type { ResultsTab, ScanSnapshot } from "@/types";
import { FileRowCard } from "./FileRowCard";

interface ResultsSectionProps {
  snapshot: ScanSnapshot;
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
}

export function ResultsSection({
  snapshot,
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
}: ResultsSectionProps) {
  const searchRef = useRef<HTMLInputElement>(null);

  useHotkeys([
    {
      keys: "/",
      onPress: () => searchRef.current?.focus(),
    },
  ]);

  const counts = computeTabCounts(snapshot.findings, acknowledgedPaths);
  const groups = groupFindings(snapshot.findings, tab, query, acknowledgedPaths);

  // Focus search smoothly if cleared via hotkey without forcing focus unexpectedly
  useEffect(() => {
    // Intentionally empty — keeps search input uncontrolled focus free
  }, []);

  return (
    <VStack gap={3}>
      {snapshot.error_message ? (
        <Banner status="error" title="검사 오류" description={snapshot.error_message} />
      ) : null}

      <HStack hAlign="between" vAlign="center" gap={2} wrap="wrap">
        <HStack gap={2} vAlign="center">
          <Heading level={3}>
            {`확인할 파일 ${formatCount(counts.unresolved)}개`}
          </Heading>
          <Text type="supporting" color="secondary" hasTabularNumbers>
            {`${formatCount(snapshot.scanned_files)}개 검사 · ${(snapshot.elapsed_ms / 1000).toFixed(2)}초`}
          </Text>
        </HStack>

        <Button
          variant="ghost"
          size="sm"
          label="삭제 재확인"
          isDisabled={snapshot.findings.length === 0}
          onClick={onRecheck}
        />
      </HStack>

      <TabList
        value={tab}
        onChange={(val) => onTabChange(val as ResultsTab)}
        hasDivider
        role="tablist"
      >
        <Tab
          value="unresolved"
          label="미해결"
          endContent={
            <Badge
              variant={counts.unresolved > 0 ? "error" : "neutral"}
              label={formatCount(counts.unresolved)}
            />
          }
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
          endContent={<Badge variant="green" label={formatCount(counts.resolved)} />}
        />
      </TabList>

      <HStack gap={2} vAlign="center">
        <StackItem size="fill">
          <TextInput
            ref={searchRef}
            type="search"
            label="파일 검색"
            isLabelHidden
            startIcon="search"
            hasClear
            width="100%"
            placeholder="파일명 또는 경로 검색…"
            value={query}
            onChange={onQueryChange}
            autoComplete="off"
            hasSpellCheck={false}
          />
        </StackItem>
        <StackItem size="static">
          <Kbd keys="/" />
        </StackItem>
      </HStack>

      {groups.length === 0 ? (
        <Card padding={4}>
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
      ) : (
        <VStack gap={2}>
          {groups.map((group) => (
            <FileRowCard
              key={group.path}
              group={group}
              isExpanded={expandedPaths.has(group.path)}
              onToggleExpand={onToggleExpand}
              onReveal={onReveal}
              onToggleAck={onToggleAck}
              onCopyPath={onCopyPath}
            />
          ))}
        </VStack>
      )}
    </VStack>
  );
}
