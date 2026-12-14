import { useEffect, useRef, useState } from "react";
import {
  ArrowRightIcon,
  ArrowTopRightOnSquareIcon,
  CheckIcon,
  ClipboardDocumentIcon,
  FolderOpenIcon,
  Square2StackIcon,
} from "@heroicons/react/24/outline";
import { Badge } from "@astryxdesign/core/Badge";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Card } from "@astryxdesign/core/Card";
import { CodeBlock } from "@astryxdesign/core/CodeBlock";
import { Divider } from "@astryxdesign/core/Divider";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { Icon } from "@astryxdesign/core/Icon";
import { HStack, StackItem, VStack } from "@astryxdesign/core/Layout";
import { List, ListItem } from "@astryxdesign/core/List";
import { StatusDot } from "@astryxdesign/core/StatusDot";
import { Text } from "@astryxdesign/core/Text";
import { Token } from "@astryxdesign/core/Token";
import {
  CATEGORY_LABELS,
  SEVERITY_LABELS,
  type ReuseSibling,
  formatBytes,
  formatCount,
  formatDateShort,
  formatDisplayFileName,
  isAppNoteDatabasePath,
  parseLineNumber,
  statusDotVariant,
} from "@/format";
import type { FileGroup } from "@/types";

interface FileDetailInspectorProps {
  group: FileGroup | null;
  reuseSiblings?: readonly ReuseSibling[];
  onOpenFile: (findingId: string) => void;
  onReveal: (findingId: string) => void;
  onCopyPath: (path: string) => void;
  onSelectSibling?: (path: string) => void;
}

export function FileDetailInspector({
  group,
  reuseSiblings = [],
  onOpenFile,
  onReveal,
  onCopyPath,
  onSelectSibling,
}: FileDetailInspectorProps) {
  const [copied, setCopied] = useState(false);
  const copyTimerRef = useRef<number | null>(null);

  useEffect(() => {
    setCopied(false);
    if (copyTimerRef.current !== null) {
      window.clearTimeout(copyTimerRef.current);
      copyTimerRef.current = null;
    }
  }, [group?.path]);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
    };
  }, []);

  if (!group) {
    return (
      <EmptyState
        isCompact
        title="좌측 목록에서 파일을 선택하세요"
        description="파일을 클릭하거나 ↑/↓ 키로 이동하면 탐지된 근거와 열기 도구를 바로 확인할 수 있습니다."
      />
    );
  }

  const primaryCategory =
    CATEGORY_LABELS[group.items[0]?.category] || group.items[0]?.category || "";
  const dateText = formatDateShort(group.modifiedEpoch);
  const uniqueHints = Array.from(
    new Set(group.items.map((item) => item.remediation_hint).filter(Boolean)),
  );
  const eyebrowMeta = [
    primaryCategory,
    `${formatCount(group.items.length)}건 탐지`,
    formatBytes(group.sizeBytes),
    ...(dateText ? [`수정 ${dateText}`] : []),
  ];

  const isEncryptedGroup = group.items.some((item) => item.category === "encrypted_file");
  const isAppNoteDb = isAppNoteDatabasePath(group.path, group.fileName);
  const displayTitle = formatDisplayFileName(group.path, group.fileName);
  const baseBannerDescription = group.removed
    ? "사용한 계정·키의 재발급까지 마쳤다면 추가 조치가 필요하지 않습니다."
    : group.hasPairedId
      ? `노출 ID: ${group.pairedIds.join(", ")} — 즉시 계정이 탈취될 수 있습니다. 해당 계정의 비밀번호를 먼저 변경한 뒤 PC에서 파일을 삭제하세요.`
      : isEncryptedGroup
        ? "비밀번호로 잠겨 있어 내부 확인이 불가합니다. 유출 시 공격자에게 '중요한 정보가 들어 있는 파일'이라는 표지판이자 오프라인 크래킹 표적이 되므로, 계정 정보가 있다면 교체 후 삭제를 권장합니다."
        : uniqueHints.join(" ");
  const bannerDescription =
    !group.removed && isAppNoteDb
      ? `${baseBannerDescription} (스티커 메모·노트 앱을 열어 해당 메모를 직접 삭제하세요.)`
      : baseBannerDescription;

  const bannerStatus = group.removed
    ? "success"
    : group.hasPairedId
      ? "error"
      : isEncryptedGroup
        ? "warning"
        : "info";
  const bannerTitle = group.removed
    ? "파일 정리가 확인되었습니다"
    : group.hasPairedId
      ? "아이디와 비밀번호가 함께 노출되었습니다"
      : isEncryptedGroup
        ? "암호화 파일 조치 안내"
        : "권장 조치 안내";
  const severityLabel = group.removed ? "정리됨" : SEVERITY_LABELS[group.maxSeverity];
  const visibleSiblings = !group.removed ? reuseSiblings.slice(0, 4) : [];
  const hiddenSiblingCount =
    !group.removed && reuseSiblings.length > visibleSiblings.length
      ? reuseSiblings.length - visibleSiblings.length
      : 0;

  const handleCopy = () => {
    onCopyPath(group.path);
    setCopied(true);
    if (copyTimerRef.current !== null) {
      window.clearTimeout(copyTimerRef.current);
    }
    copyTimerRef.current = window.setTimeout(() => {
      setCopied(false);
    }, 1500);
  };

  return (
    <VStack gap={4} maxWidth={780}>
      <VStack gap={3}>
        <HStack gap={2} vAlign="center" wrap="wrap">
          <HStack gap={1.5} vAlign="center">
            <StatusDot variant={statusDotVariant(group)} label={severityLabel} />
            <Text type="supporting" weight="semibold" color="primary">
              {severityLabel}
            </Text>
          </HStack>
          <Text type="supporting" color="secondary" hasTabularNumbers>
            {eyebrowMeta.join(" · ")}
          </Text>
        </HStack>

        <Heading level={2}>{displayTitle}</Heading>

        <HStack gap={2} vAlign="center" wrap="wrap">
          <StackItem size="fill">
            <Text type="code" color="secondary" wordBreak="break-word">
              {group.path}
            </Text>
          </StackItem>
          <StackItem size="static">
            <Button
              variant="ghost"
              size="sm"
              icon={<Icon icon={copied ? CheckIcon : ClipboardDocumentIcon} />}
              label={copied ? "복사됨" : "경로 복사"}
              onClick={handleCopy}
            />
          </StackItem>
        </HStack>

        <HStack gap={2} wrap="wrap">
          <Button
            variant="primary"
            size="md"
            icon={<Icon icon={ArrowTopRightOnSquareIcon} />}
            label="파일 열기"
            isDisabled={group.removed}
            onClick={() => onOpenFile(group.firstId)}
          />
          <Button
            variant="secondary"
            size="md"
            icon={<Icon icon={FolderOpenIcon} />}
            label="폴더 열기"
            isDisabled={group.removed}
            onClick={() => onReveal(group.firstId)}
          />
        </HStack>
      </VStack>

      <Banner
        status={bannerStatus}
        title={bannerTitle}
        description={bannerDescription}
        collapsible={false}
      />

      {visibleSiblings.length > 0 ? (
        <VStack gap={1.5}>
          <HStack hAlign="between" vAlign="center" gap={2} paddingInline={1} wrap="wrap">
            <HStack gap={1.5} vAlign="center" wrap="wrap">
              <StackItem size="static">
                <Icon icon={Square2StackIcon} size="sm" color="secondary" />
              </StackItem>
              <Text as="h3" type="supporting" weight="semibold" color="primary">
                동일 시크릿 중복 위치
              </Text>
              <Text type="supporting" color="secondary">
                한 곳만 지워도 아래 파일에 같은 값이 남습니다
              </Text>
            </HStack>
            <StackItem size="static">
              <Token
                size="sm"
                color="orange"
                label={`다른 파일 ${formatCount(reuseSiblings.length)}개`}
              />
            </StackItem>
          </HStack>

          <Card padding={0}>
            <List
              edge="bleed"
              density="compact"
              hasDividers={visibleSiblings.length > 1}
            >
              {visibleSiblings.map((sib) => (
                <ListItem
                  key={sib.path}
                  itemKey={sib.path}
                  onClick={() => onSelectSibling?.(sib.path)}
                  label={
                    <Text type="label" weight="semibold" maxLines={1}>
                      {sib.displayName}
                    </Text>
                  }
                  description={
                    <Text type="supporting" color="secondary" maxLines={1}>
                      {sib.parentPath}
                    </Text>
                  }
                  endContent={<Icon icon={ArrowRightIcon} size="sm" color="secondary" />}
                />
              ))}
            </List>
          </Card>

          {hiddenSiblingCount > 0 ? (
            <Text type="supporting" color="secondary">
              {`외 ${formatCount(hiddenSiblingCount)}개 파일에서도 동일한 시크릿이 탐지되었습니다.`}
            </Text>
          ) : null}
        </VStack>
      ) : null}

      <Divider />

      <VStack gap={3}>
        <Heading level={4} accessibilityLevel={3}>{`탐지 근거 (${formatCount(group.items.length)}건)`}</Heading>

        <VStack gap={3}>
          {group.items.map((item) => {
            const lineNo = parseLineNumber(item.location);
            const showSnippet =
              Boolean(item.masked_match) && item.masked_match !== group.fileName;

            return (
              <VStack key={item.id} gap={1.5}>
                <HStack hAlign="between" vAlign="center" gap={2} wrap="wrap">
                  <StackItem size="fill">
                    <HStack gap={1.5} vAlign="center" wrap="wrap">
                      <Text type="label" weight="semibold">
                        {item.rule_name}
                      </Text>
                      {item.severity !== group.maxSeverity ? (
                        <Badge variant="neutral" label={SEVERITY_LABELS[item.severity]} />
                      ) : null}
                    </HStack>
                  </StackItem>
                  <StackItem size="static">
                    <HStack gap={2} vAlign="center" wrap="wrap">
                      {item.paired_id ? (
                        <Token size="sm" color="red" label={`ID: ${item.paired_id}`} />
                      ) : null}
                      <Text type="supporting" color="secondary" hasTabularNumbers>
                        {item.location}
                      </Text>
                    </HStack>
                  </StackItem>
                </HStack>

                {showSnippet ? (
                  <CodeBlock
                    code={item.masked_match}
                    language="plaintext"
                    hasLineNumbers={lineNo !== null}
                    startLineNumber={lineNo ?? 1}
                    highlightLines={lineNo !== null ? [lineNo] : undefined}
                    hasCopyButton={false}
                    isWrapped
                    width="100%"
                    size="sm"
                  />
                ) : null}
              </VStack>
            );
          })}
        </VStack>
      </VStack>
    </VStack>
  );
}
