import {
  ArrowTopRightOnSquareIcon,
  CheckIcon,
  ClipboardDocumentIcon,
  FolderOpenIcon,
} from "@heroicons/react/24/outline";
import { Badge } from "@astryxdesign/core/Badge";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { CodeBlock } from "@astryxdesign/core/CodeBlock";
import { Divider } from "@astryxdesign/core/Divider";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { Icon } from "@astryxdesign/core/Icon";
import { HStack, StackItem, VStack } from "@astryxdesign/core/Layout";
import { Text } from "@astryxdesign/core/Text";
import {
  CATEGORY_LABELS,
  SEVERITY_LABELS,
  formatBytes,
  formatCount,
  formatDateShort,
  parseLineNumber,
  severityBadgeVariant,
} from "@/format";
import type { FileGroup } from "@/types";

interface FileDetailInspectorProps {
  group: FileGroup | null;
  onOpenFile: (findingId: string) => void;
  onReveal: (findingId: string) => void;
  onToggleAck: (path: string) => void;
  onCopyPath: (path: string) => void;
}

export function FileDetailInspector({
  group,
  onOpenFile,
  onReveal,
  onToggleAck,
  onCopyPath,
}: FileDetailInspectorProps) {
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
  const metaParts = [
    `${formatCount(group.items.length)}건 탐지`,
    formatBytes(group.sizeBytes),
    ...(dateText ? [`수정 ${dateText}`] : []),
  ];

  const bannerStatus =
    group.removed || group.acknowledged
      ? "success"
      : group.hasPairedId
        ? "error"
        : "info";
  const bannerTitle = group.removed
    ? "PC에서 파일 삭제가 확인되었습니다"
    : group.acknowledged
      ? "조치 완료로 표시된 항목입니다"
      : group.hasPairedId
        ? "아이디와 비밀번호가 함께 노출되어 즉시 계정이 탈취될 수 있습니다"
        : "권장 조치 안내";
  const bannerDescription = group.removed
    ? "사용한 계정·키의 재발급까지 마쳤다면 추가 조치가 필요하지 않습니다."
    : uniqueHints.join(" ");

  return (
    <VStack gap={4}>
      <VStack gap={3}>
        <HStack gap={2} vAlign="center" wrap="wrap">
          {group.removed ? (
            <Badge variant="green" label="파일 삭제됨" />
          ) : group.acknowledged ? (
            <Badge variant="green" label="조치 완료" />
          ) : (
            <Badge
              variant={severityBadgeVariant(group.maxSeverity)}
              label={SEVERITY_LABELS[group.maxSeverity]}
            />
          )}
          <Badge variant="neutral" label={primaryCategory} />
          {group.hasPairedId && !group.removed && !group.acknowledged ? (
            <>
              <Badge variant="error" label="ID/PW 동시 노출" />
              {group.pairedIds.map((pid) => (
                <Badge key={pid} variant="warning" label={`노출 ID: ${pid}`} />
              ))}
            </>
          ) : null}
          <Text type="supporting" color="secondary" hasTabularNumbers>
            {metaParts.join(" · ")}
          </Text>
        </HStack>

        <Heading level={2}>{group.fileName}</Heading>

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
              icon={<Icon icon={ClipboardDocumentIcon} />}
              label="경로 복사"
              onClick={() => onCopyPath(group.path)}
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
          <Button
            variant={group.acknowledged ? "secondary" : "ghost"}
            size="md"
            icon={<Icon icon={CheckIcon} />}
            label={group.acknowledged ? "미해결로 되돌리기" : "조치 완료 표시"}
            isDisabled={group.removed}
            onClick={() => onToggleAck(group.path)}
          />
        </HStack>
      </VStack>

      <Banner
        status={bannerStatus}
        title={bannerTitle}
        description={bannerDescription}
        collapsible={false}
      />

      <Divider />

      <VStack gap={3}>
        <Heading level={4}>{`탐지 근거 (${formatCount(group.items.length)}건)`}</Heading>

        <VStack gap={3}>
          {group.items.map((item) => {
            const lineNo = parseLineNumber(item.location);
            const showSnippet =
              Boolean(item.masked_match) && item.masked_match !== group.fileName;

            return (
              <VStack key={item.id} gap={1.5}>
                <HStack hAlign="between" vAlign="center" gap={2} wrap="wrap">
                  <StackItem size="fill">
                    <Text type="label" weight="semibold">
                      {item.rule_name}
                    </Text>
                  </StackItem>
                  <StackItem size="static">
                    <HStack gap={1.5} vAlign="center" wrap="wrap">
                      {item.paired_id ? (
                        <>
                          <Badge variant="error" label="ID/PW 동시 노출" />
                          <Badge variant="warning" label={`노출 ID: ${item.paired_id}`} />
                        </>
                      ) : null}
                      <Badge variant="neutral" label={item.location} />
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
