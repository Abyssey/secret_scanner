import { useState, type MouseEvent } from "react";
import { Badge } from "@astryxdesign/core/Badge";
import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { Icon } from "@astryxdesign/core/Icon";
import { IconButton } from "@astryxdesign/core/IconButton";
import { HStack, StackItem, VStack } from "@astryxdesign/core/Layout";
import { ListItem } from "@astryxdesign/core/List";
import { Section } from "@astryxdesign/core/Section";
import { StatusDot } from "@astryxdesign/core/StatusDot";
import { Text } from "@astryxdesign/core/Text";
import {
  CATEGORY_LABELS,
  SEVERITY_LABELS,
  formatCount,
  formatDateShort,
  statusDotVariant,
} from "@/format";
import type { FileGroup } from "@/types";

interface FileResultRowProps {
  group: FileGroup;
  isExpanded: boolean;
  onToggleExpand: (path: string) => void;
  onReveal: (findingId: string) => void;
  onToggleAck: (path: string) => void;
  onCopyPath: (path: string) => void;
}

export function FileResultRow({
  group,
  isExpanded,
  onToggleExpand,
  onReveal,
  onToggleAck,
  onCopyPath,
}: FileResultRowProps) {
  const [showAllItems, setShowAllItems] = useState(false);

  const visibleItems = showAllItems ? group.items : group.items.slice(0, 3);
  const hiddenCount = group.items.length - visibleItems.length;
  const primaryCategory =
    CATEGORY_LABELS[group.items[0]?.category] || group.items[0]?.category || "";
  const dateText = formatDateShort(group.modifiedEpoch);
  const metaParts = [
    primaryCategory,
    `${formatCount(group.items.length)}건`,
    ...(dateText ? [dateText] : []),
  ];
  const metaLine = metaParts.join(" · ");

  const statusLabel = group.removed
    ? "삭제됨"
    : group.acknowledged
      ? "확인됨"
      : SEVERITY_LABELS[group.maxSeverity];

  const seenRules = new Set<string>();

  const stopAndRun = (e: MouseEvent, fn: () => void) => {
    e.stopPropagation();
    fn();
  };

  return (
    <VStack gap={0}>
      <ListItem
        align="center"
        onClick={() => onToggleExpand(group.path)}
        startContent={
          <HStack gap={2} vAlign="center">
            <Icon
              icon={isExpanded ? "chevronDown" : "chevronRight"}
              size="xsm"
              color="secondary"
            />
            <StatusDot variant={statusDotVariant(group)} label={statusLabel} />
          </HStack>
        }
        label={
          <HStack gap={2} vAlign="center" wrap="wrap">
            <Text type="label" weight="semibold">
              {group.fileName}
            </Text>
            {group.removed ? (
              <Badge variant="green" label="파일 삭제됨" />
            ) : group.acknowledged ? (
              <Badge variant="green" label="조치 완료" />
            ) : null}
            <Text type="supporting" color="secondary" hasTabularNumbers>
              {metaLine}
            </Text>
          </HStack>
        }
        description={
          <Text type="code" color="secondary" maxLines={1}>
            {group.path}
          </Text>
        }
        endContent={
          <HStack gap={1.5} vAlign="center">
            <Button
              variant="secondary"
              size="sm"
              label="폴더 열기"
              isDisabled={group.removed}
              onClick={(e) => stopAndRun(e, () => onReveal(group.firstId))}
            />
            <IconButton
              variant={group.acknowledged ? "secondary" : "ghost"}
              size="sm"
              icon={<Icon icon="check" />}
              label={group.acknowledged ? "미해결로 되돌리기" : "조치 완료"}
              tooltip={group.acknowledged ? "미해결로 되돌리기" : "조치 완료"}
              isDisabled={group.removed}
              onClick={(e) => stopAndRun(e, () => onToggleAck(group.path))}
            />
          </HStack>
        }
      />

      {isExpanded ? (
        <Section variant="muted" padding={3} dividers={["top"]}>
          <VStack gap={3}>
            <HStack hAlign="between" vAlign="center" gap={2} wrap="wrap">
              <StackItem size="fill">
                <Text type="code" color="secondary">
                  {group.path}
                </Text>
              </StackItem>
              <StackItem size="static">
                <Button
                  variant="ghost"
                  size="sm"
                  icon={<Icon icon="copy" />}
                  label="경로 복사"
                  onClick={() => onCopyPath(group.path)}
                />
              </StackItem>
            </HStack>

            <Divider />

            <VStack gap={3}>
              {visibleItems.map((item) => {
                const showHint = !seenRules.has(item.rule_id);
                seenRules.add(item.rule_id);
                const showSnippet =
                  Boolean(item.masked_match) && item.masked_match !== group.fileName;

                return (
                  <VStack key={item.id} gap={1}>
                    <HStack gap={2} vAlign="center" wrap="wrap">
                      <Text type="label" weight="semibold">
                        {item.rule_name}
                      </Text>
                      <Text type="supporting" color="secondary">
                        {item.location}
                      </Text>
                    </HStack>
                    {showSnippet ? (
                      <Text type="code" color="primary">
                        {item.masked_match}
                      </Text>
                    ) : null}
                    {showHint ? (
                      <Text type="supporting" color="secondary">
                        {item.remediation_hint}
                      </Text>
                    ) : null}
                  </VStack>
                );
              })}

              {hiddenCount > 0 ? (
                <HStack hAlign="start">
                  <Button
                    variant="ghost"
                    size="sm"
                    label={`나머지 ${hiddenCount}건 더 보기`}
                    onClick={() => setShowAllItems(true)}
                  />
                </HStack>
              ) : null}
            </VStack>
          </VStack>
        </Section>
      ) : null}
    </VStack>
  );
}
