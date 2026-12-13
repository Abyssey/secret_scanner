import { useState, type MouseEvent } from "react";
import { Badge } from "@astryxdesign/core/Badge";
import { Button } from "@astryxdesign/core/Button";
import { Card } from "@astryxdesign/core/Card";
import { CodeBlock } from "@astryxdesign/core/CodeBlock";
import { Divider } from "@astryxdesign/core/Divider";
import { Icon } from "@astryxdesign/core/Icon";
import { IconButton } from "@astryxdesign/core/IconButton";
import { HStack, VStack } from "@astryxdesign/core/Layout";
import { ListItem } from "@astryxdesign/core/List";
import { Section } from "@astryxdesign/core/Section";
import { Text } from "@astryxdesign/core/Text";
import {
  CATEGORY_LABELS,
  SEVERITY_LABELS,
  formatBytes,
  formatEpoch,
  severityVariant,
} from "@/format";
import type { FileGroup } from "@/types";

interface FileRowCardProps {
  group: FileGroup;
  isExpanded: boolean;
  onToggleExpand: (path: string) => void;
  onReveal: (findingId: string) => void;
  onToggleAck: (path: string) => void;
  onCopyPath: (path: string) => void;
}

export function FileRowCard({
  group,
  isExpanded,
  onToggleExpand,
  onReveal,
  onToggleAck,
  onCopyPath,
}: FileRowCardProps) {
  const [showAllItems, setShowAllItems] = useState(false);

  const visibleItems = showAllItems ? group.items : group.items.slice(0, 3);
  const hiddenCount = group.items.length - visibleItems.length;
  const categories = Array.from(
    new Set(group.items.map((item) => CATEGORY_LABELS[item.category] || item.category)),
  );
  const modText = formatEpoch(group.modifiedEpoch);
  const metaSummary = modText
    ? `${formatBytes(group.sizeBytes)} · ${modText}`
    : formatBytes(group.sizeBytes);

  const statusBadge = group.removed ? (
    <Badge variant="green" label="파일 삭제됨" />
  ) : group.acknowledged ? (
    <Badge variant="green" label="확인 완료" />
  ) : (
    <Badge
      variant={severityVariant(group.maxSeverity)}
      label={`${SEVERITY_LABELS[group.maxSeverity]} · ${group.items.length}건`}
    />
  );

  const seenRules = new Set<string>();

  const stopAndRun = (e: MouseEvent, fn: () => void) => {
    e.stopPropagation();
    fn();
  };

  return (
    <Card padding={0}>
      <ListItem
        align="center"
        onClick={() => onToggleExpand(group.path)}
        startContent={
          <Icon
            icon={isExpanded ? "chevronDown" : "chevronRight"}
            size="sm"
            color="secondary"
          />
        }
        label={
          <HStack gap={2} vAlign="center" wrap="wrap">
            {statusBadge}
            <Text type="label" weight="semibold">
              {group.fileName}
            </Text>
            {categories.map((cat) => (
              <Badge key={cat} variant="neutral" label={cat} />
            ))}
            <Text type="supporting" color="secondary" hasTabularNumbers>
              {metaSummary}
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
            <IconButton
              variant="ghost"
              size="sm"
              label="경로 복사"
              tooltip="경로 복사"
              icon={<Icon icon="copy" />}
              onClick={(e) => stopAndRun(e, () => onCopyPath(group.path))}
            />
            <Button
              variant="primary"
              size="sm"
              label="폴더 열기"
              isDisabled={group.removed}
              onClick={(e) => stopAndRun(e, () => onReveal(group.firstId))}
            />
            <Button
              variant={group.acknowledged ? "secondary" : "ghost"}
              size="sm"
              label={group.acknowledged ? "되돌리기" : "완료"}
              isDisabled={group.removed}
              onClick={(e) => stopAndRun(e, () => onToggleAck(group.path))}
            />
          </HStack>
        }
      />

      {isExpanded ? (
        <>
          <Divider />
          <Section variant="transparent" padding={3}>
            <VStack gap={3}>
              {visibleItems.map((item) => {
                const showHint = !seenRules.has(item.rule_id);
                seenRules.add(item.rule_id);
                return (
                  <VStack key={item.id} gap={1.5}>
                    <HStack gap={2} vAlign="center" wrap="wrap">
                      <Badge
                        variant={severityVariant(item.severity)}
                        label={SEVERITY_LABELS[item.severity]}
                      />
                      <Text type="label" weight="semibold">
                        {item.rule_name}
                      </Text>
                      <Text type="supporting" color="secondary">
                        {item.location}
                      </Text>
                    </HStack>
                    <CodeBlock
                      code={item.masked_match}
                      language="plaintext"
                      hasLanguageLabel={false}
                      size="sm"
                    />
                    {showHint ? (
                      <Text type="supporting" color="secondary">
                        {item.remediation_hint}
                      </Text>
                    ) : null}
                  </VStack>
                );
              })}

              {hiddenCount > 0 ? (
                <HStack>
                  <Button
                    variant="ghost"
                    size="sm"
                    label={`나머지 ${hiddenCount}건 더 보기`}
                    onClick={() => setShowAllItems(true)}
                  />
                </HStack>
              ) : null}
            </VStack>
          </Section>
        </>
      ) : null}
    </Card>
  );
}
