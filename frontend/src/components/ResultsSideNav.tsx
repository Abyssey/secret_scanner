import {
  ArrowPathIcon,
  Cog6ToothIcon,
  DocumentTextIcon,
  IdentificationIcon,
  KeyIcon,
  LockClosedIcon,
  ShieldCheckIcon,
} from "@heroicons/react/24/outline";
import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { Icon } from "@astryxdesign/core/Icon";
import { HStack, StackItem, VStack } from "@astryxdesign/core/Layout";
import {
  SideNav,
  SideNavItem,
  SideNavSection,
} from "@astryxdesign/core/SideNav";
import { StatusDot } from "@astryxdesign/core/StatusDot";
import { Text } from "@astryxdesign/core/Text";
import { Token } from "@astryxdesign/core/Token";
import { formatCount } from "@/format";
import type { ResultsTab } from "@/types";

interface ResultsSideNavProps {
  counts: Record<ResultsTab, number>;
  unresolvedPairedFiles: number;
  cleanedFileCount: number;
  scannedFiles: number;
  scopeLabel: string;
  rootsSummary: string;
  tab: ResultsTab;
  onTabChange: (tab: ResultsTab) => void;
  onChangeScope: () => void;
  onRescan: () => void;
}

export function ResultsSideNav({
  counts,
  unresolvedPairedFiles,
  cleanedFileCount,
  scannedFiles,
  scopeLabel,
  rootsSummary,
  tab,
  onTabChange,
  onChangeScope,
  onRescan,
}: ResultsSideNavProps) {
  const metaParts = [
    scopeLabel,
    ...(rootsSummary ? [rootsSummary] : []),
    `${formatCount(scannedFiles)}개 파일`,
  ];

  const countLabel = (count: number) => (
    <Text type="supporting" color="secondary" hasTabularNumbers>
      {formatCount(count)}
    </Text>
  );

  return (
    <SideNav
      resizable={{ defaultWidth: 236, minWidth: 216, maxWidth: 300 }}
      collapsible={false}
      header={
        <VStack gap={2} paddingInline={2} paddingBlockStart={2}>
          <VStack gap={1}>
            <HStack hAlign="between" vAlign="center" gap={2} wrap="wrap">
              <Text type="label" weight="semibold" hasTabularNumbers>
                {`확인할 파일 ${formatCount(counts.unresolved)}개`}
              </Text>
              {unresolvedPairedFiles > 0 ? (
                <Token
                  size="sm"
                  color="red"
                  label={`ID/PW ${formatCount(unresolvedPairedFiles)}건`}
                />
              ) : cleanedFileCount > 0 ? (
                <Token
                  size="sm"
                  color="green"
                  label={`${formatCount(cleanedFileCount)}개 정리됨`}
                />
              ) : null}
            </HStack>
            <Text
              type="supporting"
              color="secondary"
              hasTabularNumbers
              maxLines={1}
              hasTruncateTooltip
            >
              {metaParts.join(" · ")}
            </Text>
          </VStack>
          <Divider />
        </VStack>
      }
      footer={
        <VStack gap={2} paddingInline={1} paddingBlockEnd={1}>
          <Divider />
          <HStack gap={1.5} width="100%">
            <StackItem size="fill">
              <Button
                variant="secondary"
                size="sm"
                width="100%"
                icon={<Icon icon={Cog6ToothIcon} />}
                label="검사 설정"
                onClick={onChangeScope}
              />
            </StackItem>
            <StackItem size="fill">
              <Button
                variant="secondary"
                size="sm"
                width="100%"
                icon={<Icon icon={ArrowPathIcon} />}
                label="재검사"
                onClick={onRescan}
              />
            </StackItem>
          </HStack>
        </VStack>
      }
    >
      <SideNavSection title="심각도별 보기" isHeaderHidden>
        <SideNavItem
          label="전체"
          icon={ShieldCheckIcon}
          isSelected={tab === "unresolved"}
          onClick={() => onTabChange("unresolved")}
          endContent={countLabel(counts.unresolved)}
        />
        <SideNavItem
          label="긴급"
          icon={<StatusDot variant="error" label="긴급" />}
          isSelected={tab === "critical"}
          onClick={() => onTabChange("critical")}
          endContent={countLabel(counts.critical)}
        />
        <SideNavItem
          label="주의"
          icon={<StatusDot variant="warning" label="주의" />}
          isSelected={tab === "warning"}
          onClick={() => onTabChange("warning")}
          endContent={countLabel(counts.warning)}
        />
      </SideNavSection>

      <Divider />

      <SideNavSection title="파일 유형">
        <SideNavItem
          label="문서·메모"
          icon={DocumentTextIcon}
          isSelected={tab === "documents"}
          onClick={() => onTabChange("documents")}
          endContent={countLabel(counts.documents)}
        />
        <SideNavItem
          label="개인정보"
          icon={IdentificationIcon}
          isSelected={tab === "pii"}
          onClick={() => onTabChange("pii")}
          endContent={countLabel(counts.pii)}
        />
        <SideNavItem
          label="환경·설정 파일"
          icon={KeyIcon}
          isSelected={tab === "configs"}
          onClick={() => onTabChange("configs")}
          endContent={countLabel(counts.configs)}
        />
        <SideNavItem
          label="암호화 파일"
          icon={LockClosedIcon}
          isSelected={tab === "encrypted"}
          onClick={() => onTabChange("encrypted")}
          endContent={countLabel(counts.encrypted)}
        />
      </SideNavSection>
    </SideNav>
  );
}
