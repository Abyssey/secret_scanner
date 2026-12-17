import { memo, useEffect, useRef, useState } from "react";
import {
  ArrowTopRightOnSquareIcon,
  CheckIcon,
  ClipboardDocumentIcon,
  FolderOpenIcon,
} from "@heroicons/react/24/outline";
import { Badge } from "@astryxdesign/core/Badge";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Card } from "@astryxdesign/core/Card";
import { CodeBlock } from "@astryxdesign/core/CodeBlock";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { Icon } from "@astryxdesign/core/Icon";
import { IconButton } from "@astryxdesign/core/IconButton";
import {
  HStack,
  Layout,
  LayoutContent,
  StackItem,
  VStack,
} from "@astryxdesign/core/Layout";
import { StatusDot } from "@astryxdesign/core/StatusDot";
import { Text } from "@astryxdesign/core/Text";
import { Token } from "@astryxdesign/core/Token";
import {
  CATEGORY_LABELS,
  SEVERITY_LABELS,
  formatBytes,
  formatCount,
  formatDateShort,
  isAppNoteDatabasePath,
  parseLineNumber,
  splitMaskedSecretSnippet,
  statusDotVariant,
} from "@/format";
import type { FileGroup } from "@/types";

interface FileDetailInspectorProps {
  group: FileGroup | null;
  onOpenFile: (findingId: string) => void;
  onReveal: (findingId: string) => void;
  onCopyPath: (path: string) => void;
}

export const FileDetailInspector = memo(function FileDetailInspector({
  group,
  onOpenFile,
  onReveal,
  onCopyPath,
}: FileDetailInspectorProps) {
  const [copied, setCopied] = useState(false);
  const copyTimerRef = useRef<number | null>(null);
  const findingsScrollRef = useRef<HTMLDivElement>(null);
  const headerRef = useRef<HTMLElement>(null);
  const bodyRef = useRef<HTMLElement>(null);

  const hasGroup = group !== null;

  useEffect(() => {
    const scroller = findingsScrollRef.current;
    const headerEl = headerRef.current;
    const bodyEl = bodyRef.current;
    if (!hasGroup || !scroller || !headerEl) {
      return;
    }

    const syncScrollable = () => {
      const canScroll = scroller.scrollHeight > scroller.clientHeight + 4;
      scroller.setAttribute("data-inspector-scrollable", canScroll ? "true" : "false");
      if (!canScroll) {
        headerEl.setAttribute("data-inspector-scrolled", "false");
      }
      return canScroll;
    };

    let resizeObserver: ResizeObserver | null = null;
    if (typeof ResizeObserver !== "undefined") {
      resizeObserver = new ResizeObserver(() => {
        syncScrollable();
      });
      resizeObserver.observe(scroller);
      if (bodyEl) {
        resizeObserver.observe(bodyEl);
      }
    }

    const supportsScrollTimeline =
      typeof CSS !== "undefined" &&
      typeof CSS.supports === "function" &&
      CSS.supports("(animation-timeline: scroll()) and (animation-range: 0% 100%)");
    if (supportsScrollTimeline) {
      return () => {
        resizeObserver?.disconnect();
      };
    }

    const syncScrollState = () => {
      const canScroll = syncScrollable();
      headerEl.setAttribute(
        "data-inspector-scrolled",
        canScroll && scroller.scrollTop > 24 ? "true" : "false",
      );
    };
    scroller.addEventListener("scroll", syncScrollState, { passive: true });
    return () => {
      resizeObserver?.disconnect();
      scroller.removeEventListener("scroll", syncScrollState);
    };
  }, [hasGroup]);

  useEffect(() => {
    setCopied(false);
    if (copyTimerRef.current !== null) {
      window.clearTimeout(copyTimerRef.current);
      copyTimerRef.current = null;
    }
    const scroller = findingsScrollRef.current;
    if (scroller && scroller.scrollTop > 0) {
      scroller.scrollTo({ top: 0 });
    }
    const headerEl = headerRef.current;
    if (headerEl && headerEl.getAttribute("data-inspector-scrolled") !== "false") {
      headerEl.setAttribute("data-inspector-scrolled", "false");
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
      <LayoutContent isScrollable padding={6} label="선택된 파일 상세">
        <EmptyState
          isCompact
          title="좌측 목록에서 파일을 선택하세요"
          description="파일을 클릭하거나 ↑/↓ 키로 이동하면 탐지된 근거와 열기 도구를 바로 확인할 수 있습니다."
        />
      </LayoutContent>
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
  const isPersonalInfoPrimary = !group.hasPairedId && group.hasPersonalInfo;
  const isAppNoteDb = isAppNoteDatabasePath(group.path, group.fileName);
  const displayTitle = group.displayTitle;
  const baseBannerDescription = group.removed
    ? "사용한 계정·키의 재발급까지 마쳤다면 추가 조치가 필요하지 않습니다."
    : group.hasPairedId
      ? `함께 확인된 ID: ${group.pairedIds.join(", ")}. 실제 사용 중인 계정이라면 비밀번호를 먼저 변경한 뒤 PC에서 파일을 삭제하세요.`
      : isPersonalInfoPrimary
        ? uniqueHints[0] ||
          "보관 목적이 끝난 주민등록번호·연락처 명부·금융/신분증 파일은 PC·VDI에 평문으로 두지 말고 암호화 저장소로 이관하거나 삭제하세요."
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
      : isPersonalInfoPrimary
        ? group.maxSeverity === "critical"
          ? "error"
          : "warning"
        : isEncryptedGroup
          ? "warning"
          : "info";
  const bannerTitle = group.removed
    ? "파일 정리가 확인되었습니다"
    : group.hasPairedId
      ? "아이디와 비밀번호가 함께 확인되었습니다"
      : isPersonalInfoPrimary
        ? "개인정보·임직원 명부가 확인되었습니다"
        : isEncryptedGroup
          ? "암호화 파일 조치 안내"
          : "권장 조치 안내";
  const severityLabel = group.removed ? "정리됨" : SEVERITY_LABELS[group.maxSeverity];
  const severityTokenColor: "red" | "orange" | "yellow" | "green" = group.removed
    ? "green"
    : group.maxSeverity === "critical"
      ? "red"
      : group.maxSeverity === "high"
        ? "orange"
        : "yellow";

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
    <Layout
      height="fill"
      padding={0}
      content={
        <LayoutContent
          ref={findingsScrollRef}
          isScrollable
          padding={0}
          label="탐지 근거 목록"
          data-inspector-role="scrollport"
        >
          <VStack
            ref={headerRef}
            as="header"
            aria-label="파일 상세 헤더"
            width="100%"
            gap={0}
            data-inspector-role="sticky-header"
          >
            <VStack
              gap={1.5}
              paddingInline={8}
              paddingBlockStart={4}
              width="100%"
              data-inspector-role="header-inner"
            >
              <HStack
                hAlign="between"
                vAlign="center"
                gap={3}
                wrap="nowrap"
                width="100%"
                data-inspector-role="header-primary"
              >
                <StackItem size="fill">
                  <HStack gap={2} vAlign="center" wrap="nowrap" width="100%">
                    <StackItem size="static">
                      <StatusDot variant={statusDotVariant(group)} label={severityLabel} />
                    </StackItem>
                    <StackItem size="static" data-inspector-role="header-title-wrap">
                      <Heading level={2} data-inspector-role="header-title">
                        {displayTitle}
                      </Heading>
                    </StackItem>
                    <StackItem size="static">
                      <Token size="sm" color={severityTokenColor} label={severityLabel} />
                    </StackItem>
                  </HStack>
                </StackItem>
                <StackItem size="static">
                  <HStack gap={2} vAlign="center" wrap="nowrap">
                    <Text
                      type="supporting"
                      color="secondary"
                      hasTabularNumbers
                      data-inspector-role="header-compact-count"
                    >
                      {`${formatCount(group.items.length)}건 탐지`}
                    </Text>
                    <Button
                      variant="primary"
                      size="sm"
                      icon={<Icon icon={ArrowTopRightOnSquareIcon} />}
                      label="파일 열기"
                      isDisabled={group.removed}
                      onClick={() => onOpenFile(group.firstId)}
                    />
                    <Button
                      variant="secondary"
                      size="sm"
                      icon={<Icon icon={FolderOpenIcon} />}
                      label="폴더 열기"
                      isDisabled={group.removed}
                      onClick={() => onReveal(group.firstId)}
                    />
                  </HStack>
                </StackItem>
              </HStack>

              <VStack gap={1} width="100%" data-inspector-role="header-subrow">
                <HStack
                  gap={1.5}
                  vAlign="center"
                  wrap="nowrap"
                  width="100%"
                  data-inspector-role="path-row"
                >
                  <StackItem size="static" data-inspector-role="path-text">
                    <Text type="code" color="secondary" maxLines={1} hasTruncateTooltip>
                      {group.path}
                    </Text>
                  </StackItem>
                  <StackItem
                    size="static"
                    data-motion-role="copy-confirm"
                    data-copied={copied ? "true" : "false"}
                  >
                    <IconButton
                      variant="ghost"
                      size="sm"
                      icon={
                        <Icon
                          key={copied ? "check" : "copy"}
                          icon={copied ? CheckIcon : ClipboardDocumentIcon}
                        />
                      }
                      label={copied ? "경로 복사됨" : "경로 복사"}
                      tooltip={copied ? "복사됨" : "경로 복사"}
                      onClick={handleCopy}
                    />
                  </StackItem>
                </HStack>
                <Text type="supporting" color="secondary" hasTabularNumbers maxLines={1}>
                  {eyebrowMeta.join(" · ")}
                </Text>
              </VStack>
            </VStack>
          </VStack>

          <VStack
            ref={bodyRef}
            gap={5}
            paddingInline={8}
            paddingBlockEnd={8}
            width="100%"
            data-inspector-role="body"
          >
            <VStack
              gap={5}
              width="100%"
              data-inspector-role="evidence-enter"
            >
              <Banner
                status={bannerStatus}
                title={bannerTitle}
                description={bannerDescription}
                collapsible={false}
              />

              <HStack hAlign="between" vAlign="center" gap={2}>
                <Text as="h3" type="label" weight="semibold" color="primary">
                  {`탐지 근거 (${formatCount(group.items.length)}건)`}
                </Text>
              </HStack>

              <VStack gap={3} width="100%">
                {group.items.map((item) => {
                  const lineNo = parseLineNumber(item.location);
                  const showSnippet =
                    Boolean(item.masked_match) && item.masked_match !== group.fileName;
                  const snippetParts = showSnippet
                    ? splitMaskedSecretSnippet(item.masked_match)
                    : null;
                  const isPiiItem = item.category === "personal_info";
                  const highlightColor: "red" | "orange" | "yellow" | "purple" = isPiiItem
                    ? "purple"
                    : item.severity === "critical"
                      ? "red"
                      : item.severity === "high"
                        ? "orange"
                        : "yellow";

                  return (
                    <Card key={item.id} padding={0} data-inspector-role="evidence-card">
                      <HStack
                        hAlign="between"
                        vAlign="center"
                        gap={2}
                        wrap="wrap"
                        paddingBlock={2}
                        paddingInline={4}
                        data-inspector-role="evidence-head"
                      >
                        <StackItem size="fill">
                          <HStack gap={2} vAlign="center" wrap="wrap">
                            <Text type="label" weight="semibold">
                              {item.rule_name}
                            </Text>
                            {isPiiItem ? (
                              <Token size="sm" color="purple" label="개인정보" />
                            ) : null}
                            {item.paired_id ? (
                              <Token size="sm" color="red" label={`ID: ${item.paired_id}`} />
                            ) : null}
                            {item.severity !== group.maxSeverity ? (
                              <Badge variant="neutral" label={SEVERITY_LABELS[item.severity]} />
                            ) : null}
                          </HStack>
                        </StackItem>
                        <StackItem size="static">
                          <Text type="supporting" color="secondary" hasTabularNumbers>
                            {item.location}
                          </Text>
                        </StackItem>
                      </HStack>

                      {showSnippet && snippetParts ? (
                        <HStack
                          gap={3}
                          vAlign="center"
                          paddingBlock={3}
                          paddingInline={4}
                          width="100%"
                          data-inspector-role="evidence-code"
                        >
                          {lineNo !== null ? (
                            <StackItem size="static" data-inspector-role="evidence-gutter">
                              <Text type="code" color="secondary" hasTabularNumbers>
                                {String(lineNo)}
                              </Text>
                            </StackItem>
                          ) : null}
                          <StackItem size="fill">
                            <HStack gap={1} vAlign="center" wrap="wrap">
                              {snippetParts.prefix.trimEnd() ? (
                                <Text type="code" color="secondary">
                                  {snippetParts.prefix.trimEnd()}
                                </Text>
                              ) : null}
                              <Token
                                size="sm"
                                color={highlightColor}
                                label={snippetParts.highlight}
                              />
                              {snippetParts.suffix.trimStart() ? (
                                <Text type="code" color="secondary">
                                  {snippetParts.suffix.trimStart()}
                                </Text>
                              ) : null}
                            </HStack>
                          </StackItem>
                        </HStack>
                      ) : showSnippet ? (
                        <VStack data-inspector-role="evidence-code">
                          <CodeBlock
                            code={item.masked_match}
                            language="plaintext"
                            hasLineNumbers={lineNo !== null}
                            startLineNumber={lineNo ?? 1}
                            highlightLines={undefined}
                            hasCopyButton={false}
                            isWrapped
                            width="100%"
                            size="sm"
                          />
                        </VStack>
                      ) : null}
                    </Card>
                  );
                })}
              </VStack>
            </VStack>
          </VStack>
        </LayoutContent>
      }
    />
  );
});
