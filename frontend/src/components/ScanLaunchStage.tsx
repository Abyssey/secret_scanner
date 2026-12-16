import { useEffect, useRef } from "react";
import { ShieldCheckIcon } from "@heroicons/react/24/outline";
import { Badge } from "@astryxdesign/core/Badge";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Card } from "@astryxdesign/core/Card";
import { Center } from "@astryxdesign/core/Center";
import { Collapsible } from "@astryxdesign/core/Collapsible";
import { Divider } from "@astryxdesign/core/Divider";
import { Heading } from "@astryxdesign/core/Heading";
import { Icon } from "@astryxdesign/core/Icon";
import { HStack, StackItem, VStack } from "@astryxdesign/core/Layout";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Switch } from "@astryxdesign/core/Switch";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useAnimatedLayout } from "@astryxdesign/core/hooks";
import { formatTargetRootsSummary } from "@/format";
import type { ScanPreset } from "@/types";

interface ScanLaunchStageProps {
  preset: ScanPreset;
  onPresetChange: (preset: ScanPreset) => void;
  isWsl: boolean;
  os: string;
  fullAuditRoots: readonly string[];
  wslRoots: readonly string[];
  defaultCustomHint: string;
  customPaths: string;
  onCustomPathsChange: (val: string) => void;
  keywords: string;
  onKeywordsChange: (val: string) => void;
  includeEncrypted: boolean;
  onIncludeEncryptedChange: (checked: boolean) => void;
  includePii: boolean;
  onIncludePiiChange: (checked: boolean) => void;
  includeTests: boolean;
  onIncludeTestsChange: (checked: boolean) => void;
  includeWideMemo: boolean;
  onIncludeWideMemoChange: (checked: boolean) => void;
  hasPreviousScan: boolean;
  isHotkeyDisabled?: boolean;
  onStart: () => void;
  onBackToResults: () => void;
  onOpenProof: () => void;
}

export function ScanLaunchStage({
  preset,
  onPresetChange,
  isWsl,
  os,
  fullAuditRoots,
  wslRoots,
  defaultCustomHint,
  customPaths,
  onCustomPathsChange,
  keywords,
  onKeywordsChange,
  includeEncrypted,
  onIncludeEncryptedChange,
  includePii,
  onIncludePiiChange,
  includeTests,
  onIncludeTestsChange,
  includeWideMemo,
  onIncludeWideMemoChange,
  hasPreviousScan,
  isHotkeyDisabled = false,
  onStart,
  onBackToResults,
  onOpenProof,
}: ScanLaunchStageProps) {
  const showWslLabel = isWsl || os === "windows";
  const rootsSummary = formatTargetRootsSummary(fullAuditRoots);
  const wslSummary = formatTargetRootsSummary(wslRoots);
  const showNoWslBanner =
    os === "windows" && preset === "wsl_environment" && wslRoots.length === 0;
  const ctaLabel =
    preset === "full_audit"
      ? "전체 검사 시작"
      : preset === "wsl_environment"
        ? showWslLabel
          ? "WSL 환경 검사 시작"
          : "개발·접속 설정 검사 시작"
        : "특정 경로 검사 시작";

  const scopePreviewTarget =
    preset === "full_audit" && rootsSummary
      ? rootsSummary
      : preset === "wsl_environment" && wslSummary && showWslLabel
        ? wslSummary
        : null;

  const onStartRef = useRef(onStart);
  onStartRef.current = onStart;
  const launchStackRef = useRef<HTMLElement>(null);
  const animatedLayout = useAnimatedLayout({ containerRef: launchStackRef });

  useEffect(() => {
    if (isHotkeyDisabled) {
      return;
    }
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.defaultPrevented || event.isComposing || event.key !== "Enter") {
        return;
      }
      if (event.metaKey || event.ctrlKey || event.altKey || event.shiftKey) {
        return;
      }
      const target = event.target as HTMLElement | null;
      if (
        target?.closest(
          "button, a, input, textarea, select, [role='button'], [role='radio'], [role='checkbox'], [role='switch'], [role='dialog']",
        )
      ) {
        return;
      }
      event.preventDefault();
      onStartRef.current();
    };
    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, [isHotkeyDisabled]);

  return (
    <Center axis="both" height="100%" minHeight={480} padding={6}>
      <VStack
        ref={launchStackRef}
        gap={4}
        width={540}
        maxWidth="100%"
        hAlign="stretch"
        data-stage-role="launch"
      >
        <VStack gap={1}>
          <Heading level={1}>PC 계정·설정 파일 점검</Heading>
          <Text type="supporting" color="secondary">
            문서·메모·개인정보·환경변수·접속 설정 파일을 오프라인 읽기 전용으로 확인합니다.
          </Text>
        </VStack>

        <Card elevation="none" padding={5} width="100%">
          <VStack gap={4}>
            <VStack gap={3}>
              <RadioList
                size="sm"
                label="검사 범위"
                isLabelHidden
                value={preset}
                onChange={(val) => onPresetChange(val as ScanPreset)}
                width="100%"
              >
                <RadioListItem
                  value="full_audit"
                  align="center"
                  label="전체 검사"
                  description={
                    isWsl
                      ? "Windows 드라이브와 WSL 홈의 문서·메모·개인정보·.env·설정을 점검합니다."
                      : "PC 전체 드라이브의 문서·메모·개인정보·.env·접속 설정 파일을 점검합니다."
                  }
                  endContent={<Badge variant="neutral" label="권장" />}
                />
                <RadioListItem
                  value="wsl_environment"
                  align="center"
                  label={showWslLabel ? "WSL 환경 검사" : "개발·접속 설정"}
                  description={
                    os === "windows"
                      ? wslRoots.length > 0
                        ? "WSL 배포판 홈의 .env·SSH·클라우드·AI 설정을 집중 점검합니다."
                        : "설치된 WSL 배포판을 찾지 못했습니다."
                      : isWsl
                        ? "WSL 리눅스 홈의 .env·SSH·클라우드·AI 설정을 집중 점검합니다."
                        : ".env·SSH·클라우드·DB·AI 접속 설정 파일만 집중 점검합니다."
                  }
                />
                <RadioListItem
                  value="custom_paths"
                  align="center"
                  label="특정 경로"
                  description="지정한 폴더·드라이브·파일만 선택해 점검합니다."
                />
              </RadioList>

              {scopePreviewTarget || showNoWslBanner || preset === "custom_paths" ? (
                <VStack key={preset} gap={3} data-motion-role="preset-slot">
                  {scopePreviewTarget ? (
                    <Card variant="muted" padding={2}>
                      <HStack gap={2} vAlign="center" width="100%">
                        <StackItem size="static">
                          <Text type="supporting" color="secondary">
                            {preset === "full_audit" ? "점검 대상" : "대상 경로"}
                          </Text>
                        </StackItem>
                        <StackItem size="fill">
                          <Text type="code" color="primary" maxLines={1} hasTruncateTooltip>
                            {scopePreviewTarget}
                          </Text>
                        </StackItem>
                      </HStack>
                    </Card>
                  ) : null}

                  {showNoWslBanner ? (
                    <Banner
                      status="info"
                      collapsible={false}
                      title="설치된 WSL 배포판을 찾지 못했습니다"
                      description="Windows에 WSL이 설치되어 있지 않거나 실행 중인 배포판이 없습니다. WSL을 설치한 뒤 다시 시도하거나 전체 검사·특정 경로를 이용해 주세요."
                    />
                  ) : null}

                  {preset === "custom_paths" ? (
                    <TextArea
                      label="검사할 폴더 또는 파일 경로"
                      placeholder={
                        defaultCustomHint ||
                        "폴더 또는 파일 경로를 줄바꿈이나 쉼표로 구분해 입력하세요…"
                      }
                      value={customPaths}
                      onChange={onCustomPathsChange}
                      rows={2}
                      hasSpellCheck={false}
                    />
                  ) : null}
                </VStack>
              ) : null}
            </VStack>

            <Divider />

            <Collapsible
              defaultIsOpen={false}
              chevronPosition="start"
              animatedLayout={animatedLayout}
              trigger={
                <Text type="supporting" color="secondary">
                  추가 옵션
                </Text>
              }
            >
              <VStack gap={3} paddingBlockStart={1}>
                <TextInput
                  size="sm"
                  label="추가 검색어"
                  placeholder="사내 시스템명, 아이디 (쉼표로 구분)…"
                  value={keywords}
                  onChange={onKeywordsChange}
                  onEnter={onStart}
                  autoComplete="off"
                  hasSpellCheck={false}
                  width="100%"
                />
                <Switch
                  size="sm"
                  labelPosition="start"
                  labelSpacing="spread"
                  width="100%"
                  label="개인정보·임직원 명부(주민번호·카드·인사표 등) 포함"
                  value={includePii}
                  onChange={(checked) => onIncludePiiChange(checked)}
                />
                <Switch
                  size="sm"
                  labelPosition="start"
                  labelSpacing="spread"
                  width="100%"
                  label="암호가 걸린 문서·압축파일(.xlsx, .hwp, .pdf, .zip) 포함"
                  value={includeEncrypted}
                  onChange={(checked) => onIncludeEncryptedChange(checked)}
                />
                <Switch
                  size="sm"
                  labelPosition="start"
                  labelSpacing="spread"
                  width="100%"
                  label="추측성 메모 패턴까지 넓게 찾기 (오탐 포함)"
                  value={includeWideMemo}
                  onChange={(checked) => onIncludeWideMemoChange(checked)}
                />
                <Switch
                  size="sm"
                  labelPosition="start"
                  labelSpacing="spread"
                  width="100%"
                  label="개발 테스트 코드(tests/, test_*.py 등) 포함"
                  value={includeTests}
                  onChange={(checked) => onIncludeTestsChange(checked)}
                />
              </VStack>
            </Collapsible>

            <Divider />

            <HStack hAlign="between" vAlign="center" gap={3} wrap="wrap">
              <Button
                variant="ghost"
                size="sm"
                icon={<Icon icon={ShieldCheckIcon} />}
                label="오프라인 검증"
                onClick={onOpenProof}
              />
              <HStack gap={2} vAlign="center">
                {hasPreviousScan ? (
                  <Button
                    variant="secondary"
                    size="md"
                    label="결과로 돌아가기"
                    onClick={onBackToResults}
                  />
                ) : null}
                <Button
                  variant="primary"
                  size="md"
                  label={ctaLabel}
                  onClick={onStart}
                />
              </HStack>
            </HStack>
          </VStack>
        </Card>

        <HStack hAlign="center">
          <Text type="supporting" color="secondary">
            외부 전송 0% · 파일 자동 삭제 없음 · 종료 시 메모리 즉시 소거
          </Text>
        </HStack>
      </VStack>
    </Center>
  );
}
