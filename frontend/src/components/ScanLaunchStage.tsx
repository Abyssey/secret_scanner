import { ShieldCheckIcon } from "@heroicons/react/24/outline";
import { Badge } from "@astryxdesign/core/Badge";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Card } from "@astryxdesign/core/Card";
import { Center } from "@astryxdesign/core/Center";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { Collapsible } from "@astryxdesign/core/Collapsible";
import { Divider } from "@astryxdesign/core/Divider";
import { Heading } from "@astryxdesign/core/Heading";
import { Icon } from "@astryxdesign/core/Icon";
import { VStack } from "@astryxdesign/core/Layout";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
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
  includeTests: boolean;
  onIncludeTestsChange: (checked: boolean) => void;
  includeWideMemo: boolean;
  onIncludeWideMemoChange: (checked: boolean) => void;
  hasPreviousScan: boolean;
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
  includeTests,
  onIncludeTestsChange,
  includeWideMemo,
  onIncludeWideMemoChange,
  hasPreviousScan,
  onStart,
  onBackToResults,
  onOpenProof,
}: ScanLaunchStageProps) {
  const showWslLabel = isWsl || os === "windows";
  const rootsSummary = formatTargetRootsSummary(fullAuditRoots);
  const wslSummary = formatTargetRootsSummary(wslRoots);
  const showNoWslBanner = os === "windows" && preset === "wsl_environment" && wslRoots.length === 0;
  const ctaLabel =
    preset === "full_audit"
      ? "전체 검사 시작"
      : preset === "wsl_environment"
        ? showWslLabel
          ? "WSL 환경 검사 시작"
          : "개발·접속 설정 검사 시작"
        : "특정 경로 검사 시작";

  return (
    <Center axis="both" height="100%" minHeight={480} padding={5}>
      <VStack gap={5} width={560} maxWidth="100%" hAlign="stretch">
        <VStack gap={2} hAlign="center">
          <Icon icon={ShieldCheckIcon} size="lg" color="accent" />
          <Heading level={1}>PC 계정·설정 파일 점검</Heading>
          <Text type="supporting" color="secondary" justify="center">
            문서·메모·환경변수·접속 설정 파일을 오프라인 읽기 전용으로 전수조사합니다.
          </Text>
        </VStack>

        <Card padding={5} width="100%">
          <VStack gap={4}>
            <RadioList
              label="검사 범위"
              isLabelHidden
              value={preset}
              onChange={(val) => onPresetChange(val as ScanPreset)}
            >
              <RadioListItem
                value="full_audit"
                label="전체 검사"
                description={
                  rootsSummary
                    ? `로컬 전체 드라이브·홈(${rootsSummary})의 문서·메모·환경변수(.env)·접속 설정 전수조사`
                    : isWsl
                      ? "Windows 로컬 드라이브 전체와 WSL 홈의 문서·메모·접속 설정 전체"
                      : "PC 전체 드라이브의 문서·메모·환경변수(.env)·접속 설정 파일"
                }
                endContent={<Badge variant="neutral" label="권장" />}
              />
              <RadioListItem
                value="wsl_environment"
                label={showWslLabel ? "WSL 환경 검사" : "개발·접속 설정"}
                description={
                  os === "windows"
                    ? wslRoots.length > 0
                      ? `WSL 배포판 홈(${wslSummary})의 .env·SSH·클라우드·AI 설정 집중 점검`
                      : "설치된 WSL 배포판을 찾지 못했습니다 (WSL 미설치 시 전체 검사 또는 특정 경로 사용)"
                    : isWsl
                      ? "WSL 리눅스 홈의 .env·SSH·클라우드·AI 설정 집중 점검"
                      : ".env·SSH·클라우드·DB·AI 접속 설정 파일만 집중 점검"
                }
              />
              <RadioListItem
                value="custom_paths"
                label="특정 경로"
                description="지정한 폴더·드라이브·파일만 선택해 점검"
              />
            </RadioList>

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

            <Divider />

            <Collapsible
              defaultIsOpen={false}
              chevronPosition="start"
              trigger={
                <Text type="supporting" color="secondary">
                  추가 옵션
                </Text>
              }
            >
              <VStack gap={3}>
                <TextInput
                  label="추가 검색어"
                  placeholder="사내 시스템명, 아이디 (쉼표로 구분)…"
                  value={keywords}
                  onChange={onKeywordsChange}
                  autoComplete="off"
                  hasSpellCheck={false}
                />
                <CheckboxInput
                  size="sm"
                  label="암호가 걸린 문서·압축파일(.xlsx, .hwp, .pdf, .zip) 포함"
                  value={includeEncrypted}
                  onChange={onIncludeEncryptedChange}
                />
                <CheckboxInput
                  size="sm"
                  label="추측성 메모 패턴까지 넓게 찾기 (오탐 포함)"
                  value={includeWideMemo}
                  onChange={onIncludeWideMemoChange}
                />
                <CheckboxInput
                  size="sm"
                  label="개발 테스트 코드(tests/, test_*.py 등) 포함"
                  value={includeTests}
                  onChange={onIncludeTestsChange}
                />
              </VStack>
            </Collapsible>

            <VStack gap={2}>
              <Button
                variant="primary"
                size="lg"
                width="100%"
                label={ctaLabel}
                onClick={onStart}
              />
              {hasPreviousScan ? (
                <Button
                  variant="ghost"
                  size="sm"
                  width="100%"
                  label="이전 검사 결과로 돌아가기"
                  onClick={onBackToResults}
                />
              ) : null}
            </VStack>
          </VStack>
        </Card>

        <Center axis="horizontal">
          <Button
            variant="ghost"
            size="sm"
            label="외부 전송 0% · 파일 자동 삭제 없음 · 메모리 즉시 소거 · 오프라인 검증"
            onClick={onOpenProof}
          />
        </Center>
      </VStack>
    </Center>
  );
}
