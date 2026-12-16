import { Button } from "@astryxdesign/core/Button";
import { Card } from "@astryxdesign/core/Card";
import { Center } from "@astryxdesign/core/Center";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack, VStack } from "@astryxdesign/core/Layout";
import { ProgressBar } from "@astryxdesign/core/ProgressBar";
import { StatusDot } from "@astryxdesign/core/StatusDot";
import { Text } from "@astryxdesign/core/Text";
import { useHotkeys } from "@astryxdesign/core/hooks";
import { usePrefersReducedMotion } from "@/colorMode";
import { formatCount, formatTargetRootsSummary } from "@/format";
import type { ScanPreset } from "@/types";

interface ScanProgressStageProps {
  preset: ScanPreset;
  isWsl: boolean;
  os: string;
  targetRoots: readonly string[];
  scannedFiles: number;
  elapsedMs: number;
  currentPath: string;
  isHotkeyDisabled?: boolean;
  onCancel: () => void;
}

export function ScanProgressStage({
  preset,
  isWsl,
  os,
  targetRoots,
  scannedFiles,
  elapsedMs,
  currentPath,
  isHotkeyDisabled = false,
  onCancel,
}: ScanProgressStageProps) {
  const prefersReducedMotion = usePrefersReducedMotion();
  const showWslLabel = isWsl || os === "windows";
  const scopeTitle =
    preset === "full_audit"
      ? "전체 검사"
      : preset === "wsl_environment"
        ? showWslLabel
          ? "WSL 환경 검사"
          : "개발·접속 설정 검사"
        : "특정 경로 검사";
  const rootsSummary = formatTargetRootsSummary(targetRoots);

  useHotkeys([
    {
      keys: "escape",
      isDisabled: isHotkeyDisabled,
      onPress: () => onCancel(),
    },
  ]);

  return (
    <Center axis="both" height="100%" minHeight={480} padding={5}>
      <VStack width={560} maxWidth="100%" data-stage-role="progress">
        <Card elevation="low" padding={5} width="100%">
          <VStack gap={4}>
            <HStack hAlign="between" vAlign="center">
              <VStack gap={0.5}>
                <HStack gap={2} vAlign="center">
                  <StatusDot
                    variant="accent"
                    label="파일 검사 중"
                    isPulsing={!prefersReducedMotion}
                  />
                  <Heading level={4}>{`${scopeTitle} 진행 중`}</Heading>
                </HStack>
                {rootsSummary ? (
                  <Text type="supporting" color="secondary" maxLines={1}>
                    {`검사 대상: ${rootsSummary}`}
                  </Text>
                ) : null}
              </VStack>
              <Text type="supporting" color="secondary" hasTabularNumbers>
                {`${formatCount(scannedFiles)}개 파일 · ${(elapsedMs / 1000).toFixed(1)}초`}
              </Text>
            </HStack>

            <ProgressBar label="로컬 파일 검사 진행률" isIndeterminate />

            <Text type="code" color="secondary" maxLines={1}>
              {currentPath || "대상 경로를 준비하고 있습니다…"}
            </Text>

            <HStack hAlign="end">
              <Button variant="secondary" size="sm" label="중지" onClick={onCancel} />
            </HStack>
          </VStack>
        </Card>
      </VStack>
    </Center>
  );
}
