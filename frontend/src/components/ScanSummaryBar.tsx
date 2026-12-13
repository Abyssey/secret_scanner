import { Badge } from "@astryxdesign/core/Badge";
import { Button } from "@astryxdesign/core/Button";
import { Card } from "@astryxdesign/core/Card";
import { HStack } from "@astryxdesign/core/Layout";
import { Text } from "@astryxdesign/core/Text";
import { formatCount } from "@/format";
import type { ScanPreset } from "@/types";

interface ScanSummaryBarProps {
  preset: ScanPreset;
  isWsl: boolean;
  os: string;
  scannedFiles: number;
  elapsedMs: number;
  onChangeScope: () => void;
  onRescan: () => void;
}

export function ScanSummaryBar({
  preset,
  isWsl,
  os,
  scannedFiles,
  elapsedMs,
  onChangeScope,
  onRescan,
}: ScanSummaryBarProps) {
  const showWslLabel = isWsl || os === "windows";
  const scopeLabel =
    preset === "full_audit"
      ? "전체 검사"
      : preset === "wsl_environment"
        ? showWslLabel
          ? "WSL 환경 검사"
          : "개발·접속 설정"
        : "특정 경로";

  return (
    <Card padding={3}>
      <HStack hAlign="between" vAlign="center" gap={3} wrap="wrap">
        <HStack gap={2} vAlign="center">
          <Badge variant="neutral" label={scopeLabel} />
          <Text type="supporting" color="secondary" hasTabularNumbers>
            {`${formatCount(scannedFiles)}개 파일 검사 · ${(elapsedMs / 1000).toFixed(2)}초`}
          </Text>
        </HStack>

        <HStack gap={2} vAlign="center">
          <Button variant="ghost" size="sm" label="범위 변경" onClick={onChangeScope} />
          <Button variant="primary" size="sm" label="다시 검사" onClick={onRescan} />
        </HStack>
      </HStack>
    </Card>
  );
}
