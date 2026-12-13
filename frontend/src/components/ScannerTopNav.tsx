import { ShieldCheckIcon, SunIcon, MoonIcon } from "@heroicons/react/24/outline";
import { Button } from "@astryxdesign/core/Button";
import { Icon } from "@astryxdesign/core/Icon";
import { IconButton } from "@astryxdesign/core/IconButton";
import { HStack } from "@astryxdesign/core/Layout";
import { Text } from "@astryxdesign/core/Text";
import { TopNav } from "@astryxdesign/core/TopNav";

interface ScannerTopNavProps {
  effectiveDark: boolean;
  onToggleTheme: () => void;
  onOpenProof: () => void;
  onRequestShutdown: () => void;
}

export function ScannerTopNav({
  effectiveDark,
  onToggleTheme,
  onOpenProof,
  onRequestShutdown,
}: ScannerTopNavProps) {
  return (
    <TopNav
      label="상단 탐색"
      heading={
        <HStack gap={2} vAlign="center">
          <Icon icon={ShieldCheckIcon} color="accent" />
          <Text type="large" weight="semibold">
            로컬 보안 점검
          </Text>
        </HStack>
      }
      endContent={
        <HStack gap={2} vAlign="center">
          <Button variant="ghost" size="sm" label="오프라인 검증" onClick={onOpenProof} />
          <IconButton
            variant="ghost"
            size="sm"
            label={effectiveDark ? "라이트 모드" : "다크 모드"}
            tooltip={effectiveDark ? "라이트 모드" : "다크 모드"}
            icon={<Icon icon={effectiveDark ? SunIcon : MoonIcon} />}
            onClick={onToggleTheme}
          />
          <Button variant="ghost" size="sm" label="종료" onClick={onRequestShutdown} />
        </HStack>
      }
    />
  );
}
