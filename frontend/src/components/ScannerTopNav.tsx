import { ShieldCheckIcon, SunIcon, MoonIcon } from "@heroicons/react/24/outline";
import { Button } from "@astryxdesign/core/Button";
import { Icon } from "@astryxdesign/core/Icon";
import { IconButton } from "@astryxdesign/core/IconButton";
import { HStack, StackItem } from "@astryxdesign/core/Layout";
import { Text } from "@astryxdesign/core/Text";
import { TopNav } from "@astryxdesign/core/TopNav";

interface ScannerTopNavProps {
  version?: string;
  effectiveDark: boolean;
  onToggleTheme: () => void;
  onRequestShutdown: () => void;
}

export function ScannerTopNav({
  version,
  effectiveDark,
  onToggleTheme,
  onRequestShutdown,
}: ScannerTopNavProps) {
  return (
    <TopNav
      label="상단 탐색"
      heading={
        <HStack gap={2} vAlign="center">
          <Icon icon={ShieldCheckIcon} color="accent" />
          <Text type="large" weight="semibold">
            Secret Scanner
          </Text>
          {version ? (
            <Text type="supporting" color="secondary" hasTabularNumbers>
              {`v${version}`}
            </Text>
          ) : null}
        </HStack>
      }
      endContent={
        <HStack gap={2} vAlign="center">
          <StackItem size="static" data-motion-role="icon-swap">
            <IconButton
              variant="ghost"
              size="sm"
              label={effectiveDark ? "라이트 모드" : "다크 모드"}
              tooltip={effectiveDark ? "라이트 모드" : "다크 모드"}
              icon={
                <Icon
                  key={effectiveDark ? "sun" : "moon"}
                  icon={effectiveDark ? SunIcon : MoonIcon}
                />
              }
              onClick={onToggleTheme}
            />
          </StackItem>
          <StackItem size="static" data-scanner-role="top-nav-exit">
            <Button variant="destructive" size="sm" label="종료" onClick={onRequestShutdown} />
          </StackItem>
        </HStack>
      }
    />
  );
}
