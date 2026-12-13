import { Badge } from "@astryxdesign/core/Badge";
import { CodeBlock } from "@astryxdesign/core/CodeBlock";
import { Dialog, DialogHeader } from "@astryxdesign/core/Dialog";
import { HStack, Layout, LayoutContent, VStack } from "@astryxdesign/core/Layout";
import { Text } from "@astryxdesign/core/Text";
import { formatBytes, formatCount } from "@/format";
import type { AppInfo } from "@/types";

interface VerifyBinaryDialogProps {
  isOpen: boolean;
  onOpenChange: (open: boolean) => void;
  appInfo: AppInfo | null;
}

export function VerifyBinaryDialog({
  isOpen,
  onOpenChange,
  appInfo,
}: VerifyBinaryDialogProps) {
  const proof = appInfo?.safety_proof;

  return (
    <Dialog isOpen={isOpen} onOpenChange={onOpenChange} width={520}>
      <Layout
        height="auto"
        header={<DialogHeader title="오프라인 · 읽기 전용 검증" onOpenChange={onOpenChange} />}
        content={
          <LayoutContent>
            <VStack gap={3}>
              <HStack gap={2} wrap="wrap">
                <Badge
                  variant={proof && !proof.outbound_network_compiled ? "green" : "error"}
                  label="외부 네트워크 전송 0%"
                />
                <Badge
                  variant={proof && !proof.file_delete_write_compiled ? "green" : "error"}
                  label="자동 삭제·쓰기 불가"
                />
                <Badge
                  variant={proof?.memory_zeroization ? "green" : "neutral"}
                  label="메모리 즉시 소거"
                />
              </HStack>

              <VStack gap={1}>
                <Text type="label" weight="semibold">
                  로컬 실행 주소
                </Text>
                <Text type="code" color="secondary">
                  {proof ? `${proof.bound_address} (127.0.0.1 루프백 전용)` : "-"}
                </Text>
              </VStack>

              <VStack gap={1}>
                <Text type="label" weight="semibold">
                  실행 파일 정보
                </Text>
                <Text type="supporting" color="secondary" hasTabularNumbers>
                  {proof
                    ? `PID ${formatCount(proof.pid)} · ${formatBytes(proof.binary_size_bytes)} · ${proof.binary_path}`
                    : "-"}
                </Text>
              </VStack>

              <CodeBlock
                title="실행 파일 SHA-256"
                code={proof?.binary_sha256 || "-"}
                language="plaintext"
                hasLanguageLabel={false}
                size="sm"
              />
            </VStack>
          </LayoutContent>
        }
      />
    </Dialog>
  );
}
