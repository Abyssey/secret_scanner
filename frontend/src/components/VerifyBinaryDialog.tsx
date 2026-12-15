import { CodeBlock } from "@astryxdesign/core/CodeBlock";
import { Dialog, DialogHeader } from "@astryxdesign/core/Dialog";
import { Layout, LayoutContent, VStack } from "@astryxdesign/core/Layout";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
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
    <Dialog isOpen={isOpen} onOpenChange={onOpenChange} width={620}>
      <Layout
        height="auto"
        header={<DialogHeader title="오프라인 · 읽기 전용 검증" onOpenChange={onOpenChange} />}
        content={
          <LayoutContent>
            <VStack gap={4}>
              <MetadataList label={{ position: "start", width: 120 }}>
                <MetadataListItem label="버전">
                  <Text type="body" hasTabularNumbers>
                    {appInfo
                      ? `Secret Scanner v${appInfo.version} (${appInfo.os}/${appInfo.arch})`
                      : "-"}
                  </Text>
                </MetadataListItem>
                <MetadataListItem label="외부 네트워크">
                  <Text type="body">
                    {proof && !proof.outbound_network_compiled
                      ? "차단됨 (connect · HTTP · DNS 미포함)"
                      : "미확인"}
                  </Text>
                </MetadataListItem>
                <MetadataListItem label="파일 쓰기·삭제">
                  <Text type="body">
                    {proof && !proof.file_delete_write_compiled
                      ? "불가 (읽기 전용 빌드)"
                      : "미확인"}
                  </Text>
                </MetadataListItem>
                <MetadataListItem label="메모리 보호">
                  <Text type="body">
                    {proof?.memory_zeroization ? "사용 (Zeroize 즉시 소거)" : "미사용"}
                  </Text>
                </MetadataListItem>
                <MetadataListItem label="로컬 바인딩">
                  <Text type="code" color="secondary">
                    {proof ? `${proof.bound_address} (127.0.0.1 루프백 전용)` : "-"}
                  </Text>
                </MetadataListItem>
                <MetadataListItem label="실행 파일">
                  <Text type="code" color="secondary" wordBreak="break-word">
                    {proof?.binary_path || "-"}
                  </Text>
                </MetadataListItem>
                <MetadataListItem label="크기 · PID">
                  <Text type="supporting" color="secondary" hasTabularNumbers>
                    {proof
                      ? `${formatBytes(proof.binary_size_bytes)} · PID ${formatCount(proof.pid)}`
                      : "-"}
                  </Text>
                </MetadataListItem>
              </MetadataList>

              <CodeBlock
                title="실행 파일 SHA-256"
                code={proof?.binary_sha256 || "-"}
                language="plaintext"
                hasLanguageLabel={false}
                isWrapped
                width="100%"
                size="sm"
              />
            </VStack>
          </LayoutContent>
        }
      />
    </Dialog>
  );
}
