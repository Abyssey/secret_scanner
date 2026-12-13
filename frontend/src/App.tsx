import { useCallback, useEffect, useRef, useState } from "react";
import { AlertDialog } from "@astryxdesign/core/AlertDialog";
import { AppShell } from "@astryxdesign/core/AppShell";
import { Card } from "@astryxdesign/core/Card";
import { Center } from "@astryxdesign/core/Center";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Layout, LayoutContent, VStack } from "@astryxdesign/core/Layout";
import { useToast } from "@astryxdesign/core/Toast";
import { api } from "./api";
import { useColorMode } from "./colorMode";
import { ResultsSection } from "./components/ResultsSection";
import { ScanLaunchStage } from "./components/ScanLaunchStage";
import { ScanProgressStage } from "./components/ScanProgressStage";
import { ScanSummaryBar } from "./components/ScanSummaryBar";
import { ScannerTopNav } from "./components/ScannerTopNav";
import { VerifyBinaryDialog } from "./components/VerifyBinaryDialog";
import { formatCount } from "./format";
import type { AppInfo, ResultsTab, ScanPreset, ScanSnapshot } from "./types";

const IDLE_SNAPSHOT: ScanSnapshot = {
  status: "idle",
  scanned_files: 0,
  skipped_files: 0,
  elapsed_ms: 0,
  current_path: "",
  target_roots: [],
  findings: [],
  error_message: null,
  read_only_mode: true,
  offline_only: true,
};

const MIN_SWEEP_VISUAL_MS = 750;

export function App() {
  const { effectiveDark, toggleColorMode } = useColorMode();
  const showToast = useToast();

  const [appInfo, setAppInfo] = useState<AppInfo | null>(null);
  const [snapshot, setSnapshot] = useState<ScanSnapshot>(IDLE_SNAPSHOT);
  const [preset, setPreset] = useState<ScanPreset>("full_audit");
  const [customPaths, setCustomPaths] = useState("");
  const [keywords, setKeywords] = useState("");
  const [includeEncrypted, setIncludeEncrypted] = useState(true);
  const [includeTests, setIncludeTests] = useState(false);

  const [showSetup, setShowSetup] = useState(true);
  const [tab, setTab] = useState<ResultsTab>("unresolved");
  const [query, setQuery] = useState("");
  const [acknowledgedPaths, setAcknowledgedPaths] = useState<Set<string>>(() => new Set());
  const [expandedPaths, setExpandedPaths] = useState<Set<string>>(() => new Set());

  const [isProofOpen, setIsProofOpen] = useState(false);
  const [isShutdownOpen, setIsShutdownOpen] = useState(false);
  const [isTerminated, setIsTerminated] = useState(false);
  const [isSweepHolding, setIsSweepHolding] = useState(false);

  const pollTimerRef = useRef<number | null>(null);
  const sweepTimerRef = useRef<number | null>(null);
  const autoExpandedRunRef = useRef<boolean>(false);

  const stopPolling = useCallback(() => {
    if (pollTimerRef.current !== null) {
      window.clearInterval(pollTimerRef.current);
      pollTimerRef.current = null;
    }
  }, []);

  const refreshStatus = useCallback(async () => {
    try {
      const snap = await api.getStatus();
      setSnapshot(snap);
      if (snap.status !== "running") {
        stopPolling();
        if (snap.status !== "idle") {
          setShowSetup(false);
        }
        if (!autoExpandedRunRef.current && snap.findings.length > 0) {
          const firstActionable = snap.findings.find(
            (f) => f.category !== "manual_review_memo",
          );
          const target = firstActionable ?? snap.findings[0];
          if (target) {
            setExpandedPaths(new Set([target.path]));
            autoExpandedRunRef.current = true;
          }
        }
      }
    } catch (err) {
      stopPolling();
      showToast({
        type: "error",
        body: err instanceof Error ? err.message : "상태 조회 실패",
        uniqueID: "status-error",
      });
    }
  }, [stopPolling, showToast]);

  useEffect(() => {
    let active = true;
    api
      .getInfo()
      .then((info) => {
        if (!active) return;
        setAppInfo(info);
      })
      .catch((err) => {
        if (!active) return;
        showToast({
          type: "error",
          body: err instanceof Error ? err.message : "초기화 실패",
          uniqueID: "init-error",
        });
      });

    refreshStatus();

    return () => {
      active = false;
      stopPolling();
      if (sweepTimerRef.current !== null) {
        window.clearTimeout(sweepTimerRef.current);
      }
    };
  }, [refreshStatus, stopPolling, showToast]);

  const handleRecheck = useCallback(
    async (silentIfUnchanged: boolean) => {
      if (snapshot.status === "running" || snapshot.findings.length === 0) {
        return;
      }
      const prevRemoved = snapshot.findings.filter((f) => f.removed).length;
      try {
        const nextSnap = await api.recheck();
        setSnapshot(nextSnap);
        const nowRemoved = nextSnap.findings.filter((f) => f.removed).length;
        if (nowRemoved > prevRemoved) {
          showToast({
            body: `${formatCount(nowRemoved - prevRemoved)}건의 파일 삭제가 확인되었습니다.`,
            uniqueID: "recheck-info",
          });
        } else if (!silentIfUnchanged) {
          showToast({
            body: "파일 존재 여부를 다시 확인했습니다.",
            uniqueID: "recheck-info",
          });
        }
      } catch {
        // Ignore silent focus recheck failures
      }
    },
    [snapshot.status, snapshot.findings, showToast],
  );

  useEffect(() => {
    const onFocus = () => {
      void handleRecheck(true);
    };
    const onVisChange = () => {
      if (document.visibilityState === "visible") {
        void handleRecheck(true);
      }
    };
    window.addEventListener("focus", onFocus);
    document.addEventListener("visibilitychange", onVisChange);
    return () => {
      window.removeEventListener("focus", onFocus);
      document.removeEventListener("visibilitychange", onVisChange);
    };
  }, [handleRecheck]);

  const handleStart = async () => {
    const parsedPaths = customPaths
      .split(/\r?\n|,/)
      .map((s) => s.trim())
      .filter(Boolean);
    const parsedKeywords = keywords
      .split(/\r?\n|,/)
      .map((s) => s.trim())
      .filter(Boolean);

    if (preset === "custom_paths" && parsedPaths.length === 0) {
      showToast({
        type: "error",
        body: "점검할 폴더 또는 파일 경로를 입력해 주세요.",
        uniqueID: "custom-path-required",
      });
      return;
    }

    autoExpandedRunRef.current = false;
    setExpandedPaths(new Set());
    setAcknowledgedPaths(new Set());
    setTab("unresolved");
    setShowSetup(false);

    setIsSweepHolding(true);
    if (sweepTimerRef.current !== null) {
      window.clearTimeout(sweepTimerRef.current);
    }
    sweepTimerRef.current = window.setTimeout(() => {
      setIsSweepHolding(false);
    }, MIN_SWEEP_VISUAL_MS);

    try {
      await api.startScan({
        preset,
        custom_paths: parsedPaths,
        include_encrypted: includeEncrypted,
        custom_keywords: parsedKeywords,
        include_test_files: includeTests,
      });
      await refreshStatus();
      stopPolling();
      pollTimerRef.current = window.setInterval(() => {
        void refreshStatus();
      }, 150);
    } catch (err) {
      setIsSweepHolding(false);
      showToast({
        type: "error",
        body: err instanceof Error ? err.message : "점검 시작 실패",
        uniqueID: "start-error",
      });
    }
  };

  const handleCancel = async () => {
    setIsSweepHolding(false);
    try {
      await api.cancelScan();
      await refreshStatus();
    } catch (err) {
      showToast({
        type: "error",
        body: err instanceof Error ? err.message : "중지 요청 실패",
        uniqueID: "cancel-error",
      });
    }
  };

  const handleReveal = async (findingId: string) => {
    try {
      await api.revealPath(findingId);
      showToast({
        body: "탐색기에서 파일 위치를 열었습니다.",
        uniqueID: "reveal-ok",
      });
    } catch (err) {
      showToast({
        type: "error",
        body: err instanceof Error ? err.message : "파일 위치 열기 실패",
        uniqueID: "reveal-err",
      });
    }
  };

  const handleToggleAck = (path: string) => {
    setAcknowledgedPaths((prev) => {
      const next = new Set(prev);
      if (next.has(path)) {
        next.delete(path);
        showToast({ body: "미해결 상태로 되돌렸습니다.", uniqueID: "ack-toggle" });
      } else {
        next.add(path);
        showToast({ body: "해결됨으로 표시했습니다.", uniqueID: "ack-toggle" });
      }
      return next;
    });
  };

  const handleToggleExpand = (path: string) => {
    setExpandedPaths((prev) => {
      const next = new Set(prev);
      if (next.has(path)) next.delete(path);
      else next.add(path);
      return next;
    });
  };

  const handleCopyPath = async (path: string) => {
    try {
      await navigator.clipboard.writeText(path);
      showToast({ body: "파일 경로를 복사했습니다.", uniqueID: "copy-path" });
    } catch {
      showToast({ type: "error", body: "클립보드 복사 실패", uniqueID: "copy-path" });
    }
  };

  const handleConfirmShutdown = async () => {
    setIsShutdownOpen(false);
    stopPolling();
    try {
      await api.shutdown();
      setIsTerminated(true);
    } catch (err) {
      showToast({
        type: "error",
        body: err instanceof Error ? err.message : "종료 요청 실패",
        uniqueID: "shutdown-err",
      });
    }
  };

  const isVisuallyRunning = snapshot.status === "running" || isSweepHolding;
  const hasScanned = snapshot.status !== "idle";
  const showResultsView = !isVisuallyRunning && hasScanned && !showSetup;
  const isWsl = Boolean(appInfo?.is_wsl);
  const os = appInfo?.os || "";

  if (isTerminated) {
    return (
      <Center axis="both" minHeight={520} padding={6}>
        <Card padding={6} width={520} maxWidth="100%">
          <EmptyState
            title="안전하게 종료되었습니다"
            description="메모리에 있던 검사 데이터를 모두 비우고 로컬 서버를 닫았습니다. 이 창을 닫아도 됩니다."
          />
        </Card>
      </Center>
    );
  }

  return (
    <AppShell
      topNav={
        <ScannerTopNav
          effectiveDark={effectiveDark}
          onToggleTheme={toggleColorMode}
          onOpenProof={() => setIsProofOpen(true)}
          onRequestShutdown={() => setIsShutdownOpen(true)}
        />
      }
      mobileNav={false}
      variant="section"
      height={showResultsView ? "auto" : "fill"}
      contentPadding={0}
    >
      {isVisuallyRunning ? (
        <ScanProgressStage
          preset={preset}
          isWsl={isWsl}
          os={os}
          scannedFiles={snapshot.scanned_files}
          elapsedMs={snapshot.elapsed_ms}
          currentPath={snapshot.current_path}
          onCancel={() => void handleCancel()}
        />
      ) : !showResultsView ? (
        <ScanLaunchStage
          preset={preset}
          onPresetChange={setPreset}
          isWsl={isWsl}
          os={os}
          defaultCustomHint={appInfo?.default_custom_hint || ""}
          customPaths={customPaths}
          onCustomPathsChange={setCustomPaths}
          keywords={keywords}
          onKeywordsChange={setKeywords}
          includeEncrypted={includeEncrypted}
          onIncludeEncryptedChange={setIncludeEncrypted}
          includeTests={includeTests}
          onIncludeTestsChange={setIncludeTests}
          hasPreviousScan={hasScanned}
          onStart={() => void handleStart()}
          onBackToResults={() => setShowSetup(false)}
        />
      ) : (
        <Layout
          contentWidth={960}
          padding={5}
          height="auto"
          content={
            <LayoutContent>
              <VStack gap={4}>
                <ScanSummaryBar
                  preset={preset}
                  isWsl={isWsl}
                  os={os}
                  scannedFiles={snapshot.scanned_files}
                  elapsedMs={snapshot.elapsed_ms}
                  onChangeScope={() => setShowSetup(true)}
                  onRescan={() => void handleStart()}
                />
                <ResultsSection
                  snapshot={snapshot}
                  tab={tab}
                  onTabChange={setTab}
                  query={query}
                  onQueryChange={setQuery}
                  acknowledgedPaths={acknowledgedPaths}
                  expandedPaths={expandedPaths}
                  onToggleExpand={handleToggleExpand}
                  onReveal={(id) => void handleReveal(id)}
                  onToggleAck={handleToggleAck}
                  onCopyPath={(p) => void handleCopyPath(p)}
                  onRecheck={() => void handleRecheck(false)}
                />
              </VStack>
            </LayoutContent>
          }
        />
      )}

      <VerifyBinaryDialog
        isOpen={isProofOpen}
        onOpenChange={setIsProofOpen}
        appInfo={appInfo}
      />

      <AlertDialog
        isOpen={isShutdownOpen}
        onOpenChange={setIsShutdownOpen}
        title="점검을 종료할까요?"
        description="메모리의 검사 결과를 즉시 비우고 로컬 서버를 종료합니다."
        cancelLabel="취소"
        actionLabel="종료"
        actionVariant="destructive"
        onAction={() => void handleConfirmShutdown()}
      />
    </AppShell>
  );
}
