import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { AlertDialog } from "@astryxdesign/core/AlertDialog";
import { AppShell } from "@astryxdesign/core/AppShell";
import { Card } from "@astryxdesign/core/Card";
import { Center } from "@astryxdesign/core/Center";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { useToast } from "@astryxdesign/core/Toast";
import { api } from "./api";
import { useColorMode } from "./colorMode";
import { ResultsSection } from "./components/ResultsSection";
import { ResultsSideNav } from "./components/ResultsSideNav";
import { ScanLaunchStage } from "./components/ScanLaunchStage";
import { ScanProgressStage } from "./components/ScanProgressStage";
import { ScannerTopNav } from "./components/ScannerTopNav";
import { VerifyBinaryDialog } from "./components/VerifyBinaryDialog";
import {
  buildZeroSecretReceipt,
  computeTabCounts,
  countCleanedFiles,
  formatCount,
  formatTargetRootsSummary,
  isResolvedFinding,
} from "./format";
import type {
  AppInfo,
  ResultsTab,
  ScanPreset,
  ScanSnapshot,
} from "./types";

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

const MIN_SWEEP_VISUAL_MS = 960;
const POLL_INTERVAL_MS = 160;
const RECHECK_COOLDOWN_MS = 1000;

function isAbortError(err: unknown): boolean {
  return err instanceof DOMException && err.name === "AbortError";
}

export function App() {
  const { effectiveDark, toggleColorMode } = useColorMode();
  const showToast = useToast();

  const [appInfo, setAppInfo] = useState<AppInfo | null>(null);
  const [snapshot, setSnapshot] = useState<ScanSnapshot>(IDLE_SNAPSHOT);
  const [preset, setPreset] = useState<ScanPreset>("full_audit");
  const [customPaths, setCustomPaths] = useState("");
  const [keywords, setKeywords] = useState("");
  const [includeEncrypted, setIncludeEncrypted] = useState(true);
  const [includePii, setIncludePii] = useState(true);
  const [includeTests, setIncludeTests] = useState(false);
  const [includeWideMemo, setIncludeWideMemo] = useState(false);

  const [showSetup, setShowSetup] = useState(true);
  const [tab, setTab] = useState<ResultsTab>("unresolved");
  const [query, setQuery] = useState("");
  const [selectedPath, setSelectedPath] = useState<string | null>(null);

  const [isProofOpen, setIsProofOpen] = useState(false);
  const [isShutdownOpen, setIsShutdownOpen] = useState(false);
  const [isTerminated, setIsTerminated] = useState(false);
  const [isSweepHolding, setIsSweepHolding] = useState(false);

  const mountedRef = useRef(true);
  const pollTimerRef = useRef<number | null>(null);
  const pollAbortRef = useRef<AbortController | null>(null);
  const sweepTimerRef = useRef<number | null>(null);
  const scanGenRef = useRef(0);
  const recheckInFlightRef = useRef(false);
  const recheckAbortRef = useRef<AbortController | null>(null);
  const lastRecheckAtRef = useRef(0);
  const snapshotRef = useRef<ScanSnapshot>(IDLE_SNAPSHOT);
  snapshotRef.current = snapshot;

  const clearSweepTimer = useCallback(() => {
    if (sweepTimerRef.current !== null) {
      window.clearTimeout(sweepTimerRef.current);
      sweepTimerRef.current = null;
    }
  }, []);

  const stopPolling = useCallback(() => {
    if (pollTimerRef.current !== null) {
      window.clearTimeout(pollTimerRef.current);
      pollTimerRef.current = null;
    }
    if (pollAbortRef.current !== null) {
      pollAbortRef.current.abort();
      pollAbortRef.current = null;
    }
    if (recheckAbortRef.current !== null) {
      recheckAbortRef.current.abort();
      recheckAbortRef.current = null;
    }
    recheckInFlightRef.current = false;
  }, []);

  const pollStatusLoop = useCallback(
    async (gen: number) => {
      if (!mountedRef.current || scanGenRef.current !== gen) {
        return;
      }
      if (pollAbortRef.current !== null) {
        pollAbortRef.current.abort();
      }
      const controller = new AbortController();
      pollAbortRef.current = controller;

      try {
        const snap = await api.getStatus(controller.signal);
        if (!mountedRef.current || scanGenRef.current !== gen) {
          return;
        }
        setSnapshot(snap);
        if (snap.status === "running") {
          pollTimerRef.current = window.setTimeout(() => {
            void pollStatusLoop(gen);
          }, POLL_INTERVAL_MS);
        } else {
          pollAbortRef.current = null;
          if (snap.status !== "idle") {
            setShowSetup(false);
          }
        }
      } catch (err) {
        if (isAbortError(err) || !mountedRef.current || scanGenRef.current !== gen) {
          return;
        }
        stopPolling();
        clearSweepTimer();
        setIsSweepHolding(false);
        showToast({
          type: "error",
          body: err instanceof Error ? err.message : "상태 조회 실패",
          uniqueID: "status-error",
        });
      }
    },
    [clearSweepTimer, showToast, stopPolling],
  );

  useEffect(() => {
    mountedRef.current = true;
    const initController = new AbortController();

    api
      .getInfo(initController.signal)
      .then((info) => {
        if (!mountedRef.current) return;
        setAppInfo(info);
      })
      .catch((err) => {
        if (isAbortError(err) || !mountedRef.current) return;
        showToast({
          type: "error",
          body: err instanceof Error ? err.message : "초기화 실패",
          uniqueID: "init-error",
        });
      });

    const gen = ++scanGenRef.current;
    void pollStatusLoop(gen);

    return () => {
      mountedRef.current = false;
      initController.abort();
      stopPolling();
      clearSweepTimer();
    };
  }, [clearSweepTimer, pollStatusLoop, showToast, stopPolling]);

  const handleRecheck = useCallback(async () => {
    const cur = snapshotRef.current;
    if (cur.status === "running" || cur.findings.length === 0) {
      return;
    }
    const now = Date.now();
    if (recheckInFlightRef.current || now - lastRecheckAtRef.current < RECHECK_COOLDOWN_MS) {
      return;
    }
    recheckInFlightRef.current = true;
    lastRecheckAtRef.current = now;
    if (recheckAbortRef.current !== null) {
      recheckAbortRef.current.abort();
    }
    const controller = new AbortController();
    recheckAbortRef.current = controller;
    const prevRemoved = cur.findings.filter((f) => f.removed).length;
    const gen = scanGenRef.current;
    try {
      const nextSnap = await api.recheck(controller.signal);
      if (!mountedRef.current || scanGenRef.current !== gen) {
        return;
      }
      setSnapshot(nextSnap);
      const nowRemoved = nextSnap.findings.filter((f) => f.removed).length;
      if (nowRemoved > prevRemoved) {
        showToast({
          body: `${formatCount(nowRemoved - prevRemoved)}건의 항목 정리가 확인되어 목록에 반영했습니다.`,
          uniqueID: "recheck-info",
        });
      }
    } catch {
      // Ignore silent focus or aborted recheck failures
    } finally {
      if (recheckAbortRef.current === controller) {
        recheckAbortRef.current = null;
      }
      recheckInFlightRef.current = false;
    }
  }, [showToast]);

  useEffect(() => {
    const onFocus = () => {
      void handleRecheck();
    };
    const onVisChange = () => {
      if (document.visibilityState === "visible") {
        void handleRecheck();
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

    stopPolling();
    clearSweepTimer();
    const gen = ++scanGenRef.current;

    setSelectedPath(null);
    setQuery("");
    setTab("unresolved");
    setShowSetup(false);
    setSnapshot((prev) => ({
      ...IDLE_SNAPSHOT,
      status: "running",
      target_roots: prev.target_roots,
    }));

    setIsSweepHolding(true);
    sweepTimerRef.current = window.setTimeout(() => {
      sweepTimerRef.current = null;
      if (mountedRef.current) {
        setIsSweepHolding(false);
      }
    }, MIN_SWEEP_VISUAL_MS);

    try {
      await api.startScan({
        preset,
        custom_paths: parsedPaths,
        include_encrypted: includeEncrypted,
        include_pii: includePii,
        custom_keywords: parsedKeywords,
        include_test_files: includeTests,
        include_wide_memo: includeWideMemo,
      });
      if (!mountedRef.current || scanGenRef.current !== gen) {
        return;
      }
      await pollStatusLoop(gen);
    } catch (err) {
      if (isAbortError(err) || !mountedRef.current || scanGenRef.current !== gen) {
        return;
      }
      clearSweepTimer();
      setIsSweepHolding(false);
      showToast({
        type: "error",
        body: err instanceof Error ? err.message : "점검 시작 실패",
        uniqueID: "start-error",
      });
    }
  };

  const handleCancel = async () => {
    stopPolling();
    clearSweepTimer();
    setIsSweepHolding(false);
    const gen = ++scanGenRef.current;
    try {
      await api.cancelScan();
      await pollStatusLoop(gen);
    } catch (err) {
      if (isAbortError(err) || !mountedRef.current) {
        return;
      }
      showToast({
        type: "error",
        body: err instanceof Error ? err.message : "중지 요청 실패",
        uniqueID: "cancel-error",
      });
    }
  };

  const handleOpenFile = useCallback(
    async (findingId: string) => {
      try {
        const res = await api.openFile(findingId);
        showToast({
          body: res.message || "파일을 열었습니다.",
          uniqueID: "open-ok",
        });
      } catch (err) {
        showToast({
          type: "error",
          body: err instanceof Error ? err.message : "파일 열기 실패",
          uniqueID: "open-err",
        });
      }
    },
    [showToast],
  );

  const handleReveal = useCallback(
    async (findingId: string) => {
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
    },
    [showToast],
  );

  const handleCopyPath = useCallback(
    async (path: string) => {
      try {
        await navigator.clipboard.writeText(path);
        showToast({ body: "파일 경로를 복사했습니다.", uniqueID: "copy-path" });
      } catch {
        showToast({ type: "error", body: "클립보드 복사 실패", uniqueID: "copy-path" });
      }
    },
    [showToast],
  );

  const handleCopyReceipt = useCallback(
    async (scopeLabel: string) => {
      const receipt = buildZeroSecretReceipt({
        scopeLabel,
        snapshot: snapshotRef.current,
        binarySha256: appInfo?.safety_proof.binary_sha256,
        version: appInfo?.version,
      });
      try {
        await navigator.clipboard.writeText(receipt);
        showToast({
          body: "점검 요약을 복사했습니다 (경로·계정 정보 제외).",
          uniqueID: "copy-receipt",
        });
      } catch {
        showToast({ type: "error", body: "클립보드 복사 실패", uniqueID: "copy-receipt" });
      }
    },
    [appInfo?.safety_proof.binary_sha256, appInfo?.version, showToast],
  );

  const handleConfirmShutdown = async () => {
    setIsShutdownOpen(false);
    stopPolling();
    clearSweepTimer();
    setIsSweepHolding(false);
    ++scanGenRef.current;
    try {
      await api.shutdown();
      setSnapshot(IDLE_SNAPSHOT);
      setQuery("");
      setKeywords("");
      setCustomPaths("");
      setSelectedPath(null);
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
  const showWslLabel = isWsl || os === "windows";
  const scopeLabel =
    preset === "full_audit"
      ? "전체 검사"
      : preset === "wsl_environment"
        ? showWslLabel
          ? "WSL 환경 검사"
          : "개발·접속 설정"
        : "특정 경로";
  const rootsSummary = useMemo(
    () => formatTargetRootsSummary(snapshot.target_roots),
    [snapshot.target_roots],
  );
  const tabCounts = useMemo(
    () => computeTabCounts(snapshot.findings),
    [snapshot.findings],
  );
  const unresolvedPairedFiles = useMemo(
    () =>
      new Set(
        snapshot.findings
          .filter((f) => Boolean(f.paired_id) && !isResolvedFinding(f))
          .map((f) => f.path),
      ).size,
    [snapshot.findings],
  );
  const cleanedFileCount = useMemo(
    () => countCleanedFiles(snapshot.findings),
    [snapshot.findings],
  );

  const handleTabChange = useCallback((next: ResultsTab) => {
    setTab(next);
  }, []);

  const handleShowSetup = useCallback(() => {
    setShowSetup(true);
  }, []);

  const startFnRef = useRef(handleStart);
  startFnRef.current = handleStart;
  const handleRescan = useCallback(() => {
    void startFnRef.current();
  }, []);

  const handleOpenFileStable = useCallback(
    (id: string) => {
      void handleOpenFile(id);
    },
    [handleOpenFile],
  );

  const handleRevealStable = useCallback(
    (id: string) => {
      void handleReveal(id);
    },
    [handleReveal],
  );

  const handleCopyPathStable = useCallback(
    (path: string) => {
      void handleCopyPath(path);
    },
    [handleCopyPath],
  );

  const handleCopyReceiptStable = useCallback(
    (scope: string) => {
      void handleCopyReceipt(scope);
    },
    [handleCopyReceipt],
  );

  const fullAuditRoots =
    appInfo?.preset_previews.find((p) => p.preset === "full_audit")?.sample_paths || [];
  const wslRoots =
    appInfo?.preset_previews.find((p) => p.preset === "wsl_environment")?.sample_paths || [];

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
          version={appInfo?.version}
          effectiveDark={effectiveDark}
          onToggleTheme={toggleColorMode}
          onRequestShutdown={() => setIsShutdownOpen(true)}
        />
      }
      sideNav={
        showResultsView ? (
          <ResultsSideNav
            counts={tabCounts}
            unresolvedPairedFiles={unresolvedPairedFiles}
            cleanedFileCount={cleanedFileCount}
            scannedFiles={snapshot.scanned_files}
            scopeLabel={scopeLabel}
            rootsSummary={rootsSummary}
            tab={tab}
            onTabChange={handleTabChange}
            onChangeScope={handleShowSetup}
            onRescan={handleRescan}
          />
        ) : undefined
      }
      mobileNav={false}
      variant={showResultsView ? "section" : "wash"}
      height="fill"
      contentPadding={0}
    >
      {isVisuallyRunning ? (
        <ScanProgressStage
          preset={preset}
          isWsl={isWsl}
          os={os}
          targetRoots={snapshot.target_roots}
          scannedFiles={snapshot.scanned_files}
          elapsedMs={snapshot.elapsed_ms}
          currentPath={snapshot.current_path}
          isHotkeyDisabled={isProofOpen || isShutdownOpen}
          onCancel={() => void handleCancel()}
        />
      ) : !showResultsView ? (
        <ScanLaunchStage
          preset={preset}
          onPresetChange={setPreset}
          isWsl={isWsl}
          os={os}
          fullAuditRoots={fullAuditRoots}
          wslRoots={wslRoots}
          defaultCustomHint={appInfo?.default_custom_hint || ""}
          customPaths={customPaths}
          onCustomPathsChange={setCustomPaths}
          keywords={keywords}
          onKeywordsChange={setKeywords}
          includeEncrypted={includeEncrypted}
          onIncludeEncryptedChange={setIncludeEncrypted}
          includePii={includePii}
          onIncludePiiChange={setIncludePii}
          includeTests={includeTests}
          onIncludeTestsChange={setIncludeTests}
          includeWideMemo={includeWideMemo}
          onIncludeWideMemoChange={setIncludeWideMemo}
          hasPreviousScan={hasScanned}
          isHotkeyDisabled={isProofOpen || isShutdownOpen}
          onStart={() => void handleStart()}
          onBackToResults={() => setShowSetup(false)}
          onOpenProof={() => setIsProofOpen(true)}
        />
      ) : (
        <ResultsSection
          snapshot={snapshot}
          preset={preset}
          isWsl={isWsl}
          os={os}
          tab={tab}
          onTabChange={handleTabChange}
          query={query}
          onQueryChange={setQuery}
          selectedPath={selectedPath}
          onSelectPath={setSelectedPath}
          tabCounts={tabCounts}
          cleanedFileCount={cleanedFileCount}
          isHotkeyDisabled={isProofOpen || isShutdownOpen}
          onOpenFile={handleOpenFileStable}
          onReveal={handleRevealStable}
          onCopyPath={handleCopyPathStable}
          onCopyReceipt={handleCopyReceiptStable}
          onChangeScope={handleShowSetup}
          onRescan={handleRescan}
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
