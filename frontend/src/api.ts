import type { AppInfo, ScanSnapshot, ScanStartPayload } from "./types";

async function requestJson<T>(
  method: "GET" | "POST",
  path: string,
  body?: unknown,
  signal?: AbortSignal,
): Promise<T> {
  const init: RequestInit = {
    method,
    credentials: "same-origin",
    headers: {
      "Content-Type": "application/json",
      "X-Secret-Scanner-Client": "local-ui",
    },
    signal,
  };
  if (body !== undefined) {
    init.body = JSON.stringify(body);
  }
  const res = await fetch(path, init);
  const data = (await res.json().catch(() => ({}))) as { error?: string } & T;
  if (!res.ok) {
    throw new Error(data.error || `HTTP ${res.status}`);
  }
  return data;
}

export const api = {
  getInfo: (signal?: AbortSignal) => requestJson<AppInfo>("GET", "/api/info", undefined, signal),
  getStatus: (signal?: AbortSignal) =>
    requestJson<ScanSnapshot>("GET", "/api/scan/status", undefined, signal),
  startScan: (payload: ScanStartPayload, signal?: AbortSignal) =>
    requestJson<{ ok: boolean; message: string }>("POST", "/api/scan/start", payload, signal),
  cancelScan: (signal?: AbortSignal) =>
    requestJson<{ ok: boolean; message: string }>("POST", "/api/scan/cancel", {}, signal),
  revealPath: (findingId: string) =>
    requestJson<{ ok: boolean; message: string }>("POST", "/api/reveal", {
      finding_id: findingId,
    }),
  openFile: (findingId: string) =>
    requestJson<{ ok: boolean; message: string }>("POST", "/api/open", {
      finding_id: findingId,
    }),
  recheck: (signal?: AbortSignal) =>
    requestJson<ScanSnapshot>("POST", "/api/recheck", {}, signal),
  shutdown: () =>
    requestJson<{ ok: boolean; message: string }>("POST", "/api/shutdown", {}),
};
