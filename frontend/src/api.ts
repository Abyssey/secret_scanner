import type { AppInfo, ScanSnapshot, ScanStartPayload } from "./types";

async function requestJson<T>(
  method: "GET" | "POST",
  path: string,
  body?: unknown,
): Promise<T> {
  const init: RequestInit = {
    method,
    credentials: "same-origin",
    headers: {
      "Content-Type": "application/json",
      "X-LSA-Client": "local-ui",
    },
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
  getInfo: () => requestJson<AppInfo>("GET", "/api/info"),
  getStatus: () => requestJson<ScanSnapshot>("GET", "/api/scan/status"),
  startScan: (payload: ScanStartPayload) =>
    requestJson<{ ok: boolean; message: string }>("POST", "/api/scan/start", payload),
  cancelScan: () =>
    requestJson<{ ok: boolean; message: string }>("POST", "/api/scan/cancel", {}),
  revealPath: (findingId: string) =>
    requestJson<{ ok: boolean; message: string }>("POST", "/api/reveal", {
      finding_id: findingId,
    }),
  openFile: (findingId: string) =>
    requestJson<{ ok: boolean; message: string }>("POST", "/api/open", {
      finding_id: findingId,
    }),
  recheck: () => requestJson<ScanSnapshot>("POST", "/api/recheck", {}),
  shutdown: () =>
    requestJson<{ ok: boolean; message: string }>("POST", "/api/shutdown", {}),
};
