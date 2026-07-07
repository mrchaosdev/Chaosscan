"use client";

import { Activity } from "lucide-react";
import { Pagination } from "@/components/Pagination";
import { useCallback, useEffect, useState } from "react";
import { useRouter } from "next/navigation";
import { NavRail } from "@/components/NavRail";
import { riskFromCounts, riskToneClass } from "@/lib/risk";
import type { ScanHistoryResponse, ScanRunSummary } from "@/lib/types";

const PAGE_SIZE = 20;

export default function HistoryPage() {
  const router = useRouter();
  const [history, setHistory]               = useState<ScanRunSummary[]>([]);
  const [historyEnabled, setHistoryEnabled] = useState(false);
  const [loading, setLoading]               = useState(true);
  const [page, setPage]                     = useState(1);

  const load = useCallback(async (showLoading = true) => {
    if (showLoading) setLoading(true);
    try {
      const res     = await fetch("/api/scans", { cache: "no-store" });
      if (res.status === 401) return redirectToLogin();
      if (!res.ok) throw new Error("Could not load scans");
      const payload = (await res.json()) as ScanHistoryResponse;
      setHistoryEnabled(Boolean(payload.enabled));
      setHistory(Array.isArray(payload.scans) ? payload.scans : []);
      setPage(1);
    } catch {
      setHistoryEnabled(false);
      setHistory([]);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    const timer = window.setTimeout(() => {
      void load(false);
    }, 0);
    return () => window.clearTimeout(timer);
  }, [load]);

  const totalPages = Math.max(1, Math.ceil(history.length / PAGE_SIZE));
  const pageItems  = history.slice((page - 1) * PAGE_SIZE, page * PAGE_SIZE);

  function openScan(id: string) {
    router.push(`/?scan=${id}`);
  }

  return (
    <main className="appShell">
      <NavRail />

      <section className="workbench">
        <div className="surface" style={{ marginTop: 18 }}>
          <div className="surfaceHeader">
            <div>
              <h2>Scan History</h2>
              <span>
                {historyEnabled
                  ? `${history.length} saved scans · page ${page} of ${totalPages}`
                  : "Persistence unavailable"}
              </span>
            </div>
            <button className="iconButton" onClick={() => void load()} title="Refresh" type="button">
              <Activity size={17} aria-hidden="true" />
            </button>
          </div>

          {loading && <div className="mutedBlock">Loading…</div>}

          {!loading && !historyEnabled && (
            <div className="mutedBlock">History requires a PostgreSQL connection.</div>
          )}

          {!loading && historyEnabled && (
            <>
              <div className="mutedText" style={{ marginBottom: 8 }}>
                Open a scan to review findings and update workflow status, assignee, or remediation notes.
              </div>

              <div className="historyHead">
                <span>Target</span>
                <span>Status</span>
                <span>Risk</span>
                <span>Duration</span>
                <span>Findings</span>
                <span>Date</span>
              </div>

              {pageItems.map((scan) => (
                <button
                  className="historyFullRecord"
                  key={scan.id}
                  onClick={() => openScan(scan.id)}
                  title="Open this scan to view findings and update workflow status"
                  type="button"
                >
                  <code>{scan.targetUrl}</code>
                  <span className={`scanStatusBadge ${scan.status}`}>{scan.status}</span>
                  <HistoryRisk scan={scan} />
                  <span className="mutedText">{durationBetween(scan.startedAt, scan.finishedAt)}</span>
                  <div className="historyCounts">
                    <span className="highCount">{scan.criticalCount + scan.highCount}</span>
                    <span className="mediumCount">{scan.mediumCount}</span>
                    <span className="lowCount">{scan.lowCount}</span>
                  </div>
                  <span className="mutedText">{formatTime(scan.finishedAt ?? scan.createdAt)}</span>
                </button>
              ))}

              {history.length === 0 && (
                <div className="mutedBlock">No saved scans yet. Run a scan to get started.</div>
              )}

              <Pagination
                page={page}
                totalPages={totalPages}
                total={history.length}
                pageSize={PAGE_SIZE}
                onChange={setPage}
              />
            </>
          )}
        </div>
      </section>
    </main>
  );
}

function HistoryRisk({ scan }: { scan: ScanRunSummary }) {
  const risk = riskFromCounts({
    criticalCount: scan.criticalCount,
    highCount: scan.highCount,
    mediumCount: scan.mediumCount,
    lowCount: scan.lowCount,
    findingCount: scan.findingCount
  });
  return <span className={`riskBadge ${riskToneClass(risk.level)}`}>{risk.label}</span>;
}

function durationBetween(start: string | null, end: string | null) {
  if (!start || !end) return "—";
  const s = new Date(start).getTime();
  const e = new Date(end).getTime();
  if (Number.isNaN(s) || Number.isNaN(e)) return "—";
  const sec = Math.max(0, Math.round((e - s) / 1000));
  if (sec < 60) return `${sec}s`;
  return `${Math.floor(sec / 60)}m ${sec % 60}s`;
}

function formatTime(value: string) {
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return "—";
  return d.toLocaleString();
}
function redirectToLogin() {
  const from = `${window.location.pathname}${window.location.search}`;
  window.location.replace(`/login?from=${encodeURIComponent(from)}`);
}
