"use client";

import { Globe2 } from "lucide-react";
import { Pagination } from "@/components/Pagination";
import { useCallback, useEffect, useState } from "react";
import { useRouter } from "next/navigation";
import { NavRail } from "@/components/NavRail";
import type { EngagementSummary } from "@/lib/types";

const PAGE_SIZE = 20;

export default function CustomersPage() {
  const router = useRouter();
  const [engagements, setEngagements]       = useState<EngagementSummary[]>([]);
  const [engagementsEnabled, setEngagementsEnabled] = useState(false);
  const [loading, setLoading]               = useState(true);
  const [error, setError]                   = useState("");
  const [page, setPage]                     = useState(1);

  const load = useCallback(async (showLoading = true) => {
    if (showLoading) setLoading(true);
    setError("");
    try {
      const res     = await fetch("/api/engagements", { cache: "no-store" });
      if (res.status === 401) return redirectToLogin();
      const payload = (await res.json().catch(() => ({}))) as {
        enabled?: boolean;
        engagements?: EngagementSummary[];
        error?: string;
        message?: string;
      };
      if (!res.ok) throw new Error(payload.error ?? payload.message ?? "Could not load jobs");
      setEngagementsEnabled(Boolean(payload.enabled));
      setEngagements(Array.isArray(payload.engagements) ? payload.engagements : []);
      setPage(1);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not load jobs");
      setEngagementsEnabled(false);
      setEngagements([]);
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

  const totalPages = Math.max(1, Math.ceil(engagements.length / PAGE_SIZE));
  const pageItems  = engagements.slice((page - 1) * PAGE_SIZE, page * PAGE_SIZE);

  function openCustomer(id: string) {
    router.push(`/customers/${id}`);
  }

  return (
    <main className="appShell">
      <NavRail />

      <section className="workbench">
        <div className="surface" style={{ marginTop: 18 }}>
          <div className="surfaceHeader">
            <div>
              <h2>Jobs</h2>
              <span>
                {error
                  ? "Could not load jobs"
                  : engagementsEnabled
                    ? `${engagements.length} job(s) - page ${page} of ${totalPages}`
                    : "Persistence unavailable"}
              </span>
            </div>
            <button className="iconButton" onClick={() => void load()} title="Refresh" type="button">
              <Globe2 size={17} aria-hidden="true" />
            </button>
          </div>

          {loading && <div className="mutedBlock">Loading...</div>}

          {!loading && error && (
            <div className="mutedBlock">{error}</div>
          )}

          {!loading && !error && !engagementsEnabled && (
            <div className="mutedBlock">Job tracking requires a PostgreSQL connection.</div>
          )}

          {!loading && !error && engagementsEnabled && (
            <>
              <div className="mutedText" style={{ marginBottom: 8 }}>
                A job is one website. Open it to see every bug found across all its scans,
                deduplicated so a recurring issue only shows once.
              </div>

              <div className="historyHead">
                <span>Job</span>
                <span>Engagement</span>
                <span>Scans</span>
                <span>Bugs</span>
                <span>Updated</span>
              </div>

              {pageItems.map((engagement) => (
                <button
                  className="historyFullRecord"
                  key={engagement.id}
                  onClick={() => openCustomer(engagement.id)}
                  title="Open this customer to view aggregated, deduplicated findings"
                  type="button"
                >
                  <span>{engagement.customerName}</span>
                  <span className="mutedText">{engagement.engagementName}</span>
                  <span className="mutedText">{engagement.scanCount}</span>
                  <span className="mutedText">{engagement.totalFindings}</span>
                  <span className="mutedText">{formatTime(engagement.updatedAt)}</span>
                </button>
              ))}

              {engagements.length === 0 && (
                <div className="mutedBlock">
                  No jobs yet. Start a scan and this page will group repeat scans by website.
                </div>
              )}

              <Pagination
                page={page}
                totalPages={totalPages}
                total={engagements.length}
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

function formatTime(value: string) {
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return "-";
  return d.toLocaleString();
}
function redirectToLogin() {
  const from = `${window.location.pathname}${window.location.search}`;
  window.location.replace(`/login?from=${encodeURIComponent(from)}`);
}
