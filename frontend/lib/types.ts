export type Severity = "critical" | "high" | "medium" | "low" | "info" | string;

export type ScanFinding = {
  id: string;
  instanceId?: string;
  title: string;
  severity: Severity;
  confidence: string;
  url: string;
  parameter: string | null;
  location: string;
  evidence: string;
  remediation: string;
  references: string[];
  workflowStatus?: string;
  assignee?: string | null;
  remediationNotes?: string | null;
  fixedAt?: string | null;
  retestStatus?: string | null;
  evidenceRequest?: string | null;
  evidenceResponse?: string | null;
};

export type ScannedPage = {
  url: string;
  status: number;
  title: string;
  links: number;
  forms: number;
};

export type ScanReport = {
  scanId?: string;
  target: string;
  startedAt: string;
  finishedAt: string;
  options: {
    maxPages: number;
    activeChecks: boolean;
    engine?: string;
  };
  pages: ScannedPage[];
  findings: ScanFinding[];
};

export type ScanRunSummary = {
  id: string;
  targetUrl: string;
  createdBy?: string | null;
  engagementId?: string | null;
  customerName?: string | null;
  engagementName?: string | null;
  authorizedBy?: string | null;
  status: string;
  scanEngine?: string;
  activeChecks: boolean;
  maxPages: number;
  progressPercent?: number;
  progressPhase?: string;
  pagesSeen?: number;
  estimatedTotalPages?: number;
  progressMessage?: string | null;
  lastProgressAt?: string | null;
  findingCount: number;
  criticalCount: number;
  highCount: number;
  mediumCount: number;
  lowCount: number;
  errorMessage?: string | null;
  startedAt: string | null;
  finishedAt: string | null;
  queuedAt?: string | null;
  createdAt: string;
  updatedAt?: string;
};

export type ScanHistoryResponse = {
  enabled: boolean;
  scans: ScanRunSummary[];
};

export type StoredScanReport = {
  id: string;
  targetUrl: string;
  engagementId?: string | null;
  customerName?: string | null;
  engagementName?: string | null;
  authorizedBy?: string | null;
  scopeHosts?: string[];
  authorized?: boolean;
  status: string;
  scanEngine?: string;
  options: {
    maxPages: number;
    activeChecks: boolean;
    engine?: string;
  };
  pages: ScannedPage[];
  findings: ScanFinding[];
  externalEvidenceSources?: ExternalEvidenceSource[];
  progressPercent?: number;
  progressPhase?: string;
  pagesSeen?: number;
  estimatedTotalPages?: number;
  progressMessage?: string | null;
  lastProgressAt?: string | null;
  errorMessage?: string | null;
  progressLog?: ScanProgressLog[];
  startedAt: string | null;
  finishedAt: string | null;
  queuedAt?: string | null;
  createdAt: string;
  updatedAt?: string;
};

export type ExternalEvidenceSource = {
  id: string;
  toolId: string;
  toolName: string;
  fileName?: string | null;
  submittedFindingCount: number;
  insertedFindingCount: number;
  warningCount: number;
  warnings: string[];
  createdBy?: string | null;
  createdAt: string;
};

export type ScanProgressLog = {
  id: string;
  phase: string;
  percent: number;
  pagesSeen: number;
  estimatedTotalPages: number;
  message: string;
  createdAt: string;
};

export type ScanJobResponse = {
  scanId: string;
  status: string;
  target: string;
  options: {
    maxPages: number;
    activeChecks: boolean;
    engine?: string;
  };
};

export type EngagementSummary = {
  id: string;
  customerName: string;
  engagementName: string;
  authorizedBy?: string | null;
  scopeHosts: string[];
  status: string;
  notes?: string | null;
  createdAt: string;
  updatedAt: string;
  scanCount: number;
  totalFindings: number;
};

export type AggregatedFinding = ScanFinding & {
  instanceId: string;
  instanceScanId: string;
  occurrenceCount: number;
  firstSeenAt: string;
  lastSeenAt: string;
  scanIds: string[];
  /** "new" | "recurring" | "fixed" vs the most recent completed scan, or
   * undefined if the job has fewer than two completed scans to compare. */
  comparisonStatus?: "new" | "recurring" | "fixed";
};

export type EngagementDetail = {
  engagement: EngagementSummary;
  scans: ScanRunSummary[];
  findings: AggregatedFinding[];
};

export type Rule = {
  id: string;
  title: string;
  enabled: boolean;
  mode: "passive" | "active";
  check: string;
  severity: Severity;
  confidence?: string;
  params: Record<string, unknown>;
  remediation: string;
  references: string[];
};

export type RuleSet = {
  name: string;
  version: string;
  rules: Rule[];
};

export type LoginConfigInput = {
  loginUrl: string;
  method: "POST" | "GET";
  usernameField: string;
  passwordField: string;
  username: string;
  password: string;
  extraFields: Record<string, string>;
  successUrl: string | null;
  successText: string | null;
  failureText: string | null;
};

export type CredentialSecretsInput = {
  customHeaders: Record<string, string>;
  login: LoginConfigInput | null;
  secondaryLogin: LoginConfigInput | null;
};

export type CredentialProfileSummary = {
  id: string;
  name: string;
  description?: string | null;
  engagementId?: string | null;
  customerName?: string | null;
  engagementName?: string | null;
  headerNames: string[];
  loginUrl?: string | null;
  loginUsername?: string | null;
  secondaryLoginUsername?: string | null;
  lastValidatedAt?: string | null;
  lastValidationOk?: boolean | null;
  lastValidationMessage?: string | null;
  lastValidationTarget?: string | null;
  targetCount: number;
  scanCount: number;
  lastUsedAt?: string | null;
  createdBy?: string | null;
  createdAt: string;
  updatedAt: string;
};

export type CredentialProfileList = {
  enabled: boolean;
  encryptionConfigured: boolean;
  profiles: CredentialProfileSummary[];
};

export type AuthCheckReport = {
  ok: boolean;
  message: string;
  target: string;
  landingUrl?: string | null;
  checkedAt: string;
};

export type TargetLastScan = {
  id: string;
  status: string;
  createdAt: string;
  finishedAt?: string | null;
  findingCount: number;
  criticalCount: number;
  highCount: number;
};

export type TargetSummary = {
  id: string;
  engagementId: string;
  customerName: string;
  engagementName: string;
  name: string;
  baseUrl: string;
  scopeHosts: string[];
  engine: string;
  maxPages: number;
  activeChecks: boolean;
  credentialProfileId?: string | null;
  credentialProfileName?: string | null;
  notes?: string | null;
  scanCount: number;
  lastScan?: TargetLastScan | null;
  createdBy?: string | null;
  createdAt: string;
  updatedAt: string;
};

export type TargetList = {
  enabled: boolean;
  targets: TargetSummary[];
};
