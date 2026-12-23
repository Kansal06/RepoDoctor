export type Status =
  | "pending" | "running" | "passed" | "findings" | "partial" | "not_applicable"
  | "unavailable" | "failed" | "timed_out" | "cancelled";
export type Severity = "critical" | "high" | "unrated" | "medium" | "low" | "info";
export type Counts = Partial<Record<Severity, number>>;

export interface Check {
  key: string;
  category: string;
  label: string;
  tool: string;
  tool_version: string | null;
  status: Status;
  reason: string | null;
  eligible: number | null;
  analysed: number | null;
  finding_count: number | null;
  suppressed_count: number | null;
  duration_ms: number | null;
  notes: string[];
}

export interface Skipped {
  reason: string;
  gap: boolean;
  count: number;
  examples: string[];
}

export type SafetyStatus = "threat" | "suspicious" | "limit" | "unverified" | "passed" | "not_applicable";

export interface Control {
  key: string;
  label: string;
  group: "bombs" | "malware" | "files" | "limits";
  status: SafetyStatus;
  count: number;
  reason: string | null;
}

export interface Safety {
  status: SafetyStatus;
  blocked: boolean;
  critical: number;
  suspicious: number;
  controls: Control[];
}

export interface Area {
  key: string;
  weight: number;
  /** The category of the problems behind this area, if there are any. */
  category: string | null;
  /** Null when the area was not checked, or when the project does not need it. */
  points: number | null;
  needed: boolean;
  partial: boolean;
  reason: string | null;
  items: { text: string; ok: boolean; lost: number; paths: string[] }[];
}

export interface Score {
  /** Null when there is no score. Then `reason` says why. */
  total: number | null;
  reason: string | null;
  /** Whether the total was held down because not everything was checked. */
  limited?: boolean;
  areas: Area[];
  /** The area to start with, and the total when everything in it is solved. */
  focus?: string;
  after?: number;
}

export interface Scan {
  id: number;
  repository: { id: number; owner: string; name: string; url: string };
  state: "queued" | "running" | "completed" | "failed" | "cancelled";
  stage: string | null;
  cancel_requested: boolean;
  requested_ref: string | null;
  branch: string | null;
  commit: string | null;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
  error: { code: string; message: string } | null;
  comparable: boolean | null;
  source_deleted: boolean;
  metadata: { description: string; visibility: string; license: string; archived: boolean } | null;
  inventory: { files: number; languages: [string, number][]; skipped: Skipped[] } | null;
  checks: Check[];
  safety: Safety | null;
  severities: Counts;
  /** Null for a scan from before the score existed. */
  score: Score | null;
  verdict: string | null;
  /** Whether the Fix button has a repair for at least one problem. */
  fixable: boolean;
}

export interface Details {
  package?: string;
  version?: string;
  ecosystem?: string;
  advisories?: string[];
  fixed_versions?: string[];
  member?: string;
  /** Only for a secret in an old version: which one, and where. */
  commit?: string;
  line?: number;
  files?: string[];
  sources?: string[];
  [key: string]: unknown;
}

/** One thing to do: all problems of a package, or all places of one rule. */
export interface Step {
  key: string;
  check: string;
  rule_id: string;
  title: string;
  severity: Severity;
  counts: Counts;
  count: number;
  files: number;
  path: string | null;
  package: string | null;
  versions: string[];
  /** The version that solves all of it, or null when there is no such version. */
  fixed: string | null;
  remediation: string;
  why: string;
  fixable: boolean;
}

export interface RepairedFile {
  path: string;
  /** For a lockfile: the packages that have another version now. */
  packages: { name: string; from: string[]; to: string[] }[] | null;
  /** For any other file: the lines that changed. */
  changes: { line: number; old: string | null; new: string | null }[] | null;
  more: number;
  /** Why the lines cannot be shown. */
  hidden: string | null;
}

export interface RepairResult {
  /** Check -> problems that are gone. */
  fixed: Record<string, number>;
  left: { what: string; path: string | null; why: string; count: number }[];
  new: RepairResult["left"];
  files: RepairedFile[];
  notes: string[];
  /** Checks that gave no result this time. */
  unchecked: string[];
}

export interface Repair {
  state: "none" | "running" | "done" | "failed";
  stage: string | null;
  error: { code: string; message: string } | null;
  result: RepairResult | null;
}

/** A completed scan of the same branch, for the graph. */
export interface Past {
  id: number;
  finished_at: string;
  severities: Counts;
  gaps: number;
  score: number | null;
}

export interface Findings {
  items: Finding[];
  filtered_total: number;
  stored_total: number;
  detected_total: number;
}

export interface Finding {
  id: number;
  check_key: string;
  category: string;
  rule_id: string;
  severity: Severity;
  title: string;
  path: string | null;
  start_line: number | null;
  end_line: number | null;
  message: string;
  why: string;
  remediation: string;
  help_url: string | null;
  confidence: string;
  excerpt: { n: number; t: string; f: boolean }[] | null;
  excerpt_reason: string | null;
  github_url: string | null;
  details: Details;
  detections: { tool: string; version: string | null; rule: string }[];
}

export interface Repository {
  id: number;
  owner: string;
  name: string;
  scan: {
    id: number;
    state: Scan["state"];
    created_at: string;
    finished_at: string | null;
    severities: Counts | null;
    gaps?: number;
    /** Whether any check gave a result. */
    checked?: boolean;
    /** Points out of 100, or null when the scan has no score. */
    score?: number | null;
  };
}

export interface Tool {
  check: string | null;
  label: string;
  tool: string;
  found: boolean;
  reason: string | null;
}

/** The server answered with an error written for the user. Anything else means it did not answer. */
export class ApiError extends Error {
  constructor(readonly status: number, readonly code: string, message: string) {
    super(message);
  }
}

export async function api<T>(path: string, init: RequestInit = {}): Promise<T> {
  const reply = await fetch(path, {
    ...init,
    headers: { "X-RepoDoctor": "1", ...(init.body ? { "Content-Type": "application/json" } : {}) },
  });
  if (reply.status === 204) return undefined as T;
  const body = await reply.json();
  if (!reply.ok) throw new ApiError(reply.status, body.error.code, body.error.message);
  return body as T;
}

export const NOT_RESPONDING = "RepoDoctor is not responding. Check that it is still running.";

export function errorText(error: unknown): string {
  return error instanceof ApiError ? error.message : NOT_RESPONDING;
}

export function startScan(url: string): Promise<Scan> {
  return api<Scan>("/api/scans", { method: "POST", body: JSON.stringify({ url }) });
}

export function addressOf(scan: Scan): string {
  const ref = scan.requested_ref;
  return scan.repository.url + (ref ? `/tree/${ref.split("/").map(encodeURIComponent).join("/")}` : "");
}
