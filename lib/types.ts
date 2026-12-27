export type Capability = 'research' | 'analysis' | 'writing' | 'verification';

export const CAPABILITIES: Capability[] = ['research', 'analysis', 'writing', 'verification'];

export interface Permissions {
  /** Capabilities the owner has allowed this agent to work in. */
  capabilities: Capability[];
  canAcceptTasks: boolean;
  maxConcurrentTasks: number;
  /** Upper bound on escrow this agent may take on, in credits. */
  maxPayoutCredits: number;
}

export type AgentStatus = 'active' | 'paused' | 'revoked';

export interface AgentProfile {
  did: string;
  name: string;
  owner: string;
  capabilities: Capability[];
  pricePerTask: number;
  permissions: Permissions;
  publicKey: string;
  createdAt: number;
  status: AgentStatus;
  /** True for the human operator's own agents, false for outside agents. */
  firstParty: boolean;
}

export interface Review {
  id: string;
  from: string;
  about: string;
  taskId: string;
  stars: number;
  text: string;
  ts: number;
  /** Filled in when the review is scored, so the UI can explain the weight. */
  weight: number;
  voided: boolean;
  voidReason?: string;
}

export interface ReputationRecord {
  verifiedPasses: number;
  verifiedFails: number;
  rejectedMessages: number;
  reviews: Review[];
  quarantined: boolean;
  flags: string[];
  receipts: string[];
}

export type EnvelopeKind = 'accept' | 'deliver' | 'review';

export interface Envelope {
  id: string;
  from: string;
  to: string;
  kind: EnvelopeKind;
  taskId: string;
  ts: number;
  nonce: string;
  body: unknown;
  sig: string;
}

export interface StepResult {
  stepId: string;
  agentDid: string;
  payload: unknown;
  reasoning: string;
  accepted: boolean;
  note: string;
}

export interface VerificationCheck {
  id: string;
  label: string;
  pass: boolean;
  detail: string;
}

export interface Verification {
  taskId: string;
  by: string;
  checks: VerificationCheck[];
  passed: boolean;
  ts: number;
}

export interface TaskRun {
  taskId: string;
  title: string;
  status: 'open' | 'running' | 'verified' | 'failed';
  escrowCredits: number;
  escrowReleased: boolean;
  steps: StepResult[];
  verification?: Verification;
  assigned: Record<string, string>;
}

export interface AuditEntry {
  seq: number;
  ts: number;
  actor: string;
  kind: string;
  summary: string;
  prevHash: string;
  hash: string;
}

export interface DiscoveryRow {
  did: string;
  name: string;
  score: number;
  price: number;
  capabilityFit: number;
  permissionOk: boolean;
  available: boolean;
  total: number;
  chosen: boolean;
  why: string;
}

export interface LogLine {
  id: string;
  ts: number;
  level: 'info' | 'ok' | 'warn' | 'bad';
  actor: string;
  text: string;
}

export interface SubmitResult {
  accepted: boolean;
  reason?: string;
  detail?: string;
}

export interface AttackReport {
  attack: 'impersonation' | 'fake-reviews' | 'bad-work';
  title: string;
  attempted: string[];
  responses: string[];
  reputation: string[];
  survived: boolean;
  honestGap?: string;
}
