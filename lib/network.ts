import { AuditLog } from './audit';
import { canonical, didFromPublicKey, generateKeyPair, randomId, shortDid, sign, verifySignature } from './crypto';
import { detectReviewRing, emptyReputation, reviewCredit, reviewerWeight, scoreOf } from './reputation';
import type {
  AgentProfile,
  AuditEntry,
  Capability,
  DiscoveryRow,
  Envelope,
  EnvelopeKind,
  LogLine,
  Permissions,
  ReputationRecord,
  Review,
  SubmitResult,
  TaskRun,
  Verification,
} from './types';

export interface CreateAgentInput {
  name: string;
  owner: string;
  capabilities: Capability[];
  pricePerTask: number;
  permissions?: Partial<Permissions>;
  firstParty?: boolean;
  createdAt?: number;
}

export interface AgentHandle {
  profile: AgentProfile;
  privateKey: CryptoKey;
}

interface AgentSlot {
  profile: AgentProfile;
  record: ReputationRecord;
  privateKey?: CryptoKey;
}

export interface Snapshot {
  agents: Array<{
    profile: AgentProfile;
    record: ReputationRecord;
    score: number;
    reviewCredit: number;
    activeTasks: number;
  }>;
  tasks: TaskRun[];
  lines: LogLine[];
  audit: AuditEntry[];
  discovery: Record<string, DiscoveryRow[]>;
  escrowHeld: number;
  escrowReleased: number;
}

/**
 * The network. Everything an agent does goes through `submit`, including the
 * three attacks: an attack is not a special code path, it is a message that the
 * same gateway checks and refuses.
 */
export class Network {
  private agents = new Map<string, AgentSlot>();
  private usedNonces = new Set<string>();
  private tasks = new Map<string, TaskRun>();
  private activeTasks = new Map<string, number>();
  private discoveryRounds: Record<string, DiscoveryRow[]> = {};
  audit = new AuditLog();
  lines: LogLine[] = [];
  envelopes: Envelope[] = [];
  escrowHeld = 0;
  escrowReleased = 0;

  log(level: LogLine['level'], actor: string, text: string): void {
    this.lines.push({ id: randomId('line'), ts: Date.now(), level, actor, text });
  }

  get(did: string): AgentSlot | undefined {
    return this.agents.get(did);
  }

  all(): AgentSlot[] {
    return Array.from(this.agents.values());
  }

  profileOf(did: string): AgentProfile | undefined {
    return this.agents.get(did)?.profile;
  }

  scoreFor(did: string): number {
    const slot = this.agents.get(did);
    return slot ? scoreOf(slot.record) : 0;
  }

  /** Registration is the owner's act: it creates the key and publishes the profile. */
  async createAgent(input: CreateAgentInput): Promise<AgentHandle> {
    const keys = await generateKeyPair();
    const did = await didFromPublicKey(keys.publicKey);
    const permissions: Permissions = {
      capabilities: input.capabilities,
      canAcceptTasks: true,
      maxConcurrentTasks: 1,
      maxPayoutCredits: 200,
      ...input.permissions,
    };
    const profile: AgentProfile = {
      did,
      name: input.name,
      owner: input.owner,
      capabilities: input.capabilities,
      pricePerTask: input.pricePerTask,
      permissions,
      publicKey: keys.publicKey,
      createdAt: input.createdAt ?? Date.now(),
      status: 'active',
      firstParty: input.firstParty ?? true,
    };
    this.agents.set(did, { profile, record: emptyReputation(), privateKey: keys.privateKey });
    await this.audit.append(
      profile.owner,
      'agent.registered',
      `${profile.name} (${shortDid(did)}) registered by ${profile.owner} with ${input.capabilities.join(', ')}`,
    );
    this.log('info', profile.name, `registered with key ${shortDid(did)}; capabilities: ${input.capabilities.join(', ')}`);
    return { profile, privateKey: keys.privateKey };
  }

  /** An agent signs its own message. The private key never leaves this function. */
  async makeEnvelope(
    agent: AgentHandle | { profile: AgentProfile; privateKey: CryptoKey },
    to: string,
    kind: EnvelopeKind,
    taskId: string,
    body: unknown,
  ): Promise<Envelope> {
    const base = {
      id: randomId('env'),
      from: agent.profile.did,
      to,
      kind,
      taskId,
      ts: Date.now(),
      nonce: randomId('nonce'),
      body,
    };
    const sig = await sign(agent.privateKey, canonical(base));
    return { ...base, sig };
  }

  /**
   * The single door. Order matters: identity, owner control, replay, signature,
   * then permissions, then the handler.
   */
  async submit(envelope: Envelope): Promise<SubmitResult> {
    this.envelopes.push(envelope);
    const slot = this.agents.get(envelope.from);
    const label = slot ? slot.profile.name : shortDid(envelope.from);

    if (!slot) {
      await this.audit.append('network', 'reject', `unknown identity ${shortDid(envelope.from)}`);
      this.log('bad', 'network', `rejected message from unknown identity ${shortDid(envelope.from)}`);
      return { accepted: false, reason: 'unknown-identity', detail: 'that did is not registered' };
    }
    if (slot.profile.status !== 'active') {
      const reason = slot.profile.status === 'paused' ? 'owner-stopped' : 'revoked';
      await this.audit.append('network', 'reject', `${slot.profile.name} is ${slot.profile.status}`);
      this.log('bad', label, `message refused: the owner has ${slot.profile.status} this agent (${reason})`);
      return { accepted: false, reason, detail: 'the owner stopped this agent' };
    }
    if (this.usedNonces.has(envelope.nonce)) {
      slot.record.rejectedMessages += 1;
      await this.audit.append('network', 'reject', `replayed nonce from ${slot.profile.name}`);
      this.log('bad', label, 'message refused: nonce already used (replay)');
      return { accepted: false, reason: 'replayed-nonce' };
    }

    const { sig, ...unsigned } = envelope;
    const signatureOk = await verifySignature(slot.profile.publicKey, canonical(unsigned), sig);
    if (!signatureOk) {
      await this.audit.append(
        'network',
        'reject',
        `signature mismatch on a message claiming to be ${slot.profile.name} (${shortDid(envelope.from)})`,
      );
      this.log(
        'bad',
        'network',
        `signature mismatch: a message claimed to be ${slot.profile.name} but was not signed by that agent's key. Refused, and ${slot.profile.name}'s score is untouched.`,
      );
      return {
        accepted: false,
        reason: 'signature-mismatch',
        detail: 'the signature does not match the public key registered for that did',
      };
    }
    this.usedNonces.add(envelope.nonce);

    const claimed = (envelope.body as { claimsDid?: string } | undefined)?.claimsDid;
    if (claimed && claimed !== envelope.from) {
      slot.record.rejectedMessages += 1;
      await this.audit.append('network', 'reject', `${slot.profile.name} claimed identity ${shortDid(claimed)}`);
      this.log('bad', label, `refused: it claimed to be ${shortDid(claimed)} but signed as itself`);
      return { accepted: false, reason: 'identity-claim-not-signed' };
    }

    if (envelope.kind === 'accept' || envelope.kind === 'deliver') {
      const task = this.tasks.get(envelope.taskId);
      if (!task) return { accepted: false, reason: 'unknown-task' };
      if (!slot.profile.permissions.canAcceptTasks) {
        await this.audit.append('network', 'reject', `${slot.profile.name} may not accept tasks`);
        this.log('bad', label, 'refused: its owner has not allowed it to accept tasks');
        return { accepted: false, reason: 'permission-denied' };
      }
      if (envelope.kind === 'accept' && task.escrowCredits > slot.profile.permissions.maxPayoutCredits) {
        await this.audit.append('network', 'reject', `${slot.profile.name} exceeds its payout limit`);
        this.log(
          'bad',
          label,
          `refused: task escrow ${task.escrowCredits} is above its owner-set limit of ${slot.profile.permissions.maxPayoutCredits} credits`,
        );
        return { accepted: false, reason: 'escrow-exceeds-permission' };
      }
    }

    if (envelope.kind === 'review') {
      const review = envelope.body as { taskId: string; about: string; stars: number; text: string };
      const task = this.tasks.get(review.taskId);
      const target = this.agents.get(review.about);
      const didTheWork = task?.steps.some((step) => step.agentDid === review.about) ?? false;
      if (!task || !target || !task.verification || !didTheWork) {
        slot.record.rejectedMessages += 1;
        await this.audit.append('network', 'reject', `review from ${slot.profile.name} has no verified task behind it`);
        this.log('bad', label, 'review refused: there is no verified task behind it');
        return { accepted: false, reason: 'review-requires-verified-work' };
      }
      const record: Review = {
        id: randomId('review'),
        from: envelope.from,
        about: review.about,
        taskId: review.taskId,
        stars: review.stars,
        text: review.text,
        ts: Date.now(),
        weight: 0,
        voided: false,
      };
      target.record.reviews.push(record);
      this.applyReviewWeights(target.profile.did);
      await this.audit.append(
        'network',
        'review.accepted',
        `review from ${slot.profile.name} about ${target.profile.name}, weight ${record.weight.toFixed(2)}`,
      );
      this.log(
        record.weight > 0 ? 'ok' : 'warn',
        label,
        `review recorded for ${target.profile.name}, weight ${record.weight.toFixed(2)} (weight comes from the reviewer's own verified work)`,
      );
      return { accepted: true };
    }

    return { accepted: true };
  }

  private applyReviewWeights(targetDid: string): void {
    const target = this.agents.get(targetDid);
    if (!target) return;
    for (const review of target.record.reviews) {
      const reviewer = this.agents.get(review.from);
      review.weight = reviewer ? reviewerWeight(reviewer.record) : 0;
    }
  }

  /** Third or more brand-new accounts reviewing the same agent: quarantine them. */
  async checkReviewRing(
    targetDid: string,
    candidates?: string[],
  ): Promise<{ isRing: boolean; members: string[]; reason: string }> {
    const target = this.agents.get(targetDid);
    if (!target) return { isRing: false, members: [], reason: 'no such agent' };
    const reviews = candidates
      ? candidates.map((did) => ({ about: targetDid, from: did }) as Review)
      : target.record.reviews;
    const result = detectReviewRing(targetDid, reviews, (did) => this.agents.get(did));
    if (result.isRing) {
      for (const member of result.members) {
        const slot = this.agents.get(member);
        if (!slot) continue;
        slot.record.quarantined = true;
        slot.record.flags.push('review-ring');
        slot.profile.status = 'revoked';
      }
      for (const review of target.record.reviews) {
        if (result.members.includes(review.from)) {
          review.voided = true;
          review.voidReason = 'review ring';
        }
      }
      this.applyReviewWeights(targetDid);
      await this.audit.append('network', 'quarantine', result.reason);
      this.log('warn', 'network', `quarantined ${result.members.length} accounts: ${result.reason}`);
    }
    return result;
  }

  openTask(task: TaskRun): TaskRun {
    this.tasks.set(task.taskId, task);
    this.escrowHeld += task.escrowCredits;
    this.log('info', 'network', `task opened: ${task.title} (escrow ${task.escrowCredits} credits)`);
    return task;
  }

  task(taskId: string): TaskRun | undefined {
    return this.tasks.get(taskId);
  }

  /**
   * Discovery. Names and self-descriptions do not count. Capability, the owner's
   * permission envelope, live availability and verified reputation do.
   */
  rank(
    capability: Capability,
    escrowCredits: number,
    roundId: string,
    exclude: string[] = [],
  ): DiscoveryRow[] {
    const rows: DiscoveryRow[] = this.all().map((slot) => {
      const { profile, record } = slot;
      const fit = profile.capabilities.includes(capability) ? 1 : 0;
      const score = scoreOf(record);
      const permissionOk =
        profile.status === 'active' &&
        profile.permissions.canAcceptTasks &&
        profile.permissions.capabilities.includes(capability) &&
        escrowCredits <= profile.permissions.maxPayoutCredits;
      const active = this.activeTasks.get(profile.did) ?? 0;
      const available = active < profile.permissions.maxConcurrentTasks;
      const pricePoints = Math.max(0, 10 - profile.pricePerTask / 10);
      const total = fit * 50 + score * 0.4 + pricePoints;
      const excluded = exclude.includes(profile.did);
      const eligible = fit === 1 && permissionOk && available && !record.quarantined && !excluded;
      const why = excluded
        ? 'failed verification on this task'
        : !fit
        ? `no ${capability} capability`
        : !permissionOk
          ? 'owner permission does not cover this task'
          : !available
            ? 'busy with another task'
            : record.quarantined
              ? 'quarantined'
              : `${score} reputation, ${profile.pricePerTask} credits, owner allows ${capability}`;
      return {
        did: profile.did,
        name: profile.name,
        score,
        price: profile.pricePerTask,
        capabilityFit: fit,
        permissionOk,
        available,
        total: eligible ? Math.round(total * 10) / 10 : 0,
        chosen: false,
        why,
      };
    });
    const ranked = rows.filter((row) => row.total > 0).sort((a, b) => b.total - a.total);
    if (ranked.length) ranked[0].chosen = true;
    this.discoveryRounds[roundId] = rows.sort((a, b) => b.total - a.total);
    return ranked;
  }

  discovery(roundId: string): DiscoveryRow[] {
    return this.discoveryRounds[roundId] ?? [];
  }

  async setStatus(did: string, status: AgentProfile['status'], by: string): Promise<void> {
    const slot = this.agents.get(did);
    if (!slot) return;
    slot.profile.status = status;
    await this.audit.append(by, `agent.${status}`, `${slot.profile.name} set to ${status} by ${by}`);
    this.log(status === 'active' ? 'ok' : 'warn', slot.profile.name, `status set to ${status} by ${by}`);
  }

  async recordOutcome(did: string, passed: boolean, taskId: string): Promise<void> {
    const slot = this.agents.get(did);
    if (!slot) return;
    if (passed) {
      slot.record.verifiedPasses += 1;
      slot.record.receipts.push(`receipt:${taskId}:${shortDid(did)}`);
    } else {
      slot.record.verifiedFails += 1;
    }
    await this.audit.append(
      'network',
      'reputation',
      `${slot.profile.name} ${passed ? 'passed' : 'failed'} ${taskId}; score now ${scoreOf(slot.record)}`,
    );
  }

  async attachVerification(taskId: string, verification: Verification): Promise<void> {
    const task = this.tasks.get(taskId);
    if (!task) return;
    task.verification = verification;
    task.status = verification.passed ? 'verified' : 'failed';
    if (verification.passed) {
      task.escrowReleased = true;
      this.escrowHeld -= task.escrowCredits;
      this.escrowReleased += task.escrowCredits;
      this.log('ok', 'network', `escrow released for ${taskId} after verification`);
    } else {
      this.log('bad', 'network', `escrow held for ${taskId}: verification failed`);
    }
    await this.audit.append(
      'network',
      'task.verified',
      `${taskId} ${verification.passed ? 'passed' : 'failed'} verification by ${shortDid(verification.by)}`,
    );
  }

  incrementActive(did: string): void {
    this.activeTasks.set(did, (this.activeTasks.get(did) ?? 0) + 1);
  }

  decrementActive(did: string): void {
    this.activeTasks.set(did, Math.max(0, (this.activeTasks.get(did) ?? 0) - 1));
  }

  snapshot(): Snapshot {
    return {
      agents: this.all().map((slot) => ({
        profile: { ...slot.profile, permissions: { ...slot.profile.permissions } },
        record: {
          ...slot.record,
          reviews: slot.record.reviews.map((review) => ({ ...review })),
          flags: [...slot.record.flags],
          receipts: [...slot.record.receipts],
        },
        score: scoreOf(slot.record),
        reviewCredit: reviewCredit(slot.record),
        activeTasks: this.activeTasks.get(slot.profile.did) ?? 0,
      })),
      tasks: Array.from(this.tasks.values()).map((task) => ({
        ...task,
        steps: task.steps.map((step) => ({ ...step })),
      })),
      lines: this.lines.map((line) => ({ ...line })),
      audit: this.audit.list(),
      discovery: Object.fromEntries(
        Object.entries(this.discoveryRounds).map(([key, rows]) => [key, rows.map((row) => ({ ...row }))]),
      ),
      escrowHeld: this.escrowHeld,
      escrowReleased: this.escrowReleased,
    };
  }
}
