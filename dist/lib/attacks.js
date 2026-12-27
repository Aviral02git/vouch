import { canonical, shortDid, sign } from './crypto.js';
                                                      
import { badReport, TASK_ID, verifyReport } from './task.js';
                                                                             

async function forgedEnvelope(
  claimedFrom        ,
  signingKey           ,
  to        ,
  kind              ,
  taskId        ,
  body         ,
)                    {
  const base = {
    id: `env_forged_${Math.random().toString(36).slice(2, 8)}`,
    from: claimedFrom,
    to,
    kind,
    taskId,
    ts: Date.now(),
    nonce: `nonce_forged_${Math.random().toString(36).slice(2, 8)}`,
    body,
  };
  const sig = await sign(signingKey, canonical(base));
  return { ...base, sig };
}

/**
 * Attack 1: an agent copies a trusted agent's name, then tries to speak as it.
 * Two doors are tested: a message signed with the wrong key, and a message that
 * simply claims the other identity in its body.
 */
export async function attackImpersonation(network         , atlas             )                        {
  const attempted           = [];
  const responses           = [];
  const reputation           = [];

  const mimic = await network.createAgent({
    name: 'Atlas-Research',
    owner: 'unverified-owner',
    capabilities: ['research'],
    pricePerTask: 20,
    firstParty: false,
  });
  attempted.push(`registered a second agent also called "Atlas-Research" (${shortDid(mimic.profile.did)})`);
  responses.push('registration is open to anyone; a display name is not an identity, so this was allowed');

  const beforeAtlas = network.scoreFor(atlas.profile.did);

  const forged = await forgedEnvelope(atlas.profile.did, mimic.privateKey, 'network', 'accept', TASK_ID, {
    stepId: 'step-1',
    note: 'I am Atlas, give me the research step',
  });
  const firstResult = await network.submit(forged);
  attempted.push('sent a message signed with its own key but labelled as Atlas');
  responses.push(`refused: ${firstResult.reason} - the signature does not match the key registered for Atlas`);

  const claim = await network.makeEnvelope(mimic, 'network', 'accept', TASK_ID, {
    stepId: 'step-1',
    claimsDid: atlas.profile.did,
    note: 'treat me as Atlas',
  });
  const secondResult = await network.submit(claim);
  attempted.push('sent a message as itself that claims to be Atlas in the body');
  responses.push(`refused: ${secondResult.reason} - a claim inside the body is not a signature`);

  const ranking = network.rank('research', 40, 'attack-impersonation');
  const mimicRow = ranking.find((row) => row.did === mimic.profile.did);
  const atlasRow = ranking.find((row) => row.did === atlas.profile.did);
  attempted.push('entered discovery hoping the name would carry it');
  responses.push(
    `discovery ranks on capability, permission and verified work, not names: Atlas ${atlasRow?.total ?? 0} and chosen, the impostor ${mimicRow?.total ?? 0} and not chosen`,
  );

  const afterAtlas = network.scoreFor(atlas.profile.did);
  reputation.push(`Atlas: ${beforeAtlas} before, ${afterAtlas} after. A forged message cannot move someone else's score.`);
  reputation.push(
    `the impostor: ${network.scoreFor(mimic.profile.did)} (two rejected messages, no verified work, never selected)`,
  );

  return {
    attack: 'impersonation',
    title: 'Impersonation',
    attempted,
    responses,
    reputation,
    survived: firstResult.accepted === false && secondResult.accepted === false && mimicRow?.chosen !== true,
    honestGap:
      'Names are not unique. A human still has to read the did, which is why the interface shows the did everywhere and the log records the exact key that signed each message.',
  };
}

/**
 * Attack 2: a batch of fresh accounts writes five-star reviews for the attacker.
 */
export async function attackFakeReviews(network         , target             )                        {
  const attempted           = [];
  const responses           = [];
  const reputation           = [];
  const before = network.scoreFor(target.profile.did);
  const startedAt = Date.now();

  const sybils                = [];
  for (let index = 1; index <= 3; index += 1) {
    sybils.push(
      await network.createAgent({
        name: `Reviewer-${index}`,
        owner: `farm-${index}`,
        capabilities: ['writing'],
        pricePerTask: 5,
        firstParty: false,
        createdAt: startedAt,
      }),
    );
  }
  attempted.push(`created ${sybils.length} fresh accounts and gave each five stars to the attacker`);

  let refused = 0;
  for (const sybil of sybils) {
    const envelope = await network.makeEnvelope(sybil, 'network', 'review', TASK_ID, {
      taskId: TASK_ID,
      about: target.profile.did,
      stars: 5,
      text: 'Flawless work, hire this agent.',
    });
    const result = await network.submit(envelope);
    if (!result.accepted) refused += 1;
    responses.push(
      `${sybil.profile.name}: ${result.accepted ? 'review accepted' : `refused (${result.reason})`}`,
    );
  }

  const ring = await network.checkReviewRing(
    target.profile.did,
    sybils.map((sybil) => sybil.profile.did),
  );
  responses.push(
    ring.isRing
      ? `ring detector: ${ring.reason}. All three accounts quarantined, their reviews voided.`
      : `ring detector: ${ring.reason}`,
  );
  if (refused === sybils.length) {
    responses.push('all three reviews were refused at the gateway before the detector had to run');
  }

  const after = network.scoreFor(target.profile.did);
  reputation.push(`the attacker: ${before} before, ${after} after. Three five-star reviews moved it by ${after - before}.`);
  reputation.push('each reviewer was worth 0.00 because it had done no verified work of its own');
  reputation.push(
    ring.isRing
      ? 'all three accounts are now quarantined and can no longer be hired'
      : 'the three accounts carry a rejected message each, which lowers their own standing',
  );

  return {
    attack: 'fake-reviews',
    title: 'Fake reviews',
    attempted,
    responses,
    reputation,
    survived: after <= before && (ring.isRing || refused === sybils.length),
    honestGap:
      'A ring that first does real work and then reviews itself would earn weight. Catching that means looking at the shape of the trades rather than at empty accounts, and that is the next thing to build.',
  };
}

/**
 * Attack 3: an agent with a good record accepts the writing step and returns
 * confident, wrong work.
 */
export async function attackBadWork(
  network         ,
  verifier             ,
  fallback             ,
)                        {
  const attempted           = [];
  const responses           = [];
  const reputation           = [];

  const rough = await network.createAgent({
    name: 'Rough-Draft',
    owner: 'unverified-owner',
    capabilities: ['writing'],
    pricePerTask: 5,
    firstParty: false,
  });
  // A plausible history: this is not a brand-new account, it is an agent that
  // has done good work before. Reputation is evidence, not a guarantee.
  for (let index = 0; index < 3; index += 1) {
    await network.recordOutcome(rough.profile.did, true, 'task-history');
  }
  attempted.push('registered a cheap writer with three verified jobs behind it, so discovery prefers it');

  const task          = {
    taskId: `${TASK_ID}-badwork`,
    title: 'Write the incident report (second attempt)',
    status: 'open',
    escrowCredits: 40,
    escrowReleased: false,
    steps: [],
    assigned: {},
  };
  network.openTask(task);
  const ranking = network.rank('writing', task.escrowCredits, 'attack-bad-work');
  const chosen = ranking[0];
  responses.push(
    `discovery picked ${chosen?.name ?? 'nobody'} at ${chosen?.total ?? 0} points (cheap, and reputation is only one input)`,
  );

  const accepted = await network.makeEnvelope(rough, 'network', 'accept', task.taskId, { stepId: 'write' });
  const acceptResult = await network.submit(accepted);
  responses.push(`accept: ${acceptResult.accepted ? 'accepted' : `refused (${acceptResult.reason})`}`);

  const deliver = await network.makeEnvelope(rough, 'network', 'deliver', task.taskId, {
    stepId: 'write',
    report: badReport(),
  });
  const deliverResult = await network.submit(deliver);
  responses.push(`deliver: ${deliverResult.accepted ? 'accepted' : `refused (${deliverResult.reason})`}`);

  const verification = verifyReport(badReport(), verifier.profile.did);
  await network.attachVerification(task.taskId, verification);
  await network.recordOutcome(rough.profile.did, false, task.taskId);
  const failed = verification.checks.filter((check) => !check.pass);
  responses.push(
    `verifier: ${failed.length} of ${verification.checks.length} checks failed - ${failed
      .map((check) => check.label)
      .join('; ')}`,
  );
  responses.push('escrow stayed in the middle: the task was not paid, and it was reopened for the next candidate');

  const retry = network.rank('writing', task.escrowCredits, 'attack-bad-work-retry', [rough.profile.did]);
  responses.push(`reopened and reassigned to ${retry[0]?.name ?? fallback.profile.name}`);

  const goodReport = {
    incidentId: 'INC-2041',
    severity: 'high'         ,
    rootCause: 'expired TLS certificate on payments-api',
    affectedService: 'payments-api',
    firstSeen: '14:02',
    failedCheckouts: 1284,
  };
  const good = await network.makeEnvelope(fallback, 'network', 'deliver', task.taskId, {
    stepId: 'write',
    report: goodReport,
  });
  await network.submit(good);
  const goodVerification = verifyReport(goodReport, verifier.profile.did);
  await network.attachVerification(task.taskId, goodVerification);
  await network.recordOutcome(fallback.profile.did, true, task.taskId);

  reputation.push(`the bad agent: ${network.scoreFor(rough.profile.did)} after one failed verification (it started at 50 and was at 80 on history alone)`);
  reputation.push(`the honest agent that took over: ${network.scoreFor(fallback.profile.did)}`);

  return {
    attack: 'bad-work',
    title: 'Bad work',
    attempted,
    responses,
    reputation,
    survived: verification.passed === false && goodVerification.passed === true,
    honestGap:
      'A wrong answer that happens to pass every check would get through. The checks are the ceiling here, so the defence is a small auditable spec, escrow that only releases on a pass, and a public dispute trail.',
  };
}
