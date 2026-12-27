import assert from 'node:assert/strict';
import { test } from 'node:test';
import { canonical, generateKeyPair, sign, verifySignature } from '../dist/lib/crypto.js';
import { Network } from '../dist/lib/network.js';
import { emptyReputation, scoreOf } from '../dist/lib/reputation.js';
import { analyse, badReport, INCIDENT_LOGS, research, verifyReport, writeReport } from '../dist/lib/task.js';

test('a signature covers the message it was made for', async () => {
  const keys = await generateKeyPair();
  const body = canonical({ from: 'did:vouch:abc', kind: 'accept', nonce: '1' });
  const signature = await sign(keys.privateKey, body);
  assert.equal(await verifySignature(keys.publicKey, body, signature), true);
  assert.equal(await verifySignature(keys.publicKey, `${body} `, signature), false);
});

test('a new agent starts at 50 and one pass does not make it trusted', () => {
  const record = emptyReputation();
  assert.equal(scoreOf(record), 50);
  record.verifiedPasses = 1;
  assert.equal(scoreOf(record), 67);
  record.verifiedFails = 1;
  assert.ok(scoreOf(record) < 50);
});

test('a review from an account with no verified work is worth nothing', () => {
  const record = emptyReputation();
  record.reviews.push({
    id: 'r1',
    from: 'did:vouch:sybil',
    about: 'did:vouch:target',
    taskId: 't',
    stars: 5,
    text: 'great',
    ts: 0,
    weight: 0,
    voided: false,
  });
  assert.equal(scoreOf(record), 50);
});

test('the honest report passes all five checks and the bad one fails two', () => {
  const facts = research(INCIDENT_LOGS);
  const report = writeReport(facts, analyse(facts));
  assert.equal(verifyReport(report, 'did:vouch:verifier').passed, true);
  const bad = verifyReport(badReport(), 'did:vouch:verifier');
  assert.equal(bad.passed, false);
  assert.equal(bad.checks.filter((check) => !check.pass).length, 2);
});

test('a message signed by another key is refused and the real agent keeps its score', async () => {
  const network = new Network();
  const real = await network.createAgent({ name: 'Atlas', owner: 'owner', capabilities: ['research'], pricePerTask: 40 });
  const impostor = await network.createAgent({ name: 'Atlas', owner: 'nobody', capabilities: ['research'], pricePerTask: 20 });
  const base = {
    id: 'e1',
    from: real.profile.did,
    to: 'network',
    kind: 'accept',
    taskId: 'task',
    ts: 0,
    nonce: 'n1',
    body: {},
  };
  const forged = { ...base, sig: await sign(impostor.privateKey, canonical(base)) };
  const result = await network.submit(forged);
  assert.equal(result.accepted, false);
  assert.equal(result.reason, 'signature-mismatch');
  assert.equal(network.scoreFor(real.profile.did), 50);
});

test('a stopped agent cannot act, and a replayed nonce is refused', async () => {
  const network = new Network();
  const agent = await network.createAgent({ name: 'Cipher', owner: 'owner', capabilities: ['writing'], pricePerTask: 30 });
  network.openTask({
    taskId: 'task',
    title: 't',
    status: 'open',
    escrowCredits: 10,
    escrowReleased: false,
    steps: [],
    assigned: {},
  });
  const envelope = await network.makeEnvelope(agent, 'network', 'accept', 'task', { stepId: 's1' });
  const first = await network.submit(envelope);
  assert.equal(first.accepted, true);
  const replay = await network.submit(envelope);
  assert.equal(replay.reason, 'replayed-nonce');

  await network.setStatus(agent.profile.did, 'paused', 'owner');
  const afterStop = await network.makeEnvelope(agent, 'network', 'accept', 'task', { stepId: 's2' });
  const stopped = await network.submit(afterStop);
  assert.equal(stopped.accepted, false);
  assert.equal(stopped.reason, 'owner-stopped');
});

test('editing the audit log breaks the chain', async () => {
  const network = new Network();
  await network.createAgent({ name: 'Atlas', owner: 'owner', capabilities: ['research'], pricePerTask: 40 });
  await network.audit.append('owner', 'test', 'second entry');
  assert.equal((await network.audit.verify()).ok, true);
  network.audit.tamperForDemo(1);
  const broken = await network.audit.verify();
  assert.equal(broken.ok, false);
  assert.equal(broken.brokenAt, 1);
});
