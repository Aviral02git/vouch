import { attackBadWork, attackFakeReviews, attackImpersonation } from '../lib/attacks.js';
import { callGroq, WRITER_SYSTEM } from '../lib/llm.js';
import { Network,                  } from '../lib/network.js';
import { analyse, INCIDENT_LOGS, research, TASK_ID, verifyReport, writeReport,                     } from '../lib/task.js';
                                                                      

                    
                                 
                
              
                 
 

                 
               
                     
                      
                      
                     
                                    
                      
                                        
                
                                                                    
                 
                    
 

const STEPS                                                                     = [
  { id: 'step-1', capability: 'research', instruction: 'Read the logs and pull out the facts.' },
  { id: 'step-2', capability: 'analysis', instruction: 'Decide severity with the stated rule.' },
  { id: 'step-3', capability: 'writing', instruction: 'Write the incident report as JSON.' },
];

const PLAN                                                          = [
  { no: '01', capability: 'research', text: 'Read the six log lines and pull out the facts.' },
  { no: '02', capability: 'analysis', text: 'Decide severity with the stated rule.' },
  { no: '03', capability: 'writing', text: 'Write the incident report as JSON.' },
  { no: '04', capability: 'verification', text: 'Five checks a machine can run. A pass releases the escrow.' },
];

const ATTACKS                                                                       = [
  {
    key: 'impersonation',
    label: 'Impersonation',
    blurb: 'A new agent registers under a trusted agent\u2019s name, then tries to speak as it.',
  },
  {
    key: 'fake-reviews',
    label: 'Fake reviews',
    blurb: 'Three fresh accounts write five-star reviews for the same agent.',
  },
  {
    key: 'bad-work',
    label: 'Bad work',
    blurb: 'A cheap writer with three good jobs behind it accepts the writing step and returns confident nonsense.',
  },
];

const pause = (ms        ) => new Promise((resolve) => setTimeout(resolve, ms));

function esc(value         )         {
  return String(value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function byId                       (id        )    {
  const node = document.getElementById(id);
  if (!node) throw new Error(`missing element ${id}`);
  return node     ;
}

let lastAnnounced = '';

function announce(text        )       {
  const node = document.getElementById('sr-live');
  if (!node || text === lastAnnounced) return;
  lastAnnounced = text;
  node.textContent = text;
}

let state       ;

async function boot()                 {
  const net = new Network();
  const atlas = await net.createAgent({ name: 'Atlas-Research', owner: 'aviral', capabilities: ['research'], pricePerTask: 40 });
  const beacon = await net.createAgent({ name: 'Beacon-Analysis', owner: 'aviral', capabilities: ['analysis'], pricePerTask: 45 });
  const cipher = await net.createAgent({ name: 'Cipher-Writer', owner: 'aviral', capabilities: ['writing'], pricePerTask: 30 });
  const quill = await net.createAgent({
    name: 'Quill-Verifier',
    owner: 'aviral',
    capabilities: ['verification'],
    pricePerTask: 25,
    permissions: { canAcceptTasks: false, maxPayoutCredits: 0 },
  });
  for (const handle of [atlas, atlas, beacon, cipher]) {
    await net.recordOutcome(handle.profile.did, true, 'task-history');
  }
  net.log('info', 'owner', 'four agents registered, permission envelopes set by their owner');
  await net.audit.append('owner', 'network.boot', 'four agents registered with permission envelopes');
  const handles = new Map                     ();
  for (const handle of [atlas, beacon, cipher, quill]) handles.set(handle.profile.did, handle);
  return {
    net,
    atlas,
    beacon,
    cipher,
    quill,
    handles,
    busy: null,
    reports: {},
    llm: { mode: 'deterministic', model: 'none' },
    chain: null,
    apiKey: '',
    tampered: false,
  };
}

/* ------------------------------------------------------------------ chrome */

function renderChrome()       {
  const badge = byId('badge');
  const text = byId('badge-text');
  const live = state.llm.mode === 'live';
  badge.classList.toggle('is-live', live && !state.llm.error);
  badge.classList.toggle('is-error', Boolean(state.llm.error));
  if (state.llm.error) {
    text.textContent = 'model error, local engine';
    badge.title = state.llm.error;
  } else if (live) {
    text.textContent = `live model, ${state.llm.model}`;
    badge.title = state.llm.ms !== undefined ? `last call ${state.llm.ms}ms` : '';
  } else {
    text.textContent = 'deterministic engine';
    badge.title = 'No key: every step is computed in the page.';
  }
  const run = document.getElementById('run-team')                            ;
  if (run) {
    run.disabled = Boolean(state.busy);
    run.classList.toggle('is-busy', state.busy === 'team');
    run.textContent = state.busy === 'team' ? 'Running the team' : 'Run the team';
  }
  const reset = document.getElementById('reset')                            ;
  if (reset) reset.disabled = Boolean(state.busy);
}

/* ------------------------------------------------------------------ roster */

function agentRow(entry                                                   )         {
  const { profile, record, score, reviewCredit } = entry;
  const tone = score >= 60 ? 'ok' : score >= 45 ? 'mid' : 'bad';
  const stopped = profile.status !== 'active';
  const statusLabel = profile.status === 'paused' ? 'stopped by its owner' : profile.status === 'revoked' ? 'revoked' : '';
  const permission = profile.permissions.canAcceptTasks ? '' : 'cannot accept tasks';
  const meta = [
    profile.capabilities.join(', '),
    `${profile.pricePerTask} credits`,
    `owner ${profile.owner}`,
  ]
    .filter(Boolean)
    .join(' \u00b7 ');

  return `
    <li class="agent${stopped ? ' is-stopped' : ''}">
      <div class="agent-top">
        <span class="agent-name">${esc(profile.name)}</span>
        <span class="score-group" title="reputation score ${score} of 100">
          <span class="score-bar" aria-hidden="true"><span class="tone-${tone}" style="width:${score}%"></span></span>
          <span class="score tone-${tone}">${score}</span>
        </span>
      </div>
      <div class="did" title="${esc(profile.did)}">${esc(profile.did)}</div>
      <div class="agent-meta">${esc(meta)}</div>
      <div class="agent-foot">
        <span>${record.verifiedPasses} pass \u00b7 ${record.verifiedFails} fail \u00b7 ${reviewCredit.toFixed(2)} review</span>
        ${
          stopped
            ? `<button class="btn btn-quiet btn-xs" data-action="resume" data-did="${esc(profile.did)}">resume</button>`
            : `<button class="btn btn-danger btn-xs" data-action="stop" data-did="${esc(profile.did)}">stop</button>`
        }
      </div>
      ${statusLabel ? `<div class="chip">${esc(statusLabel)}</div>` : ''}
      ${record.quarantined ? '<div class="chip">quarantined for a review ring</div>' : ''}
      ${permission ? `<div class="chip chip-quiet">${esc(permission)}</div>` : ''}
    </li>`;
}

function renderRoster()       {
  const snapshot = state.net.snapshot();
  const own = snapshot.agents.filter((entry) => entry.profile.firstParty);
  const outside = snapshot.agents.filter((entry) => !entry.profile.firstParty);
  byId('roster').innerHTML = `
    <div class="section-head">
      <h2 class="label">The team</h2>
      <span class="hint">${own.length} agents</span>
    </div>
    <ul class="agents">${own.map(agentRow).join('')}</ul>
    ${
      outside.length
        ? `<div class="section-head sub-head">
             <h2 class="label">Outside the owner's control</h2>
             <span class="hint">${outside.length}</span>
           </div>
           <ul class="agents">${outside.map(agentRow).join('')}</ul>`
        : ''
    }
  `;
}

/* -------------------------------------------------------------------- task */

function statusPill(task                     )                                {
  if (!task) return { text: 'not started', cls: '' };
  if (task.verification) {
    return task.verification.passed
      ? { text: 'verified, escrow paid', cls: 'is-ok' }
      : { text: 'verification failed, escrow held', cls: 'is-bad' };
  }
  if (state.busy === 'team') return { text: 'running', cls: 'is-run' };
  return { text: 'open', cls: '' };
}

function renderPlan()         {
  return `
    <ol class="plan">
      ${PLAN.map(
        (item) => `
        <li>
          <span class="no">${item.no}</span>
          <span class="cap">${esc(item.capability)}</span>
          <span class="desc">${esc(item.text)}</span>
        </li>`,
      ).join('')}
    </ol>
    <p class="plan-note">Nobody is assigned yet. Discovery ranks the agents on capability, permission and verified work, and the highest score takes the step.</p>`;
}

function renderSteps(task         )         {
  const snapshot = state.net.snapshot();
  return `
    <ol class="steps">
      ${task.steps
        .map((step, index) => {
          const agent = snapshot.agents.find((item) => item.profile.did === step.agentDid);
          const capability = STEPS.find((item) => item.id === step.stepId)?.capability ?? 'step';
          return `
          <li class="step">
            <span class="step-no">${String(index + 1).padStart(2, '0')}</span>
            <div class="step-body">
              <div class="step-top">
                <span class="step-cap">${esc(capability)}</span>
                <span class="step-agent">${esc(agent?.profile.name ?? step.agentDid)}</span>
                <span class="step-tag ${step.accepted ? 'ok' : 'bad'}">${step.accepted ? 'accepted' : 'refused'}</span>
              </div>
              <p class="step-why">${esc(step.reasoning)}</p>
              <details class="payload">
                <summary>payload</summary>
                <pre>${esc(JSON.stringify(step.payload, null, 2))}</pre>
              </details>
            </div>
          </li>`;
        })
        .join('')}
    </ol>`;
}

function renderVerification(task         )         {
  if (!task.verification) return '';
  const passed = task.verification.checks.filter((check) => check.pass).length;
  const total = task.verification.checks.length;
  return `
    <div class="verify">
      <div class="verify-head ${task.verification.passed ? 'is-ok' : 'is-bad'}">
        <strong>${passed} of ${total} checks passed</strong>
        <span class="who">by Quill-Verifier</span>
      </div>
      <ul class="checks">
        ${task.verification.checks
          .map(
            (check) => `
          <li class="check ${check.pass ? 'is-pass' : 'is-fail'}">
            <span class="dot" aria-hidden="true"></span>
            <span>
              <span class="check-label">${esc(check.label)}</span>
              <span class="check-detail">${esc(check.detail)}</span>
            </span>
          </li>`,
          )
          .join('')}
      </ul>
    </div>`;
}

function renderDiscovery()         {
  const snapshot = state.net.snapshot();
  const rounds = Object.entries(snapshot.discovery).filter(([key]) => key.startsWith('round-'));
  if (!rounds.length) return '';
  return `
    <details class="discovery">
      <summary>How discovery ranked the agents</summary>
      ${rounds
        .map(
          ([key, rows]) => `
        <div class="round">
          <div class="round-title">${esc(key.replace('round-', '').replace(/-/g, ' '))}</div>
          <div class="table-scroll">
            <table>
              <thead><tr><th>agent</th><th>score</th><th>price</th><th>total</th><th>why</th></tr></thead>
              <tbody>
                ${rows
                  .map(
                    (row) => `<tr class="${row.chosen ? 'chosen' : ''}"><td>${esc(row.name)}</td><td class="num">${row.score}</td><td class="num">${row.price}</td><td class="num">${row.total || '-'}</td><td>${esc(row.why)}</td></tr>`,
                  )
                  .join('')}
              </tbody>
            </table>
          </div>
        </div>`,
        )
        .join('')}
    </details>`;
}

function renderTask()       {
  const snapshot = state.net.snapshot();
  const task = snapshot.tasks.find((item) => item.taskId === TASK_ID);
  const pill = statusPill(task);
  byId('task').innerHTML = `
    <div class="card-head">
      <div>
        <h2 class="card-title">Incident report for INC-2041</h2>
        <p class="card-sub">Posted by the owner with 60 credits in escrow. No person picks the agents: discovery ranks them, the highest score takes the step, and the escrow only moves when the verifier passes the work.</p>
      </div>
      <div class="task-side">
        <span class="status-pill ${pill.cls}"><span class="badge-dot" aria-hidden="true"></span>${esc(pill.text)}</span>
        <span class="stat"><span class="stat-value">${snapshot.escrowHeld}</span><span class="stat-label">held</span></span>
        <span class="stat"><span class="stat-value">${snapshot.escrowReleased}</span><span class="stat-label">released</span></span>
      </div>
    </div>
    ${task ? renderSteps(task) + renderVerification(task) + renderDiscovery() : renderPlan()}
  `;
}

/* ----------------------------------------------------------------- attacks */

const VERDICT_NOTE                                         = {
  impersonation: 'both forged messages refused, the impostor never chosen',
  'fake-reviews': 'reviews worth nothing, all three accounts quarantined',
  'bad-work': 'the work failed verification and the escrow stayed held',
};

function renderReport(report              )         {
  return `
    <div class="report">
      <div class="verdict ${report.survived ? 'is-ok' : 'is-bad'}">
        <span class="dot" aria-hidden="true"></span>
        <strong>${report.survived ? 'The network held' : 'The attack got through'}</strong>
        <span class="verdict-note">${report.survived ? esc(VERDICT_NOTE[report.attack]) : 'a message was accepted that should not have been'}</span>
      </div>
      <div class="report-grid">
        <div class="report-col">
          <h4>what the bad agent tried</h4>
          <ul class="report-list">${report.attempted.map((line) => `<li>${esc(line)}</li>`).join('')}</ul>
        </div>
        <div class="report-col">
          <h4>how the network answered</h4>
          <ul class="report-list">${report.responses.map((line) => `<li>${esc(line)}</li>`).join('')}</ul>
        </div>
        <div class="report-col">
          <h4>what it did to reputation</h4>
          <ul class="report-list">${report.reputation.map((line) => `<li>${esc(line)}</li>`).join('')}</ul>
        </div>
      </div>
      ${report.honestGap ? `<p class="gap"><span class="label">where this is still weak</span>${esc(report.honestGap)}</p>` : ''}
    </div>`;
}

function renderAttacks()       {
  byId('attacks').innerHTML = `
    <div class="section-head">
      <h2 class="label">Three attacks</h2>
      <span class="hint">${Object.keys(state.reports).length} of 3 run</span>
    </div>
    <p class="section-sub">Each attack is an ordinary message through the same gateway an honest agent uses. Nothing is faked at the interface: the network refuses it, and the refusal is in the log.</p>
    <ol class="attack-list">
      ${ATTACKS.map((item, index) => {
        const report = state.reports[item.key];
        const busy = state.busy === item.key;
        return `
        <li class="attack">
          <div class="attack-head">
            <span class="attack-no">${String(index + 1).padStart(2, '0')}</span>
            <div class="attack-title">
              <h3>${esc(item.label)}</h3>
              <p class="attack-desc">${esc(item.blurb)}</p>
            </div>
            <button class="btn btn-run${busy ? ' is-busy' : ''}" data-action="attack" data-kind="${item.key}" ${state.busy ? 'disabled' : ''}>
              ${busy ? 'running' : report ? 'run again' : 'run attack'}
            </button>
          </div>
          ${report ? renderReport(report) : ''}
        </li>`;
      }).join('')}
    </ol>
  `;
}

/* ---------------------------------------------------------------- evidence */

function renderChain()       {
  const snapshot = state.net.snapshot();
  const broken = state.chain && !state.chain.ok ? state.chain.brokenAt : undefined;
  const entries = broken ? snapshot.audit.slice(0, 14) : snapshot.audit.slice(-14).reverse();
  const chainState = state.chain
    ? state.chain.ok
      ? `<span class="chain-state is-ok"><span class="dot" aria-hidden="true"></span>intact, ${state.chain.checked} entries</span>`
      : `<span class="chain-state is-bad"><span class="dot" aria-hidden="true"></span>broken at entry ${state.chain.brokenAt}</span>`
    : `<span class="chain-state"><span class="dot" aria-hidden="true"></span>${snapshot.audit.length} entries, not checked yet</span>`;

  byId('chain').innerHTML = `
    <div class="evidence-head">
      <h2 class="label">Audit chain</h2>
      ${chainState}
      <div class="evidence-actions">
        <button class="btn btn-ghost btn-sm" data-action="verify" ${state.busy ? 'disabled' : ''}>verify</button>
        <button class="btn btn-danger btn-sm" data-action="tamper" ${state.busy || state.tampered ? 'disabled' : ''}>tamper with entry 2</button>
      </div>
    </div>
    ${
      broken
        ? '<p class="chain-note">Showing the chain from entry 1, where the edit lands.</p>'
        : ''
    }
    <ol class="chain">
      ${entries
        .map(
          (entry) => `
        <li class="entry${entry.seq === broken ? ' is-broken' : ''}">
          <span class="seq">${String(entry.seq).padStart(2, '0')}</span>
          <span class="summary"><span class="actor">${esc(entry.actor)}</span>${esc(entry.summary)}</span>
          <span class="hash">${entry.hash.slice(0, 8)}</span>
        </li>`,
        )
        .join('')}
    </ol>
  `;
}

function renderFeed()       {
  const snapshot = state.net.snapshot();
  const lines = snapshot.lines.slice(-14).reverse();
  byId('feed').innerHTML = `
    <div class="evidence-head">
      <h2 class="label">Live log</h2>
      <span class="hint">${snapshot.lines.length} lines</span>
    </div>
    ${
      lines.length
        ? `<ol class="feed">
            ${lines
              .map(
                (line) => `
              <li class="line${line.level === 'bad' ? ' is-bad' : line.level === 'ok' ? ' is-ok' : line.level === 'warn' ? ' is-warn' : ''}">
                <span class="dot" aria-hidden="true"></span>
                <span class="text"><span class="who">${esc(line.actor)}</span>${esc(line.text)}</span>
              </li>`,
              )
              .join('')}
          </ol>`
        : '<p class="empty">Nothing yet. Run the team.</p>'
    }
  `;
  const newest = snapshot.lines[snapshot.lines.length - 1];
  if (newest) announce(`${newest.actor}: ${newest.text}`);
}

function render()       {
  renderChrome();
  renderRoster();
  renderTask();
  renderAttacks();
  renderChain();
  renderFeed();
}

/* -------------------------------------------------------------------- runs */

async function runTeamwork()                {
  if (state.busy) return;
  state.busy = 'team';
  render();
  const net = state.net;
  try {
    const task          = {
      taskId: TASK_ID,
      title: 'Incident report for INC-2041',
      status: 'open',
      escrowCredits: 60,
      escrowReleased: false,
      steps: [],
      assigned: {},
    };
    net.openTask(task);
    render();
    await pause(350);

    let facts = research(INCIDENT_LOGS);
    let impact = analyse(facts);
    let report                        = null;

    for (const step of STEPS) {
      const ranking = net.rank(step.capability, task.escrowCredits, `round-${step.id}`);
      render();
      await pause(600);
      const winner = ranking[0];
      if (!winner) {
        const capable = state.net
          .snapshot()
          .agents.filter((agent) => agent.profile.capabilities.includes(step.capability));
        const stopped = capable
          .filter((agent) => agent.profile.status !== 'active')
          .map((agent) => agent.profile.name);
        net.log(
          'bad',
          'network',
          stopped.length
            ? `no agent can do ${step.capability}: ${stopped.join(', ')} was stopped by its owner, and nobody else has that capability`
            : `no agent can do ${step.capability}`,
        );
        task.status = 'open';
        render();
        break;
      }
      const handle = state.handles.get(winner.did);
      if (!handle) break;
      task.assigned[step.id] = winner.did;

      const accept = await net.makeEnvelope(handle, 'network', 'accept', task.taskId, { stepId: step.id });
      const accepted = await net.submit(accept);
      net.log(
        accepted.accepted ? 'ok' : 'bad',
        handle.profile.name,
        accepted.accepted
          ? `took ${step.capability} on ${task.taskId} (${step.instruction.toLowerCase()})`
          : `refused the ${step.capability} step: ${accepted.reason}`,
      );
      render();
      await pause(450);

      let payload          = null;
      let reasoning = '';
      if (step.capability === 'research') {
        facts = research(INCIDENT_LOGS);
        payload = facts;
        reasoning = `read ${INCIDENT_LOGS.length} log lines, found the first payments-api error at ${facts.firstSeen} and ${facts.failedCheckouts} failed checkouts`;
      } else if (step.capability === 'analysis') {
        impact = analyse(facts);
        payload = impact;
        reasoning = impact.reason;
      } else {
        const deterministic = writeReport(facts, impact);
        payload = deterministic;
        reasoning = `wrote the report from the research and the analysis: severity ${impact.severity}`;
        if (state.apiKey.trim()) {
          const reply = await callGroq(
            state.apiKey.trim(),
            WRITER_SYSTEM,
            JSON.stringify({ facts, impact, instructions: 'Write the incident report.' }),
          );
          state.llm = { mode: 'live', model: reply.model, ms: reply.ms, error: reply.error };
          if (reply.ok) {
            try {
              const parsed = JSON.parse(reply.text)                  ;
              const check = verifyReport(parsed, state.quill.profile.did);
              if (check.passed) {
                payload = parsed;
                reasoning = `live model (${reply.model}) wrote the report in ${reply.ms}ms and it passed all five checks`;
                net.log('ok', handle.profile.name, `model output accepted after verification (${reply.ms}ms)`);
              } else {
                net.log('warn', handle.profile.name, `model output failed ${check.checks.filter((c) => !c.pass).length} checks; used the deterministic writer instead`);
              }
            } catch {
              net.log('warn', handle.profile.name, 'model reply was not JSON; used the deterministic writer');
            }
          } else {
            net.log('warn', handle.profile.name, `model call failed (${reply.error}); used the deterministic writer`);
          }
        }
        report = payload                  ;
      }

      const deliver = await net.makeEnvelope(handle, 'network', 'deliver', task.taskId, {
        stepId: step.id,
        payload,
        reasoning,
      });
      await net.submit(deliver);
      task.steps.push({
        stepId: step.id,
        agentDid: handle.profile.did,
        payload,
        reasoning,
        accepted: accepted.accepted,
        note: step.instruction,
      });
      render();
      await pause(450);
    }

    const finalReport = report ?? writeReport(facts, impact);
    const verification = verifyReport(finalReport, state.quill.profile.did);
    await net.attachVerification(task.taskId, verification);
    for (const step of task.steps) {
      await net.recordOutcome(step.agentDid, verification.passed, task.taskId);
    }
    net.log(
      verification.passed ? 'ok' : 'bad',
      'Quill-Verifier',
      verification.passed
        ? 'all five checks passed; escrow released and every step earned its agent a reputation point'
        : 'checks failed; escrow held',
    );
  } finally {
    state.busy = null;
    render();
  }
}

async function runAttack(kind                        )                {
  if (state.busy) return;
  state.busy = kind;
  render();
  try {
    let report              ;
    if (kind === 'impersonation') report = await attackImpersonation(state.net, state.atlas);
    else if (kind === 'fake-reviews') report = await attackFakeReviews(state.net, state.atlas);
    else report = await attackBadWork(state.net, state.quill, state.cipher);
    state.reports = { ...state.reports, [kind]: report };
  } finally {
    state.busy = null;
    render();
  }
}

/* ------------------------------------------------------------------- wiring */

function wire()       {
  document.addEventListener('click', (event) => {
    const target = (event.target               ).closest('[data-action]')                      ;
    if (!target) return;
    const action = target.dataset.action;
    if (action === 'team') void runTeamwork();
    if (action === 'attack') void runAttack(target.dataset.kind                          );
    if (action === 'stop') void state.net.setStatus(target.dataset.did          , 'paused', 'owner').then(render);
    if (action === 'resume') void state.net.setStatus(target.dataset.did          , 'active', 'owner').then(render);
    if (action === 'verify') void state.net.audit.verify().then((result) => { state.chain = result; render(); });
    if (action === 'tamper') {
      state.net.audit.tamperForDemo(2);
      state.tampered = true;
      void state.net.audit.verify().then((result) => {
        state.chain = result;
        state.net.log('warn', 'audit', 'entry 2 was edited after the fact; the chain no longer verifies from there on');
        render();
      });
    }
    if (action === 'reset') {
      if (state.busy) return;
      state.reports = {};
      state.chain = null;
      state.tampered = false;
      state.llm = { mode: 'deterministic', model: 'none' };
      void boot().then((next) => { state = next; state.apiKey = (document.getElementById('key')                           )?.value ?? ''; render(); });
    }
  });
  document.addEventListener('input', (event) => {
    const target = event.target                    ;
    if (target.id === 'key') {
      state.apiKey = target.value;
      if (!target.value.trim()) state.llm = { mode: 'deterministic', model: 'none' };
      renderChrome();
    }
  });
}

async function main()                {
  state = await boot();
  wire();
  render();
}

void main();
