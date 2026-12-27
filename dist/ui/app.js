import { attackBadWork, attackFakeReviews, attackImpersonation } from '../lib/attacks.js';
import { callGroq, WRITER_SYSTEM } from '../lib/llm.js';
import { Network,                  } from '../lib/network.js';
import { analyse, INCIDENT_LOGS, research, TASK_ID, verifyReport, writeReport,                     } from '../lib/task.js';
                                                                      

                    
                                 
                
              
                 
 

                 
               
                     
                      
                      
                     
                                    
                      
                                        
                
                                                                    
                 
 

const STEPS                                                                     = [
  { id: 'step-1', capability: 'research', instruction: 'Read the logs and pull out the facts.' },
  { id: 'step-2', capability: 'analysis', instruction: 'Decide severity with the stated rule.' },
  { id: 'step-3', capability: 'writing', instruction: 'Write the incident report as JSON.' },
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

let state       ;

async function boot()                 {
  const net = new Network();
  const atlas = await net.createAgent({ name: 'Atlas-Research', owner: 'aviral (owner)', capabilities: ['research'], pricePerTask: 40 });
  const beacon = await net.createAgent({ name: 'Beacon-Analysis', owner: 'aviral (owner)', capabilities: ['analysis'], pricePerTask: 45 });
  const cipher = await net.createAgent({ name: 'Cipher-Writer', owner: 'aviral (owner)', capabilities: ['writing'], pricePerTask: 30 });
  const quill = await net.createAgent({
    name: 'Quill-Verifier',
    owner: 'aviral (owner)',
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
  };
}

function renderModeBar()       {
  const live = state.llm.mode === 'live';
  byId('modebar').innerHTML = `
    <span class="badge${live ? ' live' : ''}"><span class="dot"></span>${
      live ? `live model: ${esc(state.llm.model)}` : 'deterministic engine'
    }</span>
    ${live && state.llm.ms !== undefined ? `<span class="muted mono">${state.llm.ms}ms last call</span>` : ''}
    <input id="key" type="password" placeholder="Groq key for live model calls (optional)" value="${esc(state.apiKey)}" />
    <button class="small" data-action="reset" ${state.busy ? 'disabled' : ''}>reset the network</button>
    <span class="muted small-note">Without a key the agents use the deterministic engine, so a demo never waits on a rate limit. With a key the writer step asks a real model, and its answer still has to pass the same five checks.</span>
    ${state.llm.error ? `<span class="bad mono">model error: ${esc(state.llm.error)}</span>` : ''}
  `;
}

function renderAgents()       {
  const snapshot = state.net.snapshot();
  const cards = snapshot.agents
    .map(({ profile, record, score, reviewCredit }) => {
      const stopped = profile.status !== 'active';
      const tone = score >= 60 ? 'ok' : score >= 45 ? 'warn' : 'bad';
      return `
      <div class="agent${stopped ? ' stopped' : ''}">
        <div class="row"><span class="name">${esc(profile.name)}</span><span class="${tone}">${score}</span></div>
        <div class="did mono">${esc(profile.did)} · owner ${esc(profile.owner)}</div>
        <div class="caps">
          ${profile.capabilities.map((capability) => `<span class="tag">${esc(capability)}</span>`).join('')}
          <span class="tag">${profile.pricePerTask} cr</span>
          ${record.quarantined ? '<span class="tag bad">quarantined</span>' : ''}
          ${profile.permissions.canAcceptTasks ? '' : '<span class="tag">cannot accept tasks</span>'}
        </div>
        <div class="bar"><span style="width:${score}%"></span></div>
        <div class="row" style="margin-top:8px">
          <span class="muted tiny">${record.verifiedPasses} pass · ${record.verifiedFails} fail · ${reviewCredit.toFixed(2)} review</span>
          ${
            stopped
              ? `<button class="small" data-action="resume" data-did="${esc(profile.did)}">resume</button>`
              : `<button class="small danger" data-action="stop" data-did="${esc(profile.did)}">stop</button>`
          }
        </div>
        ${record.flags.length ? `<div class="bad tiny">flags: ${esc(record.flags.join(', '))}</div>` : ''}
      </div>`;
    })
    .join('');
  byId('agents').innerHTML = `
    <h2>Agents</h2>
    <p class="sub">Every agent has a key of its own and its identity is the hash of that key, so a name can be copied but an identity cannot. The stop button is the owner, and it works at any moment.</p>
    ${cards}
  `;
}

function renderTask()       {
  const snapshot = state.net.snapshot();
  const task = snapshot.tasks.find((item) => item.taskId === TASK_ID);
  const rounds = Object.entries(snapshot.discovery).filter(([key]) => key.startsWith('round-'));
  const discovery = rounds
    .map(
      ([key, rows]) => `
      <details ${key === rounds[rounds.length - 1]?.[0] ? 'open' : ''}>
        <summary class="muted small-note">discovery for ${esc(key.replace('round-', ''))}</summary>
        <table>
          <thead><tr><th>agent</th><th>score</th><th>price</th><th>rank</th><th>why</th></tr></thead>
          <tbody>
            ${rows
              .map(
                (row) => `<tr class="${row.chosen ? 'chosen' : ''}"><td>${esc(row.name)}</td><td>${row.score}</td><td>${row.price}</td><td>${row.total || '-'}</td><td class="muted">${esc(row.why)}</td></tr>`,
              )
              .join('')}
          </tbody>
        </table>
      </details>`,
    )
    .join('');

  const steps = (task?.steps ?? [])
    .map((step) => {
      const agent = snapshot.agents.find((item) => item.profile.did === step.agentDid);
      return `
      <div class="step">
        <div class="head"><span>${esc(step.stepId)} · ${esc(agent?.profile.name ?? step.agentDid)}</span><span class="muted mono">${step.accepted ? 'accepted' : 'refused'}</span></div>
        <div class="why">${esc(step.reasoning)}</div>
        <pre>${esc(JSON.stringify(step.payload, null, 2))}</pre>
      </div>`;
    })
    .join('');

  const checks = task?.verification
    ? `<div class="tiny ${task.verification.passed ? 'ok' : 'bad'}" style="margin:10px 0 4px">verifier: ${task.verification.checks.filter((c) => c.pass).length} of ${task.verification.checks.length} checks passed</div>
       ${task.verification.checks
         .map(
           (check) => `<div class="check"><span class="${check.pass ? 'ok' : 'bad'}">${check.pass ? 'pass' : 'fail'}</span><span>${esc(check.label)}</span><span class="muted mono">${esc(check.detail)}</span></div>`,
         )
         .join('')}`
    : '';

  byId('task').innerHTML = `
    <h2>One task, three agents</h2>
    <p class="sub">The owner posts a job and a budget. No human picks the agents: discovery ranks them on capability, permission and verified work, and the highest score takes the step.</p>
    <div class="row-actions">
      <button class="primary" data-action="team" ${state.busy ? 'disabled' : ''}>${state.busy === 'team' ? 'running...' : task ? 'run the task again' : 'run the team'}</button>
      <span class="muted mono">escrow held ${snapshot.escrowHeld} · released ${snapshot.escrowReleased}</span>
    </div>
    ${discovery}
    ${task ? `<div class="mono muted tiny" style="margin-top:12px">${esc(task.taskId)} · escrow ${task.escrowCredits} · ${esc(task.status)} · ${task.escrowReleased ? 'paid' : 'unpaid'}</div>${steps}${checks}` : ''}
  `;
}

function renderFeed()       {
  const snapshot = state.net.snapshot();
  byId('feed').innerHTML = `
    <h2>Live feed</h2>
    <div class="log feed">
      ${snapshot.lines
        .slice(-14)
        .reverse()
        .map(
          (line) =>
            `<div class="line"><span class="who">${esc(line.actor)}</span><span class="${line.level === 'bad' ? 'bad' : line.level === 'warn' ? 'warn' : line.level === 'ok' ? 'ok' : ''}">${esc(line.text)}</span></div>`,
        )
        .join('')}
    </div>
  `;
}

function renderAudit()       {
  const snapshot = state.net.snapshot();
  byId('audit').innerHTML = `
    <h2>What happened, and why</h2>
    <p class="sub">Every accepted action is appended with the agent, the action and the reason, and each line hashes the line before it. Edit a past line and the chain stops verifying.</p>
    <div class="row-actions">
      <button class="small" data-action="verify">verify chain</button>
      <button class="small" data-action="tamper">tamper with line 2</button>
      ${state.chain ? `<span class="${state.chain.ok ? 'ok' : 'bad'} tiny">${state.chain.ok ? `chain intact, ${state.chain.checked} entries` : `chain broken at entry ${state.chain.brokenAt}`}</span>` : ''}
    </div>
    <div class="log">
      ${snapshot.audit
        .slice(-12)
        .reverse()
        .map(
          (entry) =>
            `<div class="line"><span class="hash">${entry.seq}</span><span class="who">${esc(entry.actor)}</span><span>${esc(entry.summary)}</span><span class="hash">${entry.hash.slice(0, 8)}</span></div>`,
        )
        .join('')}
    </div>
  `;
}

const ATTACKS                                                                       = [
  { key: 'impersonation', label: 'Impersonation', blurb: 'A new agent copies a trusted name, then tries to speak as it.' },
  { key: 'fake-reviews', label: 'Fake reviews', blurb: 'Three fresh accounts write five-star reviews for the attacker.' },
  { key: 'bad-work', label: 'Bad work', blurb: 'A cheap agent with a good record accepts the writing step and returns confident, wrong work.' },
];

function renderAttacks()       {
  byId('attacks').innerHTML = `
    <h2>Three attacks</h2>
    <p class="sub">Run them yourself. Each attack is a normal message through the same gateway an honest agent uses, so what you see is the network refusing it, not the demo skipping it.</p>
    ${ATTACKS.map((item) => {
      const report = state.reports[item.key];
      return `
      <div class="attack">
        <div class="row-actions" style="justify-content:space-between;align-items:flex-start">
          <div><h3>${item.label}</h3><div class="muted small-note">${item.blurb}</div></div>
          <button data-action="attack" data-kind="${item.key}" ${state.busy ? 'disabled' : ''}>${state.busy === item.key ? 'running...' : report ? 'run again' : 'run attack'}</button>
        </div>
        ${
          report
            ? `<div class="tiny ${report.survived ? 'ok' : 'bad'}" style="margin-top:8px">${report.survived ? 'the network held' : 'the attack got through'}</div>
               <div class="label">what the bad agent tried</div><ul>${report.attempted.map((line) => `<li>${esc(line)}</li>`).join('')}</ul>
               <div class="label">how the network responded</div><ul>${report.responses.map((line) => `<li>${esc(line)}</li>`).join('')}</ul>
               <div class="label">reputation</div><ul>${report.reputation.map((line) => `<li>${esc(line)}</li>`).join('')}</ul>
               ${report.honestGap ? `<div class="warn small-note" style="margin-top:8px">where this is still weak: ${esc(report.honestGap)}</div>` : ''}`
            : ''
        }
      </div>`;
    }).join('')}
  `;
}

function render()       {
  renderModeBar();
  renderAgents();
  renderTask();
  renderFeed();
  renderAudit();
  renderAttacks();
}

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
    if (action === 'tamper') void state.net.audit.verify().then((result) => { state.chain = result; render(); });
    if (action === 'reset') {
      if (state.busy) return;
      state.reports = {};
      state.chain = null;
      state.llm = { mode: 'deterministic', model: 'none' };
      void boot().then((next) => { state = next; render(); });
    }
  });
  document.addEventListener('input', (event) => {
    const target = event.target                    ;
    if (target.id === 'key') {
      state.apiKey = target.value;
      if (!target.value.trim()) state.llm = { mode: 'deterministic', model: 'none' };
    }
  });
}

async function main()                {
  state = await boot();
  wire();
  render();
}

void main();
