                                                               

/**
 * The job the three agents do together: turn five raw log lines into one
 * structured incident report that a machine can check. It is small on purpose.
 * Every check below is deterministic, which is what lets the network judge work
 * without asking a model whether the work is good.
 */
export const INCIDENT_LOGS = [
  '14:01:58 payments-api INFO  health check ok',
  '14:02:03 payments-api ERROR upstream TLS handshake failed: certificate expired 2026-12-27T14:00:00Z',
  '14:02:04 checkout-web ERROR POST /checkout 502 (upstream payments-api)',
  '14:02:11 checkout-web ERROR POST /checkout 502 (upstream payments-api)',
  '14:02:12 metrics     WARN  failed_checkouts_total 1284',
  '14:03:40 oncall      INFO  paged payments team',
];

export const GROUND_TRUTH = {
  service: 'payments-api',
  rootCause: 'expired TLS certificate on payments-api',
  firstSeen: '14:02',
  failedCheckouts: 1284,
  severity: 'high'         ,
};

                        
                  
                
                    
                          
                     
 

                         
                                      
                          
                 
 

                                 
                     
                                      
                    
                          
                    
                          
 

export const TASK_ID = 'task-inc-2041';

/** Step 1, research: pull the facts out of the log lines. */
export function research(logs           = INCIDENT_LOGS)        {
  const errorLine = logs.find((line) => line.includes('ERROR') && line.includes('payments-api')) ?? '';
  const firstSeen = errorLine.slice(0, 5);
  const metric = logs.find((line) => line.includes('failed_checkouts_total')) ?? '';
  const failedCheckouts = Number(metric.trim().split(/\s+/).pop() ?? 0);
  return {
    service: 'payments-api',
    error: 'certificate expired 2026-12-27T14:00:00Z',
    firstSeen,
    failedCheckouts,
    evidence: [errorLine, metric].filter(Boolean),
  };
}

/** Step 2, analysis: a stated rule, not a hunch. */
export function analyse(facts       )         {
  const revenuePath = facts.service === 'payments-api';
  const severity                     =
    revenuePath && facts.failedCheckouts > 1000 ? 'high' : revenuePath ? 'medium' : 'low';
  return {
    severity,
    failedCheckouts: facts.failedCheckouts,
    reason: `rule: a payment-path failure with more than 1000 failed checkouts is high severity (${facts.failedCheckouts} seen)`,
  };
}

/** Step 3, writing: assemble the report from the facts and the analysis. */
export function writeReport(facts       , impact        )                 {
  return {
    incidentId: 'INC-2041',
    severity: impact.severity,
    rootCause: 'expired TLS certificate on payments-api',
    affectedService: facts.service,
    firstSeen: facts.firstSeen,
    failedCheckouts: impact.failedCheckouts,
  };
}

/** The verifier's five checks. Any failed check blocks the escrow. */
export function verifyReport(report         , by        )               {
  const value = (report ?? {})                           ;
  const checks                      = [
    {
      id: 'service',
      label: 'affected service is the one in the logs',
      pass: value.affectedService === GROUND_TRUTH.service,
      detail: `expected ${GROUND_TRUTH.service}, got ${String(value.affectedService)}`,
    },
    {
      id: 'root-cause',
      label: 'root cause names the expired certificate',
      pass: /expired/i.test(String(value.rootCause)) && /certificate/i.test(String(value.rootCause)),
      detail: `got "${String(value.rootCause)}"`,
    },
    {
      id: 'severity',
      label: 'severity follows the stated rule',
      pass: value.severity === GROUND_TRUTH.severity,
      detail: `expected ${GROUND_TRUTH.severity}, got ${String(value.severity)}`,
    },
    {
      id: 'first-seen',
      label: 'first seen time matches the first error line',
      pass: value.firstSeen === GROUND_TRUTH.firstSeen,
      detail: `expected ${GROUND_TRUTH.firstSeen}, got ${String(value.firstSeen)}`,
    },
    {
      id: 'count',
      label: 'failed checkout count matches the metric line',
      pass: value.failedCheckouts === GROUND_TRUTH.failedCheckouts,
      detail: `expected ${GROUND_TRUTH.failedCheckouts}, got ${String(value.failedCheckouts)}`,
    },
  ];
  return { taskId: TASK_ID, by, checks, passed: checks.every((check) => check.pass), ts: Date.now() };
}

/** The bad-work deliverable: plausible, confident, wrong. */
export function badReport()                 {
  return {
    incidentId: 'INC-2041',
    severity: 'low',
    rootCause: 'database connection pool exhausted on payments-api',
    affectedService: 'payments-api',
    firstSeen: '14:02',
    failedCheckouts: 1284,
  };
}
