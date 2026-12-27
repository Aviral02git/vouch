                                                                      

export const START_SCORE = 50;

export function emptyReputation()                   {
  return {
    verifiedPasses: 0,
    verifiedFails: 0,
    rejectedMessages: 0,
    reviews: [],
    quarantined: false,
    flags: [],
    receipts: [],
  };
}

/** A reviewer only carries weight once it has done verified work of its own. */
export function reviewerWeight(record                              )         {
  if (!record || record.quarantined) return 0;
  return Math.min(1, record.verifiedPasses / 3);
}

/**
 * Reputation is a Beta-style ratio, not a sum, so extra accounts cannot buy it.
 *
 *   score = 100 * (2 + 2*passes + reviewCredit) / (4 + 2*passes + 3*fails + reviewCredit + 2*rejected)
 *
 * The +2/+4 prior means a brand new agent starts at 50 and one lucky pass cannot
 * make it trusted. Reviews are worth at most one pass each, they only count once
 * per reviewer, and a reviewer with no verified work is worth zero.
 */
export function scoreOf(record                  )         {
  const credit = reviewCredit(record);
  const numerator = 2 + 2 * record.verifiedPasses + credit;
  const denominator =
    4 + 2 * record.verifiedPasses + 3 * record.verifiedFails + credit + 2 * record.rejectedMessages;
  const score = Math.round((100 * numerator) / denominator);
  return Math.max(0, Math.min(100, score));
}

/** Reviews that survive: not voided, one per reviewer, weighted by the reviewer. */
export function reviewCredit(record                  )         {
  const seen = new Set        ();
  let credit = 0;
  for (const review of record.reviews) {
    if (review.voided || seen.has(review.from)) continue;
    seen.add(review.from);
    credit += review.weight;
  }
  return credit;
}

export function describeScore(record                  )         {
  const parts = [
    `${record.verifiedPasses} verified pass(es)`,
    `${record.verifiedFails} verified fail(s)`,
    `${reviewCredit(record).toFixed(2)} review credit`,
  ];
  if (record.rejectedMessages) parts.push(`${record.rejectedMessages} rejected message(s)`);
  if (record.quarantined) parts.push('quarantined');
  return parts.join(', ');
}

/**
 * A review ring: three or more brand-new accounts, created within three minutes
 * of each other, with no verified work, reviewing the same agent and nothing
 * else. Real users do not arrive in a batch with nothing to show.
 */
export function detectReviewRing(
  target        ,
  reviews          ,
  lookup                                                                                  ,
)                                                         {
  const reviewers = Array.from(new Set(reviews.filter((r) => r.about === target).map((r) => r.from)));
  if (reviewers.length < 3) {
    return { isRing: false, members: [], reason: 'fewer than three reviewers' };
  }
  const records = reviewers
    .map((did) => ({ did, found: lookup(did) }))
    .filter((item) => item.found !== undefined);
  const allNew = records.every((item) => (item.found .record.verifiedPasses ?? 0) === 0);
  const times = records.map((item) => item.found .profile.createdAt).sort((a, b) => a - b);
  const withinWindow = times.length > 0 && times[times.length - 1] - times[0] <= 180_000;
  const onlyThisTarget = records.every((item) => {
    const own = item.found .record.reviews.filter((review) => review.from === item.did);
    return own.every((review) => review.about === target);
  });
  const isRing = allNew && withinWindow && onlyThisTarget;
  return {
    isRing,
    members: isRing ? reviewers : [],
    reason: isRing
      ? `${reviewers.length} accounts, no verified work, created inside three minutes, reviewing only this agent`
      : 'reviewers do not match the ring pattern',
  };
}
