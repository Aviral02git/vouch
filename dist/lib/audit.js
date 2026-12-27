import { sha256Hex } from './crypto.js';
                                          

/**
 * Append-only audit log. Each entry hashes the previous hash plus its own
 * content, so editing any past line breaks every hash after it. The "verify
 * chain" button re-walks the whole log and reports the first broken link.
 */
export class AuditLog {
          entries               = [];

  async append(actor        , kind        , summary        )                      {
    const prevHash = this.entries.length ? this.entries[this.entries.length - 1].hash : 'genesis';
    const seq = this.entries.length + 1;
    const ts = Date.now();
    const hash = await sha256Hex(`${seq}|${ts}|${actor}|${kind}|${summary}|${prevHash}`);
    const entry             = { seq, ts, actor, kind, summary, prevHash, hash };
    this.entries.push(entry);
    return entry;
  }

  list()               {
    return this.entries.map((entry) => ({ ...entry }));
  }

  /** Recompute the chain and report the first entry that does not match. */
  async verify()                                                               {
    let prevHash = 'genesis';
    for (const entry of this.entries) {
      const expected = await sha256Hex(
        `${entry.seq}|${entry.ts}|${entry.actor}|${entry.kind}|${entry.summary}|${prevHash}`,
      );
      if (entry.prevHash !== prevHash || entry.hash !== expected) {
        return { ok: false, brokenAt: entry.seq, checked: entry.seq };
      }
      prevHash = entry.hash;
    }
    return { ok: true, checked: this.entries.length };
  }

  /** Used by the demo to show the log catching a tampered line. */
  tamperForDemo(seq        )       {
    const entry = this.entries.find((item) => item.seq === seq);
    if (entry) entry.summary = `${entry.summary} (edited after the fact)`;
  }
}
