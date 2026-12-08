import { assert, agent, create, open, save } from '../support/control.mjs';

export async function controlConnectionBoundary(c) {
  const profile = 'control-connections'; await create(c, profile); await open(c, profile);
  // Keep only test operation names and timestamps in memory. Flush once after
  // the case settles so a lost host still leaves the last in-flight operation.
  const calls = [];
  async function observe(role, operation, execute) {
    const call = { role, operation, startedAt: new Date().toISOString() };
    calls.push(call);
    try {
      const result = await execute();
      call.status = 'returned';
      return result;
    } catch (error) {
      call.status = 'rejected';
      call.code = error?.detail?.code;
      throw error;
    } finally { call.finishedAt = new Date().toISOString(); }
  }
  const attach = role => observe(role, 'attach', () => agent(c, profile, 'fictional ' + role));
  let completed = false;
  try {
    const first = await attach('first'), observer = await attach('observer');
    assert.notEqual(first.hello.attachment.id, observer.hello.attachment.id);
    first.close();
    calls.push({ role: 'first', operation: 'disconnect', finishedAt: new Date().toISOString() });
    const fresh = await attach('fresh'); assert.notEqual(fresh.hello.attachment.id, first.hello.attachment.id);
    await save(c.output + '/observations.json', { first: first.hello, observer: observer.hello, fresh: fresh.hello });
    completed = true;
    return { boundary: 'distinct attachment IDs for concurrent and reconnected clients', shellPresentation: 'unavailable', actionDrain: 'unavailable:ABR-30' };
  } finally {
    try { await save(c.output + '/protected-calls.json', calls); }
    catch (error) { if (completed) throw error; }
  }
}
