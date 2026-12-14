// Black-box contract fixture. MESHD and MESH_ROSTER identify built binaries.
import assert from 'node:assert/strict';
import {execFileSync, spawn} from 'node:child_process';
import {once} from 'node:events';
import {mkdtemp, mkdir, writeFile, rm} from 'node:fs/promises';
import http from 'node:http';
import net from 'node:net';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {setTimeout as sleep} from 'node:timers/promises';

const root = await mkdtemp(join(tmpdir(), 'meshd-peer-contract-'));
const processes = [];
const roster = (...args) => execFileSync(process.env.MESH_ROSTER, args, {encoding:'utf8'}).trim();
const httpJson = (socketPath, method, path, body) => new Promise((resolve, reject) => {
  const data = body === undefined ? null : JSON.stringify(body);
  const req = http.request({socketPath, method, path, headers: data === null ? {} : {
    'content-type':'application/json', 'content-length':Buffer.byteLength(data),
  }, timeout: 8000}, res => {
    let result = '';
    res.on('data', chunk => result += chunk);
    res.on('end', () => { try { resolve({status:res.statusCode, body:JSON.parse(result)}); } catch (e) { reject(e); } });
  });
  req.on('timeout', () => req.destroy(new Error('local HTTP deadline')));
  req.on('error', reject);
  req.end(data);
});
const stop = async child => {
  if (child.exitCode !== null || child.signalCode !== null) return;
  const done = once(child, 'exit'); child.kill(); await done;
};
const waitReady = async socket => {
  for (let i=0; i<100; i++) {
    try { if ((await httpJson(socket, 'GET', '/v1/status')).status === 200) return; } catch {}
    await sleep(100);
  }
  throw new Error('daemon not ready');
};
let calls = 0;
const app = net.createServer({allowHalfOpen:true}, socket => {
  let data = '';
  socket.on('data', chunk => data += chunk);
  socket.on('end', () => {
    const request = JSON.parse(data); calls++;
    socket.end(JSON.stringify(request));
  });
});

try {
  const publicKey = roster('keygen', '--key', join(root, 'signing-key'));
  const nodes = [];
  const dirs = [join(root, 'a'), join(root, 'b'), join(root, 'unlisted-sender')];
  for (const [i, dir] of dirs.entries()) {
    await mkdir(dir, {mode:0o700});
    const node_id = roster('keygen', '--key', join(dir, 'node.key'));
    const {createSocket} = await import('node:dgram');
    const udp = createSocket('udp4'); udp.bind(0, '127.0.0.1'); await once(udp, 'listening');
    const address = `127.0.0.1:${udp.address().port}`; udp.close();
    nodes.push({node_id,name:String(i),priority:i,roles:['candidate'],addrs_hint:[address]});
  }
  const unknown = roster('keygen', '--key', join(root, 'unknown.key'));
  assert.notEqual(nodes[0].node_id, nodes[1].node_id);
  const draft = join(root, 'draft');
  await writeFile(draft, JSON.stringify({domain_id:'local-test',version:1,issued_at_hlc:{physical_ms:1,logical:0},nodes:nodes.slice(0,2)}));
  const signed = join(root, 'signed');
  await writeFile(signed, roster('sign', draft, '--key', join(root, 'signing-key')));
  await writeFile(draft, JSON.stringify({domain_id:'local-test',version:1,issued_at_hlc:{physical_ms:1,logical:0},nodes}));
  const attackerRoster = join(root, 'attacker-roster');
  await writeFile(attackerRoster, roster('sign', draft, '--key', join(root, 'signing-key')));
  const appSocket = join(root, 'app.sock'); app.listen(appSocket); await once(app, 'listening');
  const start = async (i, rosterFile = signed) => {
    const dir = dirs[i];
    const config = execFileSync(process.env.MESHD, ['init-config', rosterFile, publicKey, join(dir, 'core.sock'), dir], {encoding:'utf8'});
    await writeFile(join(dir, 'config'), `bind_addr = "${nodes[i].addrs_hint[0]}"\n${config.replace('use_n0_public_relays = true','use_n0_public_relays = false')}\n[services]\necho = ${JSON.stringify(appSocket)}\n`);
    const child = spawn(process.env.MESHD, ['--config',join(dir,'config')], {stdio:['ignore','ignore','inherit']});
    processes.push(child); await waitReady(join(dir,'core.sock')); return child;
  };
  await start(0); let receiver = await start(1);
  const socket = join(dirs[0], 'core.sock');
  const send = (peer, body, task_id) => httpJson(socket, 'POST', '/v1/send', {peer,service:'echo',task_id,body});
  const result = await send(nodes[1].node_id, {message:'hello',peer:unknown}, 'exchange');
  assert.equal(result.status, 200);
  assert.equal(result.body.peer, nodes[0].node_id, 'sender identity must come from authenticated transport, not body');
  assert.equal(result.body.body.peer, unknown);
  assert.match(result.body.peer, /^[0-9a-f]{64}$/);
  assert.equal(calls, 1);
  const denied = await send(unknown, {}, 'unknown');
  assert.equal(denied.status, 403); assert.deepEqual(denied.body, {error:'peer_not_trusted'}); assert.equal(calls, 1);
  await stop(receiver);
  const unavailable = await send(nodes[1].node_id, {}, 'unavailable');
  assert.equal(unavailable.status, 502); assert.deepEqual(unavailable.body, {error:'delivery_unknown'}); assert.equal(calls, 1);
  receiver = await start(1);
  const restarted = await send(nodes[1].node_id, {}, 'restart');
  assert.equal(restarted.status, 200); assert.equal(restarted.body.peer, nodes[0].node_id);
  assert.equal((await httpJson(join(dirs[1], 'core.sock'), 'GET', '/v1/status')).body.node_id, nodes[1].node_id);
  await start(2, attackerRoster);
  const beforeDeniedInbound = calls;
  const unlisted = await httpJson(join(dirs[2], 'core.sock'), 'POST', '/v1/send', {
    peer:nodes[1].node_id, service:'echo', task_id:'unlisted', body:{peer:nodes[0].node_id},
  });
  assert.equal(unlisted.status, 502); assert.deepEqual(unlisted.body, {error:'delivery_unknown'});
  assert.equal(calls, beforeDeniedInbound, 'unlisted authenticated sender must not reach service');
  await stop(receiver);
  await writeFile(draft, JSON.stringify({domain_id:'local-test',version:2,issued_at_hlc:{physical_ms:2,logical:0},nodes:nodes.slice(1)}));
  const updatedRoster = join(root, 'updated-roster');
  await writeFile(updatedRoster, roster('sign', draft, '--key', join(root, 'signing-key')));
  receiver = await start(1, updatedRoster);
  const beforeRevoked = calls;
  const revoked = await send(nodes[1].node_id, {}, 'revoked');
  assert.equal(revoked.status, 502); assert.deepEqual(revoked.body, {error:'delivery_unknown'});
  assert.equal(calls, beforeRevoked, 'removed sender must not reach service after receiver restart');
  const replacement = await httpJson(join(dirs[2], 'core.sock'), 'POST', '/v1/send', {
    peer:nodes[1].node_id, service:'echo', task_id:'replacement', body:{peer:nodes[0].node_id},
  });
  assert.equal(replacement.status, 200);
  assert.equal(replacement.body.peer, nodes[2].node_id, 'replacement is a distinct authenticated identity');
  console.log('PASS verified sender, spoofed body, unlisted denial, unavailable, restart, roster removal and distinct replacement key');
} finally {
  await Promise.all(processes.map(stop));
  app.close();
  await rm(root,{recursive:true,force:true});
}
