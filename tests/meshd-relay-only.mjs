// MESHD, MESH_ROSTER and IROH_RELAY point to locally built binaries.
import assert from 'node:assert/strict';
import {execFileSync, spawn} from 'node:child_process';
import {once} from 'node:events';
import {mkdtemp, mkdir, writeFile, rm} from 'node:fs/promises';
import net from 'node:net';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {setTimeout as sleep} from 'node:timers/promises';
import {MeshCoreClient} from '../bindings/node/client.mjs';

const base = await mkdtemp(join(tmpdir(), 'meshd-relay-only-'));
const children = [];
let calls = 0;
const app = net.createServer({allowHalfOpen: true}, socket => {
  let data = '';
  socket.on('data', chunk => { data += chunk; });
  socket.on('end', () => {
    const request = JSON.parse(data);
    socket.end(JSON.stringify({...request, calls: ++calls}));
  });
});
const roster = (...args) => execFileSync(process.env.MESH_ROSTER, args, {encoding: 'utf8'}).trim();
try {
  const listener = net.createServer();
  listener.listen(0, '127.0.0.1');
  await once(listener, 'listening');
  const port = listener.address().port;
  await new Promise(resolve => listener.close(resolve));
  const relayUrl = `http://127.0.0.1:${port}/`;
  const relayConfig = join(base, 'relay.toml');
  await writeFile(relayConfig, `http_bind_addr = "127.0.0.1:${port}"\nenable_relay = true\nenable_quic_addr_discovery = false\nenable_metrics = false\n`);
  children.push(spawn(process.env.IROH_RELAY, ['--dev', '--config-path', relayConfig], {stdio: ['ignore', 'ignore', 'inherit']}));
  const domainKey = join(base, 'domain');
  const pub = roster('keygen', '--key', domainKey);
  const paths = [join(base, 'a'), join(base, 'b')];
  const nodes = [];
  for (const [i, path] of paths.entries()) {
    await mkdir(path, {mode: 0o700});
    const id = roster('keygen', '--key', join(path, 'node.key'));
    nodes.push({node_id: id, name: String(i), priority: i, roles: ['candidate'], relay_url: relayUrl});
  }
  await writeFile(join(base, 'draft'), JSON.stringify({domain_id: 'isolated-test', version: 1, issued_at_hlc: {physical_ms: 1, logical: 0}, nodes, relays: [{url: relayUrl, class: 'own'}]}));
  const signed = join(base, 'signed');
  await writeFile(signed, roster('sign', join(base, 'draft'), '--key', domainKey));
  const appPath = join(base, 'echo.sock');
  app.listen(appPath);
  await once(app, 'listening');
  for (const path of paths) {
    const config = execFileSync(process.env.MESHD, ['init-config', signed, pub, join(path, 'core.sock'), path], {encoding: 'utf8'});
    await writeFile(join(path, 'config'), `relay_only = true\n${config.replace('use_n0_public_relays = true', 'use_n0_public_relays = false')}\n[services]\necho = ${JSON.stringify(appPath)}\n`);
    children.push(spawn(process.env.MESHD, ['--config', join(path, 'config')], {stdio: ['ignore', 'ignore', 'inherit']}));
  }
  const clients = paths.map(path => new MeshCoreClient(join(path, 'core.sock')));
  for (let i = 0; i < 200; i++) {
    if ((await clients[0].status())?.relay && (await clients[1].status())?.relay) break;
    await sleep(100);
  }
  assert((await clients[0].status())?.relay);
  assert((await clients[1].status())?.relay);
  const request = {peer: nodes[1].node_id, service: 'echo', task_id: 'same', body: {value: 'fixture'}};
  const [a, b] = await Promise.all([clients[0].send(request), clients[0].send(request)]);
  assert.equal(a.peer, nodes[0].node_id);
  assert.deepEqual(a.body, request.body);
  assert.deepEqual(a, b);
  assert.equal(calls, 1);
  await assert.rejects(clients[0].send({...request, body: {value: 'collision'}}));
  console.log('PASS relay-only named RPC, authenticated peer, duplicate coalescing, collision denial');
} finally {
  await Promise.all(children.map(async child => {
    if (child.exitCode !== null || child.signalCode !== null) return;
    const stopped = once(child, 'exit'); child.kill(); await stopped;
  }));
  app.close();
  await rm(base, {recursive: true, force: true});
}
