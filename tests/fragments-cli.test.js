import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import test from 'node:test';
import { applyStage } from '../changes/plan.js';
import { generateSyntheticCollector, signContent } from '../policy/signing.js';
import { operators, promises, topologyModel, viableChange } from '../examples/scenario.js';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');

function call(...args) {
  return spawnSync(process.execPath, [join(root, 'bin', 'review.js'), ...args], {
    encoding: 'utf-8', cwd: root
  });
}

function json(result) {
  return JSON.parse(result.stdout);
}

function errorJson(result) {
  const line = result.stderr.split('\n').find(item => item.trimStart().startsWith('{'));
  return JSON.parse(line);
}

test('片段命令通过公开 CLI 完成提交、覆盖查询、撤回重核与阶段认可', t => {
  const dir = mkdtempSync(join(tmpdir(), 'fragment-cli-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const db = join(dir, 'review.sqlite');
  function file(name, value) {
    const path = join(dir, name);
    writeFileSync(path, JSON.stringify(value), { mode: 0o600 });
    return path;
  }
  const net = topologyModel();
  const groupOperators = [
    ...operators,
    { id: 'edge-team', role: 'group', group: 'edge-group' },
    { id: 'core-team', role: 'group', group: 'core-group' }
  ];
  const groups = [
    { id: 'edge-group', devices: ['radio', 'relay'] },
    { id: 'core-group', devices: ['core', 'clinical-edge'] }
  ];

  const initialized = call('initialize', db, file('init.json', { topology: net, contracts: promises, operators: groupOperators, groups }));
  assert.equal(initialized.status, 0, initialized.stderr);

  const edgeKey = generateSyntheticCollector();
  const coreKey = generateSyntheticCollector();
  const grantedEdge = call('grant-collector', db, 'security-reviewer',
    file('grant-edge.json', { id: 'edge-collector-a', group: 'edge-group', publicKey: edgeKey.publicKey }));
  assert.equal(grantedEdge.status, 0, grantedEdge.stderr);
  const grantedCore = call('grant-collector', db, 'security-reviewer',
    file('grant-core.json', { id: 'core-collector-a', group: 'core-group', publicKey: coreKey.publicKey }));
  assert.equal(grantedCore.status, 0, grantedCore.stderr);

  const plan = viableChange(net, 'cli-fragment-plan');
  const registered = json(call('register', db, 'net-operator', file('plan.json', plan)));
  const approved = call('approve', db, 'security-reviewer', plan.id, registered.review.candidate);
  assert.equal(approved.status, 0, approved.stderr);

  const stageOne = applyStage(net, plan.stages[0]);
  function fragmentFile(name, options) {
    const { id, group, collector, key, devices, step = 1, stage = plan.stages[step - 1].id } = options;
    const content = {
      id, plan: plan.id, step, stage, group, collector,
      submittedAt: '2026-12-03T02:00:00.000Z', replaces: [],
      devices: devices.map(deviceId => structuredClone(stageOne.devices.find(item => item.id === deviceId)))
    };
    return file(name, { ...content, signature: signContent(content, key.privateKey) });
  }

  const edgeFile = fragmentFile('edge-frag.json', {
    id: 'cli-frag-edge', group: 'edge-group', collector: 'edge-collector-a', key: edgeKey,
    devices: ['radio', 'relay']
  });
  const submitted = call('submit-fragment', db, 'edge-team', edgeFile);
  assert.equal(submitted.status, 0, submitted.stderr);
  assert.equal(json(submitted).fragment.id, 'cli-frag-edge');

  const partial = call('fragment-coverage', db, plan.id, '1');
  assert.equal(partial.status, 2);
  assert.equal(json(partial).state, 'incomplete');
  assert.deepEqual(json(partial).missing.map(item => item.device).sort(), ['clinical-edge', 'core']);

  const premature = call('confirm-stage', db, 'field-observer', plan.id, '1');
  assert.equal(premature.status, 1);
  assert.equal(errorJson(premature).error, 'stage_coverage_incomplete');

  const coreFile = fragmentFile('core-frag.json', {
    id: 'cli-frag-core', group: 'core-group', collector: 'core-collector-a', key: coreKey,
    devices: ['core', 'clinical-edge']
  });
  assert.equal(call('submit-fragment', db, 'core-team', coreFile).status, 0);
  const ready = call('fragment-coverage', db, plan.id, '1');
  assert.equal(ready.status, 0);
  assert.equal(json(ready).state, 'ready');

  const confirmed = call('confirm-stage', db, 'field-observer', plan.id, '1');
  assert.equal(confirmed.status, 0, confirmed.stderr);
  assert.equal(json(confirmed).status, 'observing');

  const revoked = call('revoke-collector', db, 'security-reviewer', 'edge-collector-a', 'CLI 演练撤回');
  assert.equal(revoked.status, 0, revoked.stderr);
  const revokedView = json(call('my-fragments', db, 'edge-team'));
  assert.equal(revokedView.fragments[0].authorizationNow.status, 'revoked');

  const verified = call('verify', db);
  assert.equal(verified.status, 0, verified.stderr);
  assert.equal(json(verified).passed, true);
  const history = json(call('history', db, '0', '100'));
  assert.ok(history.entries.some(row => row.entry.kind === 'fragment_submitted'));
  assert.ok(history.entries.some(row => row.entry.kind === 'collector_revoked'));

  const wrongRole = call('my-fragments', db, 'field-observer');
  assert.equal(wrongRole.status, 1);
  assert.equal(errorJson(wrongRole).error, 'unauthorized_role');

  const unknownCommand = call('frobnicate', db);
  assert.equal(unknownCommand.status, 1);
});
