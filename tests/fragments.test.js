import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { openReview } from '../changes/session.js';
import { applyStage } from '../changes/plan.js';
import { generateSyntheticCollector, signContent } from '../policy/signing.js';
import { digest } from '../policy/values.js';
import { operators, promises, topologyModel, viableChange } from '../examples/scenario.js';

const at = '2026-12-03T01:00:00.000Z';
const error = code => exception => exception.code === code;

const groupOperators = [
  ...operators,
  { id: 'edge-team', role: 'group', group: 'edge-group' },
  { id: 'core-team', role: 'group', group: 'core-group' }
];
const groups = [
  { id: 'edge-group', devices: ['radio', 'relay'] },
  { id: 'core-group', devices: ['core', 'clinical-edge'] }
];

function fixture(t) {
  const dir = mkdtempSync(join(tmpdir(), 'transfer-fragments-'));
  const file = join(dir, 'review.sqlite');
  const topology = topologyModel();
  let api = openReview(file, () => at);
  const keys = {
    edgeA: generateSyntheticCollector(),
    edgeB: generateSyntheticCollector(),
    coreA: generateSyntheticCollector()
  };
  api.initialize({ topology, contracts: promises, operators: groupOperators, groups });
  api.grantCollector('security-reviewer', { id: 'edge-collector-a', group: 'edge-group', publicKey: keys.edgeA.publicKey });
  api.grantCollector('security-reviewer', { id: 'core-collector-a', group: 'core-group', publicKey: keys.coreA.publicKey });
  const plan = viableChange(topology, 'fragment-plan');
  const registered = api.register('net-operator', plan);
  api.approve('security-reviewer', plan.id, registered.review.candidate);
  const stageOne = applyStage(topology, plan.stages[0]);
  const stageTwo = applyStage(stageOne, plan.stages[1]);
  t.after(() => {
    api.close();
    rmSync(dir, { force: true, recursive: true });
  });
  return {
    dir, file, topology, api: () => api,
    restart() {
      api.close();
      api = openReview(file, () => at);
      return api;
    },
    keys, plan, stageOne, stageTwo
  };
}

function fragment(f, options) {
  const { id, step = 1, stage, group, collector, key, topo, devices, replaces = [], submittedAt = at, mutate } = options;
  const content = {
    id, plan: f.plan.id, step, stage: stage ?? f.plan.stages[step - 1].id,
    group, collector, submittedAt, replaces,
    devices: devices.map(deviceId => structuredClone(topo.devices.find(item => item.id === deviceId)))
  };
  if (mutate) mutate(content);
  return { ...content, signature: signContent(content, key.privateKey) };
}

function edgeStageOne(f, id = 'frag-edge-s1', collector = 'edge-collector-a', key = f.keys.edgeA, extra = {}) {
  return fragment(f, { id, group: 'edge-group', collector, key, topo: f.stageOne,
    devices: ['radio', 'relay'], ...extra });
}
function coreStageOne(f, id = 'frag-core-s1') {
  return fragment(f, { id, group: 'core-group', collector: 'core-collector-a', key: f.keys.coreA,
    topo: f.stageOne, devices: ['core', 'clinical-edge'] });
}
function edgeStageTwo(f, id = 'frag-edge-s2-a', collector = 'edge-collector-a', key = f.keys.edgeA, extra = {}) {
  return fragment(f, { id, step: 2, group: 'edge-group', collector, key, topo: f.stageTwo,
    devices: ['radio', 'relay'], ...extra });
}
function coreStageTwo(f, id = 'frag-core-s2') {
  return fragment(f, { id, step: 2, group: 'core-group', collector: 'core-collector-a', key: f.keys.coreA,
    topo: f.stageTwo, devices: ['core', 'clinical-edge'] });
}

test('两组片段按阶段提交，迟到组缺失时已有证据仍可核对，齐全后由观察员组装认可', t => {
  const f = fixture(t);
  const api = f.api();
  const edge = edgeStageOne(f);
  api.submitFragment('edge-team', edge);
  const partial = api.fragmentCoverage(f.plan.id, 1);
  assert.equal(partial.state, 'incomplete');
  assert.equal(partial.passed, false);
  assert.deepEqual(partial.missing.map(item => item.device).sort(), ['clinical-edge', 'core']);
  const radio = partial.boundaries.find(item => item.device === 'radio');
  assert.equal(radio.status, 'covered');
  assert.equal(radio.exports[0].fragment, edge.id);
  assert.equal(radio.exports[0].authorizationAtSubmission.id, 'edge-collector-a');
  const mine = api.myFragments('edge-team', f.plan.id);
  assert.equal(mine.fragments[0].used, false);
  assert.equal(mine.fragments[0].authorizationAtSubmission.status, 'active');

  assert.throws(() => api.confirmStage('field-observer', f.plan.id, 1), error('stage_coverage_incomplete'));
  api.submitFragment('core-team', coreStageOne(f));
  const ready = api.fragmentCoverage(f.plan.id, 1);
  assert.equal(ready.state, 'ready');
  assert.equal(ready.passed, true);
  assert.equal(ready.assembly.matches, true);
  assert.equal(ready.assembly.reviewPass, true);
  const confirmed = api.confirmStage('field-observer', f.plan.id, 'edge-refresh');
  assert.equal(confirmed.status, 'observing');
  assert.equal(confirmed.cursor, 1);
  assert.equal(confirmed.confirmation.via, 'fragments');
  assert.deepEqual(confirmed.confirmation.fragments.sort(), ['frag-core-s1', 'frag-edge-s1']);
  const historical = api.fragmentCoverage(f.plan.id, 1);
  assert.equal(historical.state, 'confirmed');
  assert.equal(historical.via, 'fragments');
  assert.equal(historical.formal.actor, 'field-observer');
  assert.equal(api.myFragments('edge-team').fragments[0].used, true);
  assert.deepEqual(api.verifyRecords().issues, []);
});

test('签章与角色边界被强制：伪签名、跨组提交、未登记采集端和越权查询都拒绝', t => {
  const f = fixture(t);
  const api = f.api();
  assert.throws(() => api.grantCollector('net-operator', {
    id: 'x', group: 'edge-group', publicKey: f.keys.edgeA.publicKey }), error('unauthorized_role'));
  assert.throws(() => api.submitFragment('security-reviewer', edgeStageOne(f)), error('unauthorized_role'));
  assert.throws(() => api.myFragments('field-observer'), error('unauthorized_role'));
  assert.throws(() => api.confirmStage('edge-team', f.plan.id, 1), error('unauthorized_role'));

  const forged = edgeStageOne(f);
  forged.signature = '0'.repeat(128);
  assert.throws(() => api.submitFragment('edge-team', forged), error('bad_signature'));

  // edge 组操作员提交 core 组的合法签署片段：角色绑定先于签名被拒绝。
  assert.throws(() => api.submitFragment('edge-team', coreStageOne(f)), error('group_scope'));
  // 声称本组却夹带其他组设备：责任范围拒绝。
  const trespass = edgeStageOne(f, 'frag-trespass');
  trespass.devices.push(structuredClone(f.stageOne.devices.find(item => item.id === 'core')));
  assert.throws(() => api.submitFragment('edge-team', trespass), error('device_outside_group'));

  const unknown = edgeStageOne(f, 'frag-unknown', 'ghost-collector', f.keys.edgeA);
  assert.throws(() => api.submitFragment('edge-team', unknown), error('collector_unknown'));

  const badKey = { id: 'bad-key', group: 'edge-group', publicKey: 'not-a-key' };
  assert.throws(() => api.grantCollector('security-reviewer', badKey), error('invalid_collector_key'));
  assert.throws(() => api.revokeCollector('security-reviewer', 'nobody', 'x'), error('collector_unknown'));
});

test('撤回签署权只影响未形成正式观察的证据，已确认阶段保留提交时真相', t => {
  const f = fixture(t);
  const api = f.api();
  api.submitFragment('edge-team', edgeStageOne(f));
  api.submitFragment('core-team', coreStageOne(f));
  api.confirmStage('field-observer', f.plan.id, 1);
  const observationHash = api.status(f.plan.id).plan.observations[0].hash;

  api.submitFragment('edge-team', edgeStageTwo(f));
  api.revokeCollector('security-reviewer', 'edge-collector-a', '合成演练撤回：疑似密钥外泄');
  assert.throws(() => api.submitFragment('edge-team', edgeStageTwo(f, 'frag-edge-late', 'edge-collector-a')),
    error('collector_revoked'));
  assert.throws(() => api.revokeCollector('security-reviewer', 'edge-collector-a', '再次撤回'),
    error('grant_not_active'));

  // 其他组已交付的有效证据仍可核对。
  api.submitFragment('core-team', coreStageTwo(f));
  const pending = api.fragmentCoverage(f.plan.id, 2);
  assert.equal(pending.state, 'incomplete');
  const edgeRadio = pending.boundaries.find(item => item.device === 'radio');
  assert.equal(edgeRadio.status, 'unauthorized');
  assert.ok(edgeRadio.exports[0].reasons.includes('collector_revoked'));
  const coreDevice = pending.boundaries.find(item => item.device === 'core');
  assert.equal(coreDevice.status, 'covered');
  assert.equal(coreDevice.exports[0].signatureValid, true);

  // 已正式观察的阶段不受撤回影响：真相、片段和提交时授权都保留。
  const frozen = api.fragmentCoverage(f.plan.id, 1);
  assert.equal(frozen.state, 'confirmed');
  assert.equal(frozen.formal.hash, observationHash);
  const frozenEdge = frozen.boundaries.find(item => item.device === 'radio');
  assert.equal(frozenEdge.status, 'confirmed');
  assert.equal(frozenEdge.exports[0].fragment, 'frag-edge-s1');
  assert.equal(frozenEdge.exports[0].authorizationAtSubmission.status, 'active');
  assert.equal(frozenEdge.exports[0].grantStatus, 'revoked');
  assert.equal(api.status(f.plan.id).plan.cursor, 1);

  // 新采集端登记并重新提交后，阶段才能认可。
  api.grantCollector('security-reviewer', {
    id: 'edge-collector-b', group: 'edge-group', publicKey: f.keys.edgeB.publicKey });
  api.submitFragment('edge-team', edgeStageTwo(f, 'frag-edge-s2-b', 'edge-collector-b', f.keys.edgeB));
  const retried = api.fragmentCoverage(f.plan.id, 2);
  assert.equal(retried.state, 'ready');
  assert.equal(retried.assembly.matches, true);
  const done = api.confirmStage('field-observer', f.plan.id, 2);
  assert.equal(done.status, 'completed');
  assert.equal(done.cursor, 2);
  assert.equal(api.status().current, digest(f.stageTwo));

  const mine = api.myFragments('edge-team');
  const byId = new Map(mine.fragments.map(item => [item.id, item]));
  assert.equal(byId.get('frag-edge-s1').used, true);
  assert.equal(byId.get('frag-edge-s1').authorizationNow.status, 'revoked');
  assert.equal(byId.get('frag-edge-s2-a').used, false);
  assert.equal(byId.get('frag-edge-s2-a').authorizationNow.revokeReason, '合成演练撤回：疑似密钥外泄');
  assert.equal(byId.get('frag-edge-s2-b').used, true);
  assert.equal(byId.get('frag-edge-s2-b').authorizationNow.status, 'active');

  const reopened = f.restart();
  assert.equal(reopened.fragmentCoverage(f.plan.id, 2).state, 'confirmed');
  assert.deepEqual(reopened.verifyRecords().issues, []);
  const kinds = reopened.history({ limit: 100 }).entries.map(row => row.entry.kind);
  for (const kind of ['collector_authorized', 'collector_revoked', 'fragment_submitted']) {
    assert.ok(kinds.includes(kind), `历史缺少 ${kind}`);
  }
});

test('同一设备的两份不同合法导出构成冲突，必须显式替换后才能认可', t => {
  const f = fixture(t);
  const api = f.api();
  const conflictingA = fragment(f, {
    id: 'frag-radio-a', group: 'edge-group', collector: 'edge-collector-a', key: f.keys.edgeA,
    topo: f.stageOne, devices: ['radio']
  });
  const conflictingB = fragment(f, {
    id: 'frag-radio-b', group: 'edge-group', collector: 'edge-collector-a', key: f.keys.edgeA,
    topo: f.stageOne, devices: ['radio'],
    // 另一份合法但不同的导出：重命名规则编号，配置内容确实不同且仍合法。
    mutate: content => {
      const radio = content.devices[0];
      radio.rules = radio.rules.map(rule => rule.id === 'vehicle-dispatch-renamed'
        ? { ...rule, id: 'vehicle-dispatch-alt' } : rule);
    }
  });
  api.submitFragment('edge-team', conflictingA);
  api.submitFragment('edge-team', conflictingB);
  const conflicted = api.fragmentCoverage(f.plan.id, 1);
  assert.equal(conflicted.state, 'conflict');
  assert.equal(conflicted.conflicts[0].device, 'radio');
  assert.equal(conflicted.conflicts[0].exports.length, 2);
  assert.notEqual(conflicted.conflicts[0].exports[0].deviceDigest,
    conflicted.conflicts[0].exports[1].deviceDigest);
  assert.throws(() => api.confirmStage('field-observer', f.plan.id, 1), error('stage_coverage_incomplete'));

  // 相同内容的重复导出不算冲突。
  const duplicate = fragment(f, {
    id: 'frag-radio-dup', group: 'edge-group', collector: 'edge-collector-a', key: f.keys.edgeA,
    topo: f.stageOne, devices: ['radio']
  });
  api.submitFragment('edge-team', duplicate);
  assert.equal(api.fragmentCoverage(f.plan.id, 1).state, 'conflict');

  const corrected = edgeStageOne(f, 'frag-edge-corrected', 'edge-collector-a', f.keys.edgeA, {
    replaces: ['frag-radio-a', 'frag-radio-b', 'frag-radio-dup']
  });
  api.submitFragment('edge-team', corrected);
  api.submitFragment('core-team', coreStageOne(f));
  const resolved = api.fragmentCoverage(f.plan.id, 1);
  assert.equal(resolved.state, 'ready');
  const oldA = api.myFragments('edge-team').fragments.find(item => item.id === 'frag-radio-a');
  assert.equal(oldA.status, 'superseded');
  assert.equal(oldA.supersededBy, 'frag-edge-corrected');
  api.confirmStage('field-observer', f.plan.id, 1);
  assert.deepEqual(api.verifyRecords().issues, []);
});

test('授权范围按设备收敛，撤回范围外的设备证据不受影响', t => {
  const dir = mkdtempSync(join(tmpdir(), 'transfer-scope-'));
  const file = join(dir, 'scope.sqlite');
  const topology = topologyModel();
  const api = openReview(file, () => at);
  t.after(() => { api.close(); rmSync(dir, { recursive: true, force: true }); });
  api.initialize({ topology, contracts: promises, operators: groupOperators, groups });
  const scopedKey = generateSyntheticCollector();
  api.grantCollector('security-reviewer', {
    id: 'radio-only', group: 'edge-group', publicKey: scopedKey.publicKey, devices: ['radio']
  });
  const plan = viableChange(topology, 'scope-plan');
  const registered = api.register('net-operator', plan);
  api.approve('security-reviewer', plan.id, registered.review.candidate);
  const stageOne = applyStage(topology, plan.stages[0]);
  const withRelay = fragment({ plan, stageOne, keys: { edgeA: scopedKey } }, {
    id: 'frag-over-scope', group: 'edge-group', collector: 'radio-only', key: scopedKey,
    topo: stageOne, devices: ['radio', 'relay']
  });
  assert.throws(() => api.submitFragment('edge-team', withRelay), error('grant_scope'));
  const radioOnly = fragment({ plan, stageOne }, {
    id: 'frag-radio-ok', group: 'edge-group', collector: 'radio-only', key: scopedKey,
    topo: stageOne, devices: ['radio']
  });
  api.submitFragment('edge-team', radioOnly);
  let coverage = api.fragmentCoverage(plan.id, 1);
  assert.equal(coverage.boundaries.find(item => item.device === 'radio').status, 'covered');
  assert.equal(coverage.boundaries.find(item => item.device === 'relay').status, 'missing');
  api.revokeCollector('security-reviewer', 'radio-only', '仅 radio 范围撤回');
  coverage = api.fragmentCoverage(plan.id, 1);
  assert.equal(coverage.boundaries.find(item => item.device === 'radio').status, 'unauthorized');
  assert.ok(coverage.boundaries.find(item => item.device === 'radio').exports[0].reasons.includes('collector_revoked'));
  assert.deepEqual(api.verifyRecords().issues, []);
});

test('没有登记管理组的旧记录库仍可使用原有完整拓扑观察流程', t => {
  const dir = mkdtempSync(join(tmpdir(), 'transfer-legacy-'));
  const file = join(dir, 'legacy.sqlite');
  const topology = topologyModel();
  const api = openReview(file, () => at);
  t.after(() => { api.close(); rmSync(dir, { recursive: true, force: true }); });
  api.initialize({ topology, contracts: promises, operators });
  const plan = viableChange(topology, 'legacy-plan');
  const registered = api.register('net-operator', plan);
  api.approve('security-reviewer', plan.id, registered.review.candidate);
  const first = applyStage(topology, plan.stages[0]);
  const observed = api.observe('field-observer', plan.id, { step: 1, topology: first });
  assert.equal(observed.cursor, 1);
  const coverage = api.fragmentCoverage(plan.id, 1);
  assert.equal(coverage.state, 'confirmed');
  assert.equal(coverage.via, 'topology');
  assert.deepEqual(api.verifyRecords().issues, []);
});

test('直接改写片段签名会被 verify 的签名复算定位并使核对失败', t => {
  const f = fixture(t);
  const api = f.api();
  api.submitFragment('edge-team', edgeStageOne(f));
  const store = new DatabaseSync(f.file);
  try {
    store.prepare('UPDATE fragments SET signature=? WHERE id=?').run('a'.repeat(128), 'frag-edge-s1');
    const report = api.verifyRecords();
    assert.equal(report.passed, false);
    assert.ok(report.issues.some(issue => issue.code === 'fragment_signature_invalid'));
  } finally {
    store.close();
  }
});
