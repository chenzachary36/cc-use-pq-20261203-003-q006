import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { applyStage } from '../changes/plan.js';
import { generateSyntheticCollector, signContent } from '../policy/signing.js';
import { change, operators as baseOperators, promises, stage, topologyModel } from './scenario.js';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const workspaceDir = join(root, 'state', 'fragment-demo');
rmSync(workspaceDir, { recursive: true, force: true });
mkdirSync(workspaceDir, { recursive: true, mode: 0o700 });
const db = join(workspaceDir, 'review.sqlite');

function run(...args) {
  const result = spawnSync(process.execPath, [join(root, 'bin', 'review.js'), ...args], {
    encoding: 'utf-8', cwd: root
  });
  let json = null;
  if (result.stdout.trim()) {
    try { json = JSON.parse(result.stdout); } catch { json = null; }
  }
  return { status: result.status, stdout: result.stdout, stderr: result.stderr, json };
}

function command(...args) {
  const result = run(...args);
  assert.equal(result.status, 0, `命令失败 ${args.join(' ')}\n${result.stderr}\n${result.stdout}`);
  return result.json;
}

function expectProblem(...args) {
  const result = run(...args);
  assert.notEqual(result.status, 0, `应当失败：${args.join(' ')}`);
  const line = result.stderr.split('\n').find(item => item.trimStart().startsWith('{'));
  assert.ok(line, `stderr 中没有错误 JSON：${result.stderr}`);
  return JSON.parse(line);
}

function local(name, value) {
  const file = join(workspaceDir, name);
  writeFileSync(file, JSON.stringify(value, null, 2), { mode: 0o600 });
  return file;
}

function stamp() {
  return new Date().toISOString();
}

// 用本机合成 Ed25519 密钥签署片段；签名内容与记录库校验的规范化形状一致。
function writeSignedFragment(name, options) {
  const { id, planId, step, stageId, group, collector, keyPair, topology, devices, replaces = [] } = options;
  const content = {
    id, plan: planId, step, stage: stageId, group, collector, submittedAt: stamp(), replaces,
    devices: devices.map(deviceId => structuredClone(topology.devices.find(item => item.id === deviceId)))
  };
  const envelope = { ...content, signature: signContent(content, keyPair.privateKey) };
  return local(name, envelope);
}

const log = line => console.log(`[fragment-demo] ${line}`);

try {
  const net = topologyModel();
  const operators = [
    ...baseOperators,
    { id: 'edge-team', role: 'group', group: 'edge-group' },
    { id: 'core-team', role: 'group', group: 'core-group' }
  ];
  const groups = [
    { id: 'edge-group', devices: ['radio', 'relay'] },
    { id: 'core-group', devices: ['core', 'clinical-edge'] }
  ];
  command('initialize', db, local('init.json', { topology: net, contracts: promises, operators, groups }));
  log('记录库已初始化：两个设备管理组与各自责任边界');

  const edgeA = generateSyntheticCollector();
  const edgeB = generateSyntheticCollector();
  const coreA = generateSyntheticCollector();
  command('grant-collector', db, 'security-reviewer',
    local('grant-edge-a.json', { id: 'edge-collector-a', group: 'edge-group', publicKey: edgeA.publicKey }));
  command('grant-collector', db, 'security-reviewer',
    local('grant-core-a.json', { id: 'core-collector-a', group: 'core-group', publicKey: coreA.publicKey }));
  log('安全审查员登记两组的本机合成采集端公钥（Ed25519）');

  const mainPlan = change(net, 'fragment-plan', [
    stage('edge-refresh', [{ kind: 'replace-rules', target: 'radio',
      value: net.devices.find(item => item.id === 'radio').rules.map(rule =>
        rule.id === 'vehicle-dispatch' ? { ...rule, id: 'vehicle-dispatch-renamed' } : rule) }]),
    stage('clear-relay', [{ kind: 'set-active', target: 'relay', value: false }])
  ]);
  const registered = command('register', db, 'net-operator', local('plan-main.json', mainPlan));
  assert.equal(registered.review.allStagesPass, true);
  command('approve', db, 'security-reviewer', mainPlan.id, registered.review.candidate);
  log(`方案 ${mainPlan.id} 已批准，含两个阶段`);

  const stageOne = applyStage(net, mainPlan.stages[0]);
  const stageTwo = applyStage(stageOne, mainPlan.stages[1]);

  // ---- 阶段一：edge 组先交，core 组迟到 ----
  const edgeS1 = writeSignedFragment('frag-edge-s1.json', {
    id: 'frag-edge-s1', planId: mainPlan.id, step: 1, stageId: mainPlan.stages[0].id,
    group: 'edge-group', collector: 'edge-collector-a', keyPair: edgeA,
    topology: stageOne, devices: ['radio', 'relay']
  });
  command('submit-fragment', db, 'edge-team', edgeS1);
  const partialCoverage = run('fragment-coverage', db, mainPlan.id, '1');
  assert.equal(partialCoverage.status, 2);
  const partial = partialCoverage.json;
  assert.equal(partial.state, 'incomplete');
  assert.deepEqual(partial.missing.map(item => item.device).sort(), ['clinical-edge', 'core']);
  log(`阶段一先收到 edge 组片段：${partial.boundaries.filter(b => b.status === 'covered').map(b => b.device).join('/')} 已可核对；`
    + `仍缺 ${partial.missing.map(m => `${m.device}(${m.group})`).join('、')}（core 组迟到）`);
  const edgeViewEarly = command('my-fragments', db, 'edge-team', mainPlan.id);
  assert.equal(edgeViewEarly.fragments[0].used, false);
  assert.equal(edgeViewEarly.fragments[0].authorizationAtSubmission.id, 'edge-collector-a');

  const coreS1 = writeSignedFragment('frag-core-s1.json', {
    id: 'frag-core-s1', planId: mainPlan.id, step: 1, stageId: mainPlan.stages[0].id,
    group: 'core-group', collector: 'core-collector-a', keyPair: coreA,
    topology: stageOne, devices: ['core', 'clinical-edge']
  });
  command('submit-fragment', db, 'core-team', coreS1);
  const readyOne = command('fragment-coverage', db, mainPlan.id, '1');
  assert.equal(readyOne.state, 'ready');
  assert.equal(readyOne.assembly.matches, true);
  assert.equal(readyOne.assembly.reviewPass, true);
  log(`core 组迟到片段到达后，阶段一全部边界覆盖；组装指纹与批准阶段一致（${readyOne.assembly.fingerprint.slice(0, 12)}…）`);

  const confirmedOne = command('confirm-stage', db, 'field-observer', mainPlan.id, '1');
  assert.equal(confirmedOne.status, 'observing');
  assert.equal(confirmedOne.cursor, 1);
  log('观察员按片段组装结果认可阶段一，正式观察已入账簿');

  // ---- 阶段二：先交的 edge 采集端被撤回，证据按现行授权重核，换新端重交 ----
  const edgeS2Old = writeSignedFragment('frag-edge-s2-a.json', {
    id: 'frag-edge-s2-a', planId: mainPlan.id, step: 2, stageId: mainPlan.stages[1].id,
    group: 'edge-group', collector: 'edge-collector-a', keyPair: edgeA,
    topology: stageTwo, devices: ['radio', 'relay']
  });
  command('submit-fragment', db, 'edge-team', edgeS2Old);
  command('revoke-collector', db, 'security-reviewer', 'edge-collector-a', '合成演练：撤回 edge 采集端签署权');
  log('安全组撤回 edge-collector-a 的签署权');

  const coreS2 = writeSignedFragment('frag-core-s2.json', {
    id: 'frag-core-s2', planId: mainPlan.id, step: 2, stageId: mainPlan.stages[1].id,
    group: 'core-group', collector: 'core-collector-a', keyPair: coreA,
    topology: stageTwo, devices: ['core', 'clinical-edge']
  });
  command('submit-fragment', db, 'core-team', coreS2);
  const revokedCoverage = run('fragment-coverage', db, mainPlan.id, '2');
  assert.equal(revokedCoverage.status, 2);
  const revoked = revokedCoverage.json;
  assert.equal(revoked.state, 'incomplete');
  const edgeRadio = revoked.boundaries.find(b => b.device === 'radio');
  assert.equal(edgeRadio.status, 'unauthorized');
  assert.ok(edgeRadio.exports[0].reasons.includes('collector_revoked'));
  assert.equal(revoked.boundaries.find(b => b.device === 'core').status, 'covered');
  log('撤回影响重核：edge 组阶段二旧片段标记 collector_revoked 不再算数；core 组已交付证据仍有效');

  const frozenOne = command('fragment-coverage', db, mainPlan.id, '1');
  assert.equal(frozenOne.state, 'confirmed');
  assert.equal(frozenOne.via, 'fragments');
  assert.equal(frozenOne.boundaries.find(b => b.device === 'radio').exports[0].grantStatus, 'revoked');
  log('阶段一的正式观察保留当时真相：仍指向 edge-collector-a 提交时的授权，撤回不溯及已确认阶段');

  command('grant-collector', db, 'security-reviewer',
    local('grant-edge-b.json', { id: 'edge-collector-b', group: 'edge-group', publicKey: edgeB.publicKey }));
  const edgeS2New = writeSignedFragment('frag-edge-s2-b.json', {
    id: 'frag-edge-s2-b', planId: mainPlan.id, step: 2, stageId: mainPlan.stages[1].id,
    group: 'edge-group', collector: 'edge-collector-b', keyPair: edgeB,
    topology: stageTwo, devices: ['radio', 'relay']
  });
  command('submit-fragment', db, 'edge-team', edgeS2New);
  const readyTwo = command('fragment-coverage', db, mainPlan.id, '2');
  assert.equal(readyTwo.state, 'ready');
  assert.equal(readyTwo.assembly.matches, true);
  const confirmedTwo = command('confirm-stage', db, 'field-observer', mainPlan.id, '2');
  assert.equal(confirmedTwo.status, 'completed');
  assert.equal(confirmedTwo.cursor, 2);
  log('edge 组用新采集端 edge-collector-b 重新签署提交，阶段二认可，主方案完成');

  // ---- 同一设备两份不同合法导出：冲突不得随机选择，显式替换后才闭环 ----
  const conflictBase = stageTwo;
  const coreRulesV2 = conflictBase.devices.find(d => d.id === 'core').rules.map(rule =>
    rule.id === 'vehicle-admitted' ? { ...rule, id: 'vehicle-admitted-v2' } : rule);
  const conflictPlan = change(conflictBase, 'conflict-plan', [
    stage('core-rule-refresh', [{ kind: 'replace-rules', target: 'core', value: coreRulesV2 }])
  ]);
  const conflictRegistered = command('register', db, 'net-operator', local('plan-conflict.json', conflictPlan));
  command('approve', db, 'security-reviewer', conflictPlan.id, conflictRegistered.review.candidate);
  const conflictStage = applyStage(conflictBase, conflictPlan.stages[0]);

  const confA = writeSignedFragment('conf-frag-a.json', {
    id: 'conf-frag-a', planId: conflictPlan.id, step: 1, stageId: conflictPlan.stages[0].id,
    group: 'core-group', collector: 'core-collector-a', keyPair: coreA,
    topology: conflictStage, devices: ['core']
  });
  command('submit-fragment', db, 'core-team', confA);
  const confBContent = {
    id: 'conf-frag-b', plan: conflictPlan.id, step: 1, stage: conflictPlan.stages[0].id,
    group: 'core-group', collector: 'core-collector-a', submittedAt: stamp(), replaces: [],
    devices: [structuredClone(conflictStage.devices.find(d => d.id === 'core'))]
  };
  confBContent.devices[0].rules = confBContent.devices[0].rules.map(rule =>
    rule.id === 'vehicle-admitted-v2' ? { ...rule, id: 'vehicle-admitted-alt' } : rule);
  writeFileSync(join(workspaceDir, 'conf-frag-b.json'),
    JSON.stringify({ ...confBContent, signature: signContent(confBContent, coreA.privateKey) }, null, 2),
    { mode: 0o600 });
  command('submit-fragment', db, 'core-team', join(workspaceDir, 'conf-frag-b.json'));
  const conflictCoverageResult = run('fragment-coverage', db, conflictPlan.id, '1');
  assert.equal(conflictCoverageResult.status, 2);
  const conflictCoverage = conflictCoverageResult.json;
  assert.equal(conflictCoverage.state, 'conflict');
  assert.equal(conflictCoverage.conflicts[0].device, 'core');
  assert.equal(conflictCoverage.conflicts[0].exports.length, 2);
  const blockedConfirm = expectProblem('confirm-stage', db, 'field-observer', conflictPlan.id, '1');
  assert.equal(blockedConfirm.error, 'stage_coverage_incomplete');
  log(`检测到 core 设备两份不同合法导出（${conflictCoverage.conflicts[0].exports.map(e => e.fragment).join(' 与 ')}）：`
    + '工具不随机取舍，阶段保持不可确认并列出冲突');

  const confFix = writeSignedFragment('conf-frag-fix.json', {
    id: 'conf-frag-fix', planId: conflictPlan.id, step: 1, stageId: conflictPlan.stages[0].id,
    group: 'core-group', collector: 'core-collector-a', keyPair: coreA,
    topology: conflictStage, devices: ['core', 'clinical-edge'], replaces: ['conf-frag-a', 'conf-frag-b']
  });
  command('submit-fragment', db, 'core-team', confFix);
  const conflictEdge = writeSignedFragment('conf-frag-edge.json', {
    id: 'conf-frag-edge', planId: conflictPlan.id, step: 1, stageId: conflictPlan.stages[0].id,
    group: 'edge-group', collector: 'edge-collector-b', keyPair: edgeB,
    topology: conflictStage, devices: ['radio', 'relay']
  });
  command('submit-fragment', db, 'edge-team', conflictEdge);
  const resolvedConflict = command('fragment-coverage', db, conflictPlan.id, '1');
  assert.equal(resolvedConflict.state, 'ready');
  command('confirm-stage', db, 'field-observer', conflictPlan.id, '1');
  log('管理组显式替换冲突片段并补齐两组边界后，冲突阶段闭环认可');

  // ---- 三个审查入口的结果汇总 ----
  const stageEntry = command('status', db, mainPlan.id);
  const coverageEntry = command('fragment-coverage', db, mainPlan.id);
  const edgeView = command('my-fragments', db, 'edge-team');
  const coreView = command('my-fragments', db, 'core-team');
  const historyEntry = command('history', db, '0', '100');
  const verifyEntry = command('verify', db);
  assert.equal(verifyEntry.passed, true);
  assert.deepEqual(verifyEntry.issues, []);

  const report = {
    database: db,
    originalStageEntry: {
      plan: stageEntry.plan.id, status: stageEntry.plan.status, cursor: stageEntry.plan.cursor,
      current: stageEntry.current, stages: stageEntry.plan.requested.stages.map(s => s.id)
    },
    fragmentCoverageEntry: coverageEntry.stages.map(s => ({
      step: s.step, stage: s.stageId, state: s.state, via: s.via,
      assemblyMatches: s.assembly?.matches ?? null
    })),
    groupViews: {
      'edge-team': edgeView.fragments.map(f => ({ id: f.id, plan: f.plan, step: f.step, used: f.used,
        collector: f.collector, authAtSubmission: f.authorizationAtSubmission.id,
        authNow: f.authorizationNow.status })),
      'core-team': coreView.fragments.map(f => ({ id: f.id, plan: f.plan, step: f.step, used: f.used,
        collector: f.collector, authAtSubmission: f.authorizationAtSubmission.id,
        authNow: f.authorizationNow.status }))
    },
    historyEntry: {
      through: verifyEntry.through,
      kinds: historyEntry.entries.map(e => e.entry.kind),
      checkpoint: historyEntry.checkpoint
    },
    conflictArc: { detected: conflictCoverage.conflicts[0].exports.map(e => e.fragment),
      resolvedBy: 'conf-frag-fix', finalState: 'confirmed' },
    verify: { passed: verifyEntry.passed, issues: verifyEntry.issues }
  };
  console.log('\n===== 片段签章审查结果（原阶段 / 片段覆盖 / 历史审查）=====');
  console.log(JSON.stringify(report, null, 2));
  log(`账簿哈希连续、verify 通过（${verifyEntry.through} 条事件）；记录库保留在 ${workspaceDir}`);
} catch (error) {
  console.error(`[fragment-demo] 演示失败：${error.message}`);
  console.error(error.stack);
  process.exitCode = 1;
}
