import { contracts } from '../policy/contracts.js';
import { normalizeTopology } from '../policy/topology.js';
import { verifyContent } from '../policy/signing.js';
import { array, checkHash, date, description, digest, id, indexed, must, number, object, options, ordered } from '../policy/values.js';
import { review } from '../verification/review.js';
import { compareObservations } from '../verification/observations.js';
import { verifyHistory } from './verification.js';
import { restorationReport } from './recovery.js';
import { append, ledger } from './history.js';
import { applyStage, inspectPlan, normalizePlan } from './plan.js';
import { database, fetchPlan, insertPlan, patchWorkspace, snapshot, updatePlan, workspace } from './store.js';
import {
  assembleTopology, coverageOverview, evaluateCoverage, getFragment, getGrant, getStageEvidence,
  groupFragmentView, normalizeFragmentEnvelope, normalizeGroups, normalizeGrant, resolveStage
} from './fragments.js';

function member(raw) {
  object(raw, ['id', 'role'], ['group']);
  const roleName = options(raw.role, ['network', 'safety', 'observer', 'group']);
  const item = { id: id(raw.id), role: roleName };
  if (roleName === 'group') {
    item.group = id(raw.group ?? raw.id);
  } else {
    must(raw.group === undefined, 'bad_operator_binding', '只有设备管理组职责可以绑定管理组');
  }
  return item;
}

function role(instance, actor, expected) {
  const handle = id(actor);
  const found = instance.operators.find(item => item.id === handle);
  must(found?.role === expected, 'unauthorized_role', '操作者未登记该职责');
  return handle;
}

function record(db, fingerprint, net) {
  db.execute('INSERT OR IGNORE INTO snapshots (fingerprint,document) VALUES (?,?)',
    fingerprint, JSON.stringify(net));
}

function loadSnapshot(db, key) {
  const found = snapshot(db, key);
  must(digest(found) === key, 'snapshot_integrity', '快照与登记指纹不符');
  return found;
}

function needPlan(db, name) {
  const plan = fetchPlan(db, id(name));
  must(plan, 'unknown_plan', '没有该变更');
  return plan;
}

function publicPlan(plan) {
  return { id: plan.document.id, requested: plan.document, review: plan.preflight, ...plan.progress };
}

function publicGrant(document) {
  return {
    id: document.id, group: document.group, devices: document.devices,
    keyFingerprint: document.keyFingerprint, reason: document.reason ?? null,
    grantedBy: document.grantedBy, grantedAt: document.grantedAt,
    revokedBy: document.revokedBy ?? null, revokedAt: document.revokedAt ?? null,
    revokeReason: document.revokeReason ?? null
  };
}

function fragmentView(row) {
  const content = JSON.parse(row.content);
  return {
    id: row.id, plan: row.plan_id, step: row.step, stage: row.stage_id, actor: row.actor,
    group: row.group_id, collector: row.collector_id, submittedAt: row.submitted_at,
    devices: content.devices.map(device => device.id), replaces: JSON.parse(row.replaces),
    status: row.status, supersededBy: row.superseded_by
  };
}

export function openReview(file, clock = () => new Date().toISOString()) {
  const db = database(file);
  function time() {
    const at = clock();
    date(at);
    return at;
  }
  function writeEvent(kind, detail) {
    return append(db, { kind, at: time(), ...detail });
  }
  function applyObservation(instance, plan, step, hash, net, actor, extras = {}) {
    const { progress, preflight, document } = plan;
    const expected = preflight.stages[step - 1];
    const report = review(net, instance.promised);
    const accepted = report.pass && hash === expected.after;
    progress.observations.push({ step, hash, actor, expected: expected.after, accepted,
      failures: report.findings.filter(item => !item.pass) });
    record(db, hash, net);
    if (!accepted) {
      progress.status = 'halted';
    } else {
      progress.cursor = step;
      progress.status = step === document.stages.length ? 'completed' : 'observing';
      patchWorkspace(db, instance, { current: hash, active: progress.status === 'completed' ? null : document.id });
    }
    updatePlan(db, plan);
    writeEvent(accepted ? 'observed' : 'halted', {
      plan: document.id, step, actor, expected: expected.after, actual: hash, ...extras
    });
    return { accepted, report };
  }
  return {
    initialize(raw) {
      object(raw, ['topology', 'contracts', 'operators'], ['groups']);
      const net = normalizeTopology(raw.topology);
      const promised = contracts(raw.contracts);
      const operators = ordered(array(raw.operators, 100, member, 3));
      indexed(operators);
      must(['network', 'safety', 'observer'].every(name => operators.some(op => op.role === name)),
        'missing_operator_role', '变更、审查和观察需要各自登记');
      const groups = raw.groups === undefined ? [] : normalizeGroups(raw.groups, net);
      const current = digest(net);
      const identity = digest({ current, promised, operators });
      const preflight = review(net, promised);
      must(preflight.pass, 'unsafe_baseline', '初始基线没有满足通信和隔离承诺');
      return db.write(() => {
        const row = db.first('SELECT identity FROM workspace WHERE singleton=1');
        if (row) {
          must(row.identity === identity, 'already_initialized', '该记录库已绑定其他基线');
          return { current: workspace(db).current, replayed: true };
        }
        const state = { current, active: null, promised, operators, groups };
        db.execute('INSERT INTO workspace VALUES (1,?,?)', identity, JSON.stringify(state));
        record(db, current, net);
        writeEvent('initialized', { fingerprint: current, obligations: digest(promised) });
        return { current, replayed: false };
      });
    },
    register(operator, input) {
      const document = normalizePlan(input);
      return db.write(() => {
        const instance = workspace(db);
        const actor = role(instance, operator, 'network');
        const found = fetchPlan(db, document.id);
        if (found) {
          must(digest(found.document) === digest(document) && found.progress.author === actor,
            'duplicate_plan', '该变更编号已用于其他方案');
          return publicPlan(found);
        }
        must(instance.current === document.base, 'base_mismatch', '变更引用了过期基线');
        const net = loadSnapshot(db, instance.current);
        const preflight = inspectPlan(net, instance.promised, document);
        const progress = { author: actor, status: 'proposed', approver: null, cursor: 0, observations: [] };
        insertPlan(db, { document, preflight, progress });
        writeEvent('proposed', { plan: document.id, actor, base: document.base, digest: digest(document) });
        return publicPlan({ document, preflight, progress });
      });
    },
    approve(operator, name, finalHash) {
      const fingerprint = checkHash(finalHash);
      return db.write(() => {
        const instance = workspace(db);
        const actor = role(instance, operator, 'safety');
        const plan = needPlan(db, name);
        const { progress, preflight, document } = plan;
        must(fingerprint === preflight.candidate, 'candidate_mismatch', '审查对象并非本阶段方案');
        if (progress.approver === actor) {
          return publicPlan(plan);
        }
        must(progress.status === 'proposed' && !instance.active && document.base === instance.current,
          'approval_unavailable', '基线已变化、有其他在途方案或此方案已办理');
        must(preflight.allStagesPass, 'unsafe_stage', '有中间阶段不满足通信或隔离承诺');
        progress.approver = actor;
        progress.status = 'approved';
        updatePlan(db, plan);
        patchWorkspace(db, instance, { active: document.id });
        writeEvent('approved', { plan: document.id, actor, fingerprint });
        return publicPlan(plan);
      });
    },
    observe(operator, name, input) {
      object(input, ['step', 'topology']);
      const observed = normalizeTopology(input.topology);
      const hash = digest(observed);
      const step = number(input.step, 1, 24);
      return db.write(() => {
        const instance = workspace(db);
        const actor = role(instance, operator, 'observer');
        const plan = needPlan(db, name);
        const { progress, preflight, document } = plan;
        const prior = progress.observations.find(item => item.step === step);
        if (prior) {
          must(prior.hash === hash && prior.actor === actor, 'observation_conflict', '该阶段已有不同观察');
          return publicPlan(plan);
        }
        must(instance.active === name && ['approved', 'observing'].includes(progress.status)
          && step === progress.cursor + 1 && step <= document.stages.length,
        'unexpected_step', '当前不能登记此阶段');
        const expected = preflight.stages[step - 1];
        const predicted = applyStage(loadSnapshot(db, instance.current), document.stages[step - 1]);
        must(digest(predicted) === expected.after && expected.before === instance.current,
          'stage_integrity', '当前阶段的预计拓扑与审批证据不一致');
        applyObservation(instance, plan, step, hash, observed, actor);
        return publicPlan(plan);
      });
    },
    grantCollector(operator, raw) {
      const grant = normalizeGrant(raw);
      return db.write(() => {
        const instance = workspace(db);
        const actor = role(instance, operator, 'safety');
        const group = (instance.groups ?? []).find(item => item.id === grant.group);
        must(group, 'unknown_group', '授权对象不是已登记的设备管理组');
        const scope = grant.devices ?? group.devices;
        must(scope.every(device => group.devices.includes(device)),
          'grant_scope', '授权范围超出该管理组的责任设备');
        const existing = getGrant(db, grant.id);
        if (existing) {
          must(existing.document.group === grant.group && existing.document.publicKey === grant.publicKey,
            'collector_exists', '采集端编号已用于其他组或公钥');
          return { ...publicGrant(existing.document), status: existing.status, replayed: true };
        }
        const at = time();
        const document = {
          id: grant.id, group: grant.group, publicKey: grant.publicKey,
          keyFingerprint: grant.keyFingerprint, devices: scope, reason: grant.reason,
          grantedBy: actor, grantedAt: at
        };
        db.execute('INSERT INTO collector_grants VALUES (?,?,?,?)',
          document.id, document.group, JSON.stringify(document), 'active');
        writeEvent('collector_authorized', {
          collector: document.id, group: document.group, actor,
          keyFingerprint: document.keyFingerprint, devices: document.devices
        });
        return { ...publicGrant(document), status: 'active', replayed: false };
      });
    },
    revokeCollector(operator, collectorId, reason) {
      const collector = id(collectorId);
      const text = description(reason);
      return db.write(() => {
        const instance = workspace(db);
        const actor = role(instance, operator, 'safety');
        const grant = getGrant(db, collector);
        must(grant, 'collector_unknown', '没有该采集端的签署授权');
        must(grant.status === 'active', 'grant_not_active', '该采集端的签署权已经撤回');
        const at = time();
        grant.document.revokedBy = actor;
        grant.document.revokedAt = at;
        grant.document.revokeReason = text;
        db.execute('UPDATE collector_grants SET document=?, status=? WHERE id=?',
          JSON.stringify(grant.document), 'revoked', collector);
        writeEvent('collector_revoked', {
          collector, group: grant.document.group, actor, reason: text, devices: grant.document.devices
        });
        return { ...publicGrant(grant.document), status: 'revoked' };
      });
    },
    submitFragment(operator, raw) {
      return db.write(() => {
        const instance = workspace(db);
        const handle = id(operator);
        const operatorRecord = instance.operators.find(item => item.id === handle);
        must(operatorRecord?.role === 'group', 'unauthorized_role', '只有设备管理组可以提交片段');
        const groupId = operatorRecord.group ?? operatorRecord.id;
        const group = (instance.groups ?? []).find(item => item.id === groupId);
        must(group, 'unknown_group', '操作者没有绑定已登记的设备管理组');
        const planName = id(raw?.plan);
        const plan = needPlan(db, planName);
        const requestedStep = resolveStage(plan.document, raw?.step);
        const phase = plan.preflight.stages[requestedStep - 1];
        const baseNet = loadSnapshot(db, plan.document.base);
        const zones = new Map(baseNet.zones.map(zone => [zone.id, zone]));
        const { content, signature } = normalizeFragmentEnvelope(raw, zones);
        const step = resolveStage(plan.document, content.step);
        must(step === requestedStep && content.stage === plan.document.stages[step - 1].id,
          'stage_mismatch', '片段绑定的阶段与方案阶段不一致');
        must(content.group === group.id, 'group_scope', '管理组只能提交本组负责设备的片段');
        must(content.devices.every(device => group.devices.includes(device.id)),
          'device_outside_group', '片段包含不属于本组责任范围的设备');
        must(instance.active === planName
          && ['approved', 'observing'].includes(plan.progress.status),
        'plan_not_active', '方案当前不在可提交片段的办理阶段');
        must(step > plan.progress.cursor && step <= plan.document.stages.length,
          'stage_closed', '该阶段已形成正式观察，片段只作历史留存');
        const grant = getGrant(db, content.collector);
        must(grant, 'collector_unknown', '采集端尚未登记签署授权');
        must(grant.document.group === group.id, 'collector_group_mismatch', '采集端属于其他设备管理组');
        must(grant.status === 'active', 'collector_revoked', '采集端签署权已撤回，不能再提交片段');
        must(content.devices.every(device => grant.document.devices.includes(device.id)),
          'grant_scope', '片段设备超出采集端当前授权范围');
        must(verifyContent(content, signature, grant.document.publicKey),
          'bad_signature', '片段签名与登记的采集端公钥不符');
        const existing = getFragment(db, content.id);
        if (existing) {
          must(existing.actor === handle && existing.signature === signature
            && existing.content_digest === digest(content),
          'fragment_exists', '片段编号已用于其他内容');
          return { fragment: fragmentView(existing), replayed: true };
        }
        for (const replacement of content.replaces) {
          const old = getFragment(db, replacement);
          must(old && old.plan_id === planName && old.step === step && old.group_id === group.id,
            'replacement_unknown', '被替换片段不属于本阶段本组');
          must(old.status === 'submitted', 'fragment_already_superseded', '被替换片段已被其他片段替换');
        }
        const deviceDigests = {};
        for (const device of content.devices) deviceDigests[device.id] = digest(device);
        const grantSnapshot = {
          id: grant.document.id, group: grant.document.group, devices: grant.document.devices,
          keyFingerprint: grant.document.keyFingerprint, grantedBy: grant.document.grantedBy,
          grantedAt: grant.document.grantedAt, status: 'active'
        };
        const event = writeEvent('fragment_submitted', {
          fragment: content.id, plan: planName, step, group: group.id, collector: content.collector,
          actor: handle, digest: digest(content), replaces: content.replaces,
          devices: content.devices.map(device => device.id)
        });
        db.execute(`INSERT INTO fragments (id,plan_id,step,stage_id,actor,group_id,collector_id,ledger_seq,
            content,signature,content_digest,device_digests,grant_snapshot,submitted_at,status,replaces,superseded_by)
          VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
          content.id, planName, step, content.stage, handle, group.id, content.collector, event.sequence,
          JSON.stringify(content), signature, digest(content), JSON.stringify(deviceDigests),
          JSON.stringify(grantSnapshot), content.submittedAt, 'submitted',
          JSON.stringify(content.replaces), null);
        for (const replacement of content.replaces) {
          db.execute('UPDATE fragments SET status=?, superseded_by=? WHERE id=?',
            'superseded', content.id, replacement);
        }
        return {
          fragment: {
            id: content.id, plan: planName, step, stage: content.stage, group: group.id,
            collector: content.collector, actor: handle, submittedAt: content.submittedAt,
            devices: content.devices.map(device => device.id), replaces: content.replaces,
            status: 'submitted', ledgerSequence: event.sequence
          },
          replayed: false
        };
      });
    },
    fragmentCoverage(name, ref) {
      return db.read(() => {
        const instance = workspace(db);
        const plan = needPlan(db, name);
        if (ref === undefined || ref === null) return coverageOverview(db, instance, plan);
        return evaluateCoverage(db, instance, plan, ref);
      });
    },
    myFragments(operator, planName) {
      return db.read(() => {
        const instance = workspace(db);
        const handle = id(operator);
        const operatorRecord = instance.operators.find(item => item.id === handle);
        must(operatorRecord?.role === 'group', 'unauthorized_role', '只有设备管理组可以查看本组片段');
        let planFilter;
        if (planName !== undefined) {
          planFilter = id(planName);
          must(fetchPlan(db, planFilter), 'unknown_plan', '没有该变更');
        }
        return groupFragmentView(db, instance, operatorRecord, planFilter);
      });
    },
    confirmStage(operator, name, ref) {
      return db.write(() => {
        const instance = workspace(db);
        const actor = role(instance, operator, 'observer');
        const plan = needPlan(db, name);
        const step = resolveStage(plan.document, ref ?? plan.progress.cursor + 1);
        const prior = plan.progress.observations.find(item => item.step === step);
        if (prior) {
          const evidence = getStageEvidence(db, name, step);
          must(prior.accepted && evidence, 'stage_already_confirmed', '该阶段已有正式观察，不能重复认可');
          return {
            ...publicPlan(plan), coverage: evaluateCoverage(db, instance, plan, step),
            confirmation: { step, hash: prior.hash, actor: prior.actor, replayed: true, fragments: evidence.fragments }
          };
        }
        must(instance.active === name && ['approved', 'observing'].includes(plan.progress.status)
          && step === plan.progress.cursor + 1 && step <= plan.document.stages.length,
        'unexpected_step', '当前不能认可此阶段');
        const phase = plan.preflight.stages[step - 1];
        must(phase.before === instance.current, 'stage_integrity', '当前基线与阶段审批证据不一致');
        const coverage = evaluateCoverage(db, instance, plan, step);
        must(coverage.state === 'ready', 'stage_coverage_incomplete',
          '片段覆盖不完整、存在同设备冲突导出或授权已失效');
        must(coverage.assembly?.matches && coverage.assembly.reviewPass, 'stage_assembly_drift',
          '片段组装的整体拓扑与批准阶段指纹或安全核对不一致');
        const before = loadSnapshot(db, phase.before);
        const overlay = new Map();
        const usedIds = [];
        for (const boundary of coverage.boundaries) {
          if (boundary.status !== 'covered' || !boundary.chosenFragment) continue;
          const stored = getFragment(db, boundary.chosenFragment);
          const device = stored.content.devices.find(item => item.id === boundary.device);
          must(device, 'fragment_device_missing', '选用片段缺少边界设备');
          overlay.set(boundary.device, device);
          if (!usedIds.includes(boundary.chosenFragment)) usedIds.push(boundary.chosenFragment);
        }
        const assembled = assembleTopology(before, overlay);
        const hash = digest(assembled);
        const result = applyObservation(instance, plan, step, hash, assembled, actor,
          { via: 'fragments', fragments: usedIds });
        must(result.accepted, 'stage_assembly_drift', '组装拓扑未通过通信与隔离承诺核对');
        const confirmedAt = time();
        db.execute('INSERT INTO stage_evidence VALUES (?,?,?,?,?,?)',
          name, step, hash, JSON.stringify(usedIds), actor, confirmedAt);
        return {
          ...publicPlan(plan), coverage: evaluateCoverage(db, instance, plan, step),
          confirmation: { step, hash, actor, via: 'fragments', fragments: usedIds, confirmedAt }
        };
      });
    },
    reconcile(operator, name, input) {
      object(input, ['topology', 'reason']);
      const observed = normalizeTopology(input.topology);
      const descriptionText = description(input.reason);
      const fingerprint = digest(observed);
      return db.write(() => {
        const instance = workspace(db);
        const actor = role(instance, operator, 'safety');
        const plan = needPlan(db, name);
        must(instance.active === name && plan.progress.status === 'halted',
          'no_halted_change', '只有暂停中的当前变更可以恢复基线');
        must(instance.current === fingerprint, 'restore_required', '现场观察尚未回到最后认可的基线');
        const report = review(observed, instance.promised);
        must(report.pass, 'unsafe_restoration', '恢复后的拓扑没有满足安全承诺');
        plan.progress.status = 'reconciled';
        updatePlan(db, plan);
        patchWorkspace(db, instance, { active: null });
        writeEvent('reconciled', { plan: name, actor, fingerprint, reason: descriptionText });
        return publicPlan(plan);
      });
    },
    status(name) {
      return db.read(() => {
        const instance = workspace(db);
        return { current: instance.current, active: instance.active,
          plan: name === undefined ? null : publicPlan(needPlan(db, name)) };
      });
    },
    inspect(name) {
      return db.read(() => {
        const instance = workspace(db);
        const key = name === undefined ? instance.current : checkHash(name);
        return { fingerprint: key, report: review(loadSnapshot(db, key), instance.promised) };
      });
    },
    previewRestoration(name) {
      return db.read(() => {
        const instance = workspace(db);
        const plan = needPlan(db, name);
        must(instance.active === name && plan.progress.status === 'halted',
          'no_halted_change', '没有可核对的暂停方案');
        const observed = plan.progress.observations.at(-1);
        return restorationReport(loadSnapshot(db, instance.current), loadSnapshot(db, observed.hash), instance.promised);
      });
    },
    compareEvidence(raw) {
      return db.read(() => {
        const instance = workspace(db);
        object(raw, ['snapshot', 'from', 'until', 'observations']);
        const fingerprint = checkHash(raw.snapshot);
        return compareObservations(loadSnapshot(db, fingerprint), instance.promised, raw);
      });
    },
    verifyRecords(maximum) {
      return db.read(() => verifyHistory(db, maximum));
    },
    history(cursor) {
      return db.read(() => ledger(db, cursor));
    },
    close() {
      db.close();
    }
  };
}
