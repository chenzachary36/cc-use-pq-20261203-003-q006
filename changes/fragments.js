import { normalizeTopology, parseDevice } from '../policy/topology.js';
import { verifyContent, normalizePublicKey, publicKeyFingerprint } from '../policy/signing.js';
import { array, date, description, digest, id, indexed, must, number, object, ordered } from '../policy/values.js';
import { review } from '../verification/review.js';
import { fetchPlan, snapshot } from './store.js';

// 管理组登记：每个设备至多归属一个管理组，组的设备范围就是该组片段的责任边界。
export function normalizeGroups(raw, net) {
  const list = array(raw, 24, entry => {
    object(entry, ['id', 'devices']);
    const group = id(entry.id);
    const devices = array(entry.devices, 24, value => id(value), 1);
    must(new Set(devices).size === devices.length, 'duplicate_device', '管理组内设备重复');
    for (const device of devices) {
      must(net.devices.some(item => item.id === device), 'unknown_device', '管理组包含未登记设备');
    }
    return { id: group, devices };
  }, 0);
  indexed(list);
  const owner = new Map();
  for (const group of list) {
    for (const device of group.devices) {
      must(!owner.has(device), 'device_group_overlap', `设备 ${device} 同时归属多个管理组`);
      owner.set(device, group.id);
    }
  }
  return ordered(list);
}

export function normalizeGrant(raw) {
  object(raw, ['id', 'group', 'publicKey'], ['devices', 'reason']);
  const grantId = id(raw.id);
  const group = id(raw.group);
  let publicKey;
  try {
    publicKey = normalizePublicKey(raw.publicKey);
  } catch {
    must(false, 'invalid_collector_key', '采集端公钥不是受支持的 Ed25519 密钥');
  }
  const devices = raw.devices === undefined ? null : array(raw.devices, 24, value => id(value), 1);
  if (devices) must(new Set(devices).size === devices.length, 'duplicate_device', '授权范围设备重复');
  const reason = raw.reason === undefined ? null : description(raw.reason);
  return {
    id: grantId, group, publicKey,
    devices,
    keyFingerprint: publicKeyFingerprint(publicKey),
    reason
  };
}

const CONTENT_KEYS = ['id', 'plan', 'step', 'stage', 'group', 'collector', 'submittedAt', 'devices'];

// 片段信封：signature 覆盖除 signature 外的全部规范化内容。
export function normalizeFragmentEnvelope(raw, zones, groupDevices = null) {
  object(raw, CONTENT_KEYS, ['signature', 'replaces']);
  const fragmentId = id(raw.id);
  const content = {
    id: fragmentId,
    plan: id(raw.plan),
    step: number(raw.step, 1, 24),
    stage: id(raw.stage),
    group: id(raw.group),
    collector: id(raw.collector),
    submittedAt: raw.submittedAt,
    devices: [],
    replaces: []
  };
  date(content.submittedAt);
  must(typeof raw.signature === 'string' && /^[0-9a-f]{128}$/.test(raw.signature),
    'invalid_signature', '片段需要 Ed25519 十六进制签名');
  const deviceDocs = array(raw.devices, 24, device => {
    parseDevice(device, zones);
    return device;
  }, 1);
  const seen = new Set();
  for (const device of deviceDocs) {
    must(!seen.has(device.id), 'duplicate_device', '同一片段内设备重复');
    seen.add(device.id);
    if (groupDevices) {
      must(groupDevices.includes(device.id), 'device_outside_group',
        `片段包含不属于本组责任范围的设备 ${device.id}`);
    }
    content.devices.push(device);
  }
  if (raw.replaces !== undefined) {
    content.replaces = array(raw.replaces, 10, value => id(value));
    must(new Set(content.replaces).size === content.replaces.length, 'duplicate_fragment', '替换列表重复');
    must(!content.replaces.includes(fragmentId), 'invalid_replacement', '片段不能替换自身');
  }
  return { content, signature: raw.signature };
}

export function resolveStage(document, ref) {
  if (typeof ref === 'number') {
    const step = number(ref, 1, document.stages.length);
    return step;
  }
  const token = typeof ref === 'string' && /^\d+$/.test(ref)
    ? number(Number(ref), 1, document.stages.length) : id(ref);
  if (typeof token === 'number') return token;
  const index = document.stages.findIndex(item => item.id === token);
  must(index >= 0, 'unknown_stage', '没有该阶段编号');
  return index + 1;
}

export function getGrant(db, collectorId) {
  const row = db.first('SELECT id,group_id,document,status FROM collector_grants WHERE id=?', collectorId);
  if (!row) return null;
  return { id: row.id, groupId: row.group_id, status: row.status, document: JSON.parse(row.document) };
}

export function getFragment(db, fragmentId) {
  const row = db.first('SELECT * FROM fragments WHERE id=?', fragmentId);
  return row ? unpackFragment(row) : null;
}

function unpackFragment(row) {
  return {
    ...row,
    content: JSON.parse(row.content),
    deviceDigests: JSON.parse(row.device_digests),
    replaces: JSON.parse(row.replaces),
    grantSnapshot: JSON.parse(row.grant_snapshot)
  };
}

export function getStageEvidence(db, planId, step) {
  const row = db.first('SELECT * FROM stage_evidence WHERE plan_id=? AND step=?', planId, step);
  return row ? { ...row, fragments: JSON.parse(row.fragments) } : null;
}

export function assembleTopology(before, overlay) {
  return normalizeTopology({
    ...before,
    devices: before.devices.map(device => (overlay.has(device.id) ? overlay.get(device.id) : device))
  });
}

function publicExport(entry) {
  const { deviceDoc, ...view } = entry;
  return view;
}

function evaluatePending(db, state, plan, step) {
  const document = plan.document;
  const stage = document.stages[step - 1];
  const phase = plan.preflight.stages[step - 1];
  const groups = state.groups ?? [];
  const ownerOf = new Map();
  for (const group of groups) for (const device of group.devices) ownerOf.set(device, group.id);
  const requiredDevices = groups.flatMap(group => group.devices);

  const rows = db.all('SELECT * FROM fragments WHERE plan_id=? AND step=? ORDER BY ledger_seq, id',
    document.id, step);
  const grants = new Map(db.all('SELECT id,status,document FROM collector_grants')
    .map(row => [row.id, { status: row.status, document: JSON.parse(row.document) }]));

  const boundaries = new Map(requiredDevices.map(device => [device, { device, group: ownerOf.get(device), entries: [] }]));
  const fragments = [];
  const docs = new Map();

  for (const row of rows) {
    const fragment = unpackFragment(row);
    const grant = grants.get(fragment.collector_id) ?? null;
    const sigValid = verifyContent(fragment.content, fragment.signature, grant?.document.publicKey ?? '');
    const scopeOk = !!grant
      && grant.document.group === fragment.group_id
      && fragment.content.devices.every(device => grant.document.devices.includes(device.id));
    const authorizedNow = !!grant && grant.status === 'active' && scopeOk;
    const reasons = [];
    if (!sigValid) reasons.push('bad_signature');
    if (!grant) reasons.push('collector_unknown');
    else if (grant.status !== 'active') reasons.push(`collector_${grant.status}`);
    if (grant && !scopeOk) reasons.push('outside_grant_scope');

    fragments.push({
      id: fragment.id, plan: fragment.plan_id, step: fragment.step, stage: fragment.stage_id,
      group: fragment.group_id, collector: fragment.collector_id, actor: fragment.actor,
      submittedAt: fragment.submitted_at, status: fragment.status, replaces: fragment.replaces,
      supersededBy: fragment.superseded_by, devices: fragment.content.devices.map(device => device.id),
      signatureValid: sigValid, authorizedNow,
      currentGrantStatus: grant?.status ?? 'missing', reasons,
      authorizationAtSubmission: fragment.grantSnapshot
    });

    for (const deviceDoc of fragment.content.devices) {
      const boundary = boundaries.get(deviceDoc.id);
      if (!boundary) continue;
      const entry = {
        fragment: fragment.id, group: fragment.group_id, collector: fragment.collector_id,
        actor: fragment.actor, submittedAt: fragment.submitted_at, status: fragment.status,
        deviceDigest: fragment.deviceDigests[deviceDoc.id] ?? digest(deviceDoc),
        payloadDigest: fragment.content_digest, signatureValid: sigValid, authorizedNow,
        grantStatus: grant?.status ?? 'missing', reasons: [...reasons],
        authorizationAtSubmission: fragment.grantSnapshot, deviceDoc
      };
      if (fragment.status === 'superseded') entry.reasons.push('superseded');
      boundary.entries.push(entry);
      docs.set(`${fragment.id}/${deviceDoc.id}`, deviceDoc);
    }
  }

  const boundaryViews = [];
  const missing = [];
  const conflicts = [];
  const overlay = new Map();

  for (const device of requiredDevices) {
    const boundary = boundaries.get(device);
    const live = boundary.entries.filter(entry => entry.status !== 'superseded');
    const usable = live.filter(entry => entry.signatureValid && entry.authorizedNow);
    let status;
    let chosen = null;
    if (live.length === 0) {
      status = 'missing';
      missing.push({ device, group: boundary.group, reason: 'not_submitted' });
    } else if (usable.length === 0) {
      status = 'unauthorized';
      const reason = live.flatMap(entry => entry.reasons).find(item => item !== 'superseded') ?? 'not_authorized';
      missing.push({ device, group: boundary.group, reason, fragments: live.map(entry => entry.fragment) });
    } else {
      const digests = [...new Set(usable.map(entry => entry.deviceDigest))];
      if (digests.length > 1) {
        status = 'conflict';
        const exports = usable.map(publicExport);
        conflicts.push({ device, group: boundary.group, exports });
      } else {
        status = 'covered';
        chosen = usable[0];
        overlay.set(device, chosen.deviceDoc);
      }
    }
    boundaryViews.push({
      device, group: boundary.group, status, chosenFragment: chosen?.fragment ?? null,
      exports: live.map(publicExport)
    });
  }

  let stageState = 'ready';
  if (groups.length === 0) stageState = 'groups_not_registered';
  else if (conflicts.length) stageState = 'conflict';
  else if (missing.length) stageState = 'incomplete';

  let assembly = null;
  if (stageState === 'ready') {
    const before = snapshot(db, phase.before);
    must(digest(before) === phase.before, 'snapshot_integrity', '阶段基线快照与审批证据不符');
    const assembled = assembleTopology(before, overlay);
    const fingerprint = digest(assembled);
    const report = review(assembled, state.promised);
    assembly = {
      fingerprint, expected: phase.after, matches: fingerprint === phase.after,
      reviewPass: report.pass, counts: report.counts
    };
  }

  const groupViews = groups.map(group => ({
    id: group.id, devices: group.devices,
    covered: group.devices.every(device => boundaryViews.find(item => item.device === device)?.status === 'covered'),
    fragments: fragments.filter(item => item.group === group.id)
  }));

  const confirmable = stageState === 'ready' && assembly.matches && assembly.reviewPass;
  return {
    plan: document.id, step, stageId: stage.id, state: stageState, passed: confirmable,
    via: 'fragments', formal: null,
    requiredDevices, boundaries: boundaryViews, missing, conflicts, groups: groupViews,
    fragments, assembly
  };
}

function evaluateConfirmed(db, state, plan, step, observation, evidence) {
  const document = plan.document;
  const stage = document.stages[step - 1];
  const groups = state.groups ?? [];
  const ownerOf = new Map();
  for (const group of groups) for (const device of group.devices) ownerOf.set(device, group.id);
  const requiredDevices = groups.flatMap(group => group.devices);
  const allRows = db.all('SELECT * FROM fragments WHERE plan_id=? AND step=? ORDER BY ledger_seq, id',
    document.id, step);
  const grants = new Map(db.all('SELECT id,status,document FROM collector_grants')
    .map(row => [row.id, { status: row.status, document: JSON.parse(row.document) }]));

  const usedIds = evidence ? evidence.fragments : [];
  const usedSet = new Set(usedIds);
  const linkedDocs = new Map();
  const boundaryMap = new Map(requiredDevices.map(device => [device, { device, group: ownerOf.get(device), exports: [] }]));

  const fragments = allRows.map(row => {
    const fragment = unpackFragment(row);
    const grant = grants.get(fragment.collector_id) ?? null;
    const sigValid = verifyContent(fragment.content, fragment.signature, grant?.document.publicKey ?? '');
    for (const deviceDoc of fragment.content.devices) {
      if (usedSet.has(fragment.id) && boundaryMap.has(deviceDoc.id)) {
        linkedDocs.set(deviceDoc.id, deviceDoc);
        boundaryMap.get(deviceDoc.id).exports.push({
          fragment: fragment.id, group: fragment.group_id, collector: fragment.collector_id,
          actor: fragment.actor, submittedAt: fragment.submitted_at, status: fragment.status,
          deviceDigest: fragment.deviceDigests[deviceDoc.id] ?? digest(deviceDoc),
          signatureValid: sigValid,
          authorizationNow: grant?.status === 'active', grantStatus: grant?.status ?? 'missing',
          authorizationAtSubmission: fragment.grantSnapshot, used: true
        });
      }
    }
    return {
      id: fragment.id, plan: fragment.plan_id, step: fragment.step, stage: fragment.stage_id,
      group: fragment.group_id, collector: fragment.collector_id, actor: fragment.actor,
      submittedAt: fragment.submitted_at, status: fragment.status, replaces: fragment.replaces,
      supersededBy: fragment.superseded_by, devices: fragment.content.devices.map(device => device.id),
      signatureValid: sigValid, used: usedSet.has(fragment.id),
      currentGrantStatus: grant?.status ?? 'missing',
      authorizationAtSubmission: fragment.grantSnapshot
    };
  });

  const boundaries = requiredDevices.map(device => {
    const boundary = boundaryMap.get(device);
    const exports = boundary.exports;
    return {
      device, group: boundary.group,
      status: exports.length ? 'confirmed' : (evidence ? 'missing' : 'confirmed_topology'),
      chosenFragment: exports[0]?.fragment ?? null, exports
    };
  });

  let assembly = null;
  if (evidence) {
    const phase = plan.preflight.stages[step - 1];
    const before = snapshot(db, phase.before);
    const assembled = assembleTopology(before, linkedDocs);
    const fingerprint = digest(assembled);
    assembly = { fingerprint, expected: phase.after, matches: fingerprint === observation.hash,
      observationHash: observation.hash };
  }

  return {
    plan: document.id, step, stageId: stage.id, state: 'confirmed', passed: true,
    via: evidence ? 'fragments' : 'topology',
    formal: {
      hash: observation.hash, actor: observation.actor, accepted: observation.accepted,
      confirmedBy: evidence?.confirmed_by ?? observation.actor,
      confirmedAt: evidence?.confirmed_at ?? null
    },
    requiredDevices, boundaries, missing: [], conflicts: [],
    groups: groups.map(group => ({
      id: group.id, devices: group.devices,
      covered: group.devices.every(device => boundaries.find(item => item.device === device)?.status !== 'missing'),
      fragments: fragments.filter(item => item.group === group.id)
    })),
    fragments, assembly
  };
}

export function evaluateCoverage(db, state, plan, step) {
  const resolved = resolveStage(plan.document, step);
  const observation = plan.progress.observations.find(item => item.step === resolved) ?? null;
  const evidence = getStageEvidence(db, plan.document.id, resolved);
  if (observation?.accepted) {
    return evaluateConfirmed(db, state, plan, resolved, observation, evidence);
  }
  return evaluatePending(db, state, plan, resolved);
}

export function coverageOverview(db, state, plan) {
  const stages = plan.document.stages.map((stage, index) =>
    evaluateCoverage(db, state, plan, index + 1));
  return { plan: plan.document.id, cursor: plan.progress.cursor, status: plan.progress.status,
    current: null, stages, passed: stages.every(item => item.passed) };
}

export function groupFragmentView(db, state, operator, planFilter) {
  const groupId = operator.group ?? operator.id;
  const group = (state.groups ?? []).find(item => item.id === groupId);
  must(group, 'unknown_group', '操作者没有绑定已登记的设备管理组');
  const rows = db.all('SELECT * FROM fragments WHERE group_id=? ORDER BY ledger_seq, id', groupId)
    .filter(row => !planFilter || row.plan_id === planFilter);
  const evidence = db.all('SELECT plan_id,step,fragments FROM stage_evidence');
  const usedIndex = new Map();
  for (const row of evidence) {
    usedIndex.set(`${row.plan_id}/${row.step}`, new Set(JSON.parse(row.fragments)));
  }
  const fragments = rows.map(row => {
    const fragment = unpackFragment(row);
    const grant = getGrant(db, fragment.collector_id);
    const used = usedIndex.get(`${fragment.plan_id}/${fragment.step}`)?.has(fragment.id) ?? false;
    return {
      id: fragment.id, plan: fragment.plan_id, step: fragment.step, stage: fragment.stage_id,
      collector: fragment.collector_id, actor: fragment.actor, submittedAt: fragment.submitted_at,
      status: fragment.status, replaces: fragment.replaces, supersededBy: fragment.superseded_by,
      devices: fragment.content.devices.map(device => device.id), used,
      authorizationAtSubmission: fragment.grantSnapshot,
      authorizationNow: grant ? {
        status: grant.status,
        revokedAt: grant.document.revokedAt ?? null,
        revokeReason: grant.document.revokeReason ?? null
      } : { status: 'missing' }
    };
  });
  return { group: groupId, operator: operator.id, devices: group.devices, fragments };
}

// 账簿与记录库之间的片段专项审计：签名、授权、替换、正式观察组装都要能复算。
export function verifyFragments(db, notes, state) {
  const issues = [];
  const grants = new Map(db.all('SELECT id,status,document FROM collector_grants')
    .map(row => [row.id, { status: row.status, document: JSON.parse(row.document) }]));
  const fragmentRows = db.all('SELECT * FROM fragments');
  const fragments = new Map(fragmentRows.map(row => [row.id, row]));
  const groupIds = new Set((state.groups ?? []).map(group => group.id));
  const safetyActors = new Set(state.operators.filter(op => op.role === 'safety').map(op => op.id));
  const groupOperators = new Map(state.operators.filter(op => op.role === 'group').map(op => [op.id, op]));

  for (const row of notes) {
    const event = row.entry;
    if (event.kind === 'collector_authorized') {
      const grant = grants.get(event.collector);
      if (!grant || grant.document.group !== event.group
        || grant.document.grantedBy !== event.actor || !safetyActors.has(event.actor)
        || !groupIds.has(event.group)) {
        issues.push({ sequence: row.sequence, code: 'collector_authorization_record', collector: event.collector });
      }
    } else if (event.kind === 'collector_revoked') {
      const grant = grants.get(event.collector);
      if (!grant || grant.status !== 'revoked' || grant.document.revokedBy !== event.actor
        || !safetyActors.has(event.actor)) {
        issues.push({ sequence: row.sequence, code: 'collector_revocation_record', collector: event.collector });
      }
    } else if (event.kind === 'fragment_submitted') {
      const stored = fragments.get(event.fragment);
      const operator = groupOperators.get(event.actor);
      if (!stored || !operator || (operator.group ?? operator.id) !== event.group
        || stored.plan_id !== event.plan || stored.step !== event.step
        || stored.collector_id !== event.collector || stored.content_digest !== event.digest) {
        issues.push({ sequence: row.sequence, code: 'fragment_event_record', fragment: event.fragment });
      }
    }
  }

  for (const row of fragmentRows) {
    const fragment = unpackFragment(row);
    const grant = grants.get(fragment.collector_id);
    if (!grant) {
      issues.push({ sequence: fragment.ledger_seq, code: 'fragment_grant_missing', fragment: fragment.id });
      continue;
    }
    if (digest(fragment.content) !== fragment.content_digest) {
      issues.push({ sequence: fragment.ledger_seq, code: 'fragment_content_changed', fragment: fragment.id });
    }
    if (!verifyContent(fragment.content, fragment.signature, grant.document.publicKey)) {
      issues.push({ sequence: fragment.ledger_seq, code: 'fragment_signature_invalid', fragment: fragment.id });
    }
    for (const device of fragment.content.devices) {
      if (fragment.deviceDigests[device.id] !== digest(device)) {
        issues.push({ sequence: fragment.ledger_seq, code: 'fragment_device_digest', fragment: fragment.id, device: device.id });
      }
    }
    if (fragment.status === 'superseded' && !fragment.superseded_by) {
      issues.push({ sequence: fragment.ledger_seq, code: 'fragment_supersession_record', fragment: fragment.id });
    }
  }

  for (const row of db.all('SELECT * FROM stage_evidence')) {
    const ids = JSON.parse(row.fragments);
    const plan = fetchPlan(db, row.plan_id);
    const observation = plan?.progress.observations.find(item => item.step === row.step);
    if (!observation?.accepted || observation.hash !== row.observation_hash) {
      issues.push({ code: 'stage_evidence_observation', plan: row.plan_id, step: row.step });
      continue;
    }
    const overlay = new Map();
    for (const id of ids) {
      const fragment = fragments.get(id);
      if (!fragment || fragment.plan_id !== row.plan_id || fragment.step !== row.step) {
        issues.push({ code: 'stage_evidence_fragment', plan: row.plan_id, step: row.step, fragment: id });
        continue;
      }
      const content = JSON.parse(fragment.content);
      for (const device of content.devices) overlay.set(device.id, device);
    }
    const phase = plan.preflight.stages[row.step - 1];
    try {
      const before = snapshot(db, phase.before);
      const assembled = assembleTopology(before, overlay);
      if (digest(assembled) !== row.observation_hash) {
        issues.push({ code: 'stage_evidence_assembly', plan: row.plan_id, step: row.step });
      }
    } catch {
      issues.push({ code: 'stage_evidence_snapshot', plan: row.plan_id, step: row.step });
    }
  }
  return issues;
}
