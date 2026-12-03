# 转运接入边界审查

为非急救转运协作的网络管理员提供离线分区检查。使用者登记合成终端、隔离承诺和逐阶段配置，核对关键服务是否仍可用、公网预约侧是否始终隔离，以及观察者提供的快照有没有偏离审批。程序只处理本地文件及本地记录库，提交配置不会向设备发出网络请求。

## 运行与角色

使用固定的 Node.js 22.23.4、内置 SQLite 和 Node 测试框架。项目无第三方包。运行 `npm test` 执行检查，`npm run build` 检查所有 JavaScript 语法，`npm run acceptance` 通过公开命令完成一轮临时变更和账簿审计，`npm run fragments` 用本机合成签章办理两组片段提交、授权撤回、重新提交与冲突裁决，`npm start` 查看全部操作。

数据库和输入文件由受信的本地用户通过系统权限保护。记录中的操作者编号表示在该受控环境登记的业务职责。初始化需要拓扑、承诺和 `operators`（每项含 `id` 与 `role`）。设计者用 `network` 提交，安全审查员用 `safety` 复核，独立观察者用 `observer` 登记设备配置快照；多个设备管理组用 `role: "group"` 的操作者表示，并可在初始化的 `groups` 中登记各自负责的设备边界。事务避免两份已批准的变更并行覆盖。已办理历史可复核，命令不会自动应用配置。

## 配置格式和判断

拓扑对象有三个数组。分区 `zones` 包含 `id`、`network`（规范 IPv4 CIDR）、`edge`（边界设备）。端点 `endpoints` 包含 `id`、`zone`、`address`。设备 `devices` 包含 `id`、`active`、`peers`、`routes` 和 `rules`。邻接双向登记，路由指定 `network`、`via`、`metric`。

连接先按所在设备的首条匹配规则处理，没匹配到即由默认策略阻断。规则填写 `id`、`action`、`source`、`destination`，可选 `protocol`（tcp/udp）、`ports`（首末端口，含边界）、`track`。筛选侧可以包含 `zone`、`network` 或两者，空对象匹配所有。明确允许的 TCP 规则可以登记当前连接的返回流量，该许可只在见过去向请求的同一边界生效。UDP 承诺验证单向。

路由采用最长前缀，之后按最小 metric 选择；若仍有不同的等优先下一跳，报告无法唯一判断。不可达、环路和设备离线都不足以证明分区政策生效。规则位置、路由原因以及 TCP 返回路径都可查询。拓扑指纹忽略设备、端点、分区、路由集合的输入顺序，保留规则顺序。

通信承诺填写 `id`、`source`、`destination`、`protocol`、`port`、`kind`（required 或 isolated）、`reason`，可选 `returnPort`。每一侧用一个 `endpoint` 或 `zone`。分区承诺展开为所有登记端点组合。阶段验证还保留初始展开的关键组合，防止终端迁出后静默缩小覆盖。

## 办理与审计

方案包含 `id`、`base`（已认可拓扑指纹）、`reason`、`stages`。每阶段包含 `id`、`reason`、`operations`，每项操作填写 `kind`、`target` 和 `value`。支持替换设备规则、替换路由、启停设备、迁移端点，动作名见源码中的配置合同。阶段作为一个设备配置观察点，所有阶段均须通过方可批准。

`observe` 输入为 `step` 与完整 `topology`。必须从上一认可阶段继续，按新报告核对通信结果和预计指纹。配置偏离时暂停整份变更，`restore-report` 对照最后认可快照列出配置差异和受影响承诺。恢复文件包含 `topology`、`reason`，经独立审查后可清除暂停并重新登记其余变更。实际偏离快照在账簿里保留。

`coverage` 将有 `id`、`source`、`destination`、`protocol`、`ports`、`owner`、`purpose` 的合成服务清单与承诺对照，找出未覆盖、冲突及缺少服务登记的范围。 `evidence` 为登记过的拓扑对照只读观察。观察集有 `snapshot`、`from`、`until` 与 `observations`，每行记录 `id`、`from`、`to`、`protocol`、`port`、`signal`、`observedAt`。明确的 blocked 还需填写观察设备 `device`；no-response 显示为证据不足。所有时间均用带三位毫秒的 UTC 字符串。

`history` 按游标核对哈希连续性，可提供另处保管的锚点。 `verify` 复核已存方案、快照、授权与账簿之间的一致性。退出码 1 表示命令或输入失败，2 表示检查发现问题，0 表示命令已办理。预检不代替设备实际观测，无源时间或丢包不能证明隔离策略。示例只包含合成网络和服务标识。

## 分组片段、合成签章与阶段覆盖

现场配置由多个设备管理组分别导出。初始化文件可增加可选的 `groups`：每项为 `{ id, devices }`，`devices` 是该组负责的设备编号；同一设备至多归属一个组，所有组的设备并集就是片段审查的“必要边界”。`operators` 中可登记 `{ id: 'edge-team', role: 'group', group: 'edge-group' }`；省略 `group` 时以操作者编号作为组编号。不含 `groups` 的旧初始化文件与旧命令、旧记录库读取方式完全不变，记录库会从版本 1 自动迁移到版本 2（仅新增表）。

每个管理组使用本机合成的 Ed25519 采集端密钥对（`policy/signing.js` 的 `generateSyntheticCollector`，私钥只留在受信本地文件）。安全审查员先用 `grant-collector` 登记采集端公钥与授权范围：

```
grant-collector 记录库 安全审核员 授权文件
```

授权文件为 `{ id, group, publicKey, devices?, reason? }`，`publicKey` 是 SPKI PEM；省略 `devices` 时默认覆盖该组全部设备。撤回用 `revoke-collector 记录库 安全审核员 采集端编号 撤回原因`，撤回事件进入哈希账簿；同一采集端编号撤回后不能再授权或提交，重新提交应使用新登记的采集端。

片段是某组针对某个已批准方案阶段导出的设备配置包，文件为：

```json
{
  "id": "frag-edge-s1",
  "plan": "fragment-plan",
  "step": 1,
  "stage": "edge-refresh",
  "group": "edge-group",
  "collector": "edge-collector-a",
  "submittedAt": "2026-12-03T10:41:15.496Z",
  "replaces": [],
  "devices": [ { "id": "radio", "active": true, "peers": [], "routes": [], "rules": [] } ],
  "signature": "<Ed25519 十六进制签名，128 位>"
}
```

签名内容是去掉 `signature` 后的规范化对象（与拓扑指纹同一套 `canonical` 排序），可用 `signContent(content, privateKeyPem)` 生成。`devices` 中每个设备都按拓扑合同解析校验，且必须属于提交组的责任范围和采集端当前授权范围。提交时工具验证签名、采集端登记状态与授权范围，并把“提交时适用的授权”（采集端、范围、公钥指纹、授予者与时间）快照保存在片段记录上。提交命令：`submit-fragment 记录库 组操作员 片段文件`；组操作员只能提交本组片段，不能替其他组认可配置。

覆盖查询有两个入口。观察员/值班员用 `fragment-coverage 记录库 方案编号 [阶段]`（阶段可给步骤号或阶段 `id`；省略阶段返回全部阶段总览），每个必要边界给出状态：

- `covered`：存在签名有效、采集端在**当前**仍授权且设备在授权范围内的唯一导出；
- `missing`：该边界尚无任何片段（对应“还缺什么”）；
- `unauthorized`：有片段但当前授权失效（如 `collector_revoked`、`bad_signature`、超出范围），并列出原因与片段编号；
- `conflict`：同一设备存在两份或多份签名有效、当前授权但配置摘要不同的合法导出，工具不随机挑选，输出每份导出的片段、采集端、摘要和提交时间；
- 阶段整体状态为 `ready` 时，工具用阶段批准前快照叠加各边界的唯一导出组装整体拓扑，复算指纹并运行通信/隔离核对，`assembly.matches` 与 `reviewPass` 同时成立才表示该阶段仍可确认。查询结果的 `passed` 在可确认或已确认时为 `true`；未就绪时 CLI 以退出码 2 报告检查问题。

管理组用 `my-fragments 记录库 组操作员 [方案编号]` 查看自己的全部片段、是否被正式阶段采用（`used`）、提交时授权快照以及该采集端当前授权状态。迟到片段不影响其他组已交付证据的核对：覆盖按边界独立计算。

阶段认可由独立观察者调用 `confirm-stage 记录库 观察员 方案编号 阶段`。只有顺序正确、覆盖为 `ready`、组装指纹等于审批的末阶段预测且安全核对通过时才办理：它复用原有正式观察机制写入方案观察、推进游标与当前快照、追加 `observed` 账簿事件，并在 `stage_evidence` 中登记本阶段采用的片段集合。此后该阶段即为“已形成的正式观察”：即使相关采集端后来被撤回，`fragment-coverage` 对该阶段仍返回 `confirmed` 并保留当时的片段与授权真相，`status`、`history`、`verify` 中的记录均不改写。尚未形成正式观察的片段证据则在每次覆盖与确认时按撤回影响范围（授权的设备范围）重新核对；撤回导致缺口时，由责任组登记新采集端并重新提交，或用新片段的 `replaces` 显式替换旧片段（旧片段标记 `superseded` 但保留在账簿与记录库中），冲突才能解除。

三个解释入口互相对照：`status 记录库 方案编号` 给出原阶段方案、预计指纹与正式观察进度；`fragment-coverage` 给出逐边界覆盖、冲突与缺口；`history 记录库` 分页核对哈希链（新增 `collector_authorized`、`collector_revoked`、`fragment_submitted` 事件），`verify 记录库` 额外复算所有片段签名、授权/撤回记录、事件与片段行一致性，以及每个已确认阶段由所用片段重新组装的拓扑指纹。`npm run fragments` 会在 `state/fragment-demo/`（已被 `.gitignore` 忽略）中用公开 CLI 完整演练：两组提交、一组迟到、撤回与新采集端重交、同设备冲突与显式替换，并打印这三个入口的汇总报告；重复运行会重置该演示目录。
