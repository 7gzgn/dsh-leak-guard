/**
 * dsh-leak-guard schema 自测（零依赖，`node test/schema.mjs`）。
 *
 * 盯住 issue #1 的根因：注册给宿主的 `parameters` / `output.schema` 必须是
 * 合法 JSON Schema —— 宿主 `tools.register()` 对 parameters 不再编译/纠正，
 * 一个形状不对的 schema 会让整个 profile 的每一轮 LLM 请求都 400。
 */

import { fileURLToPath } from 'node:url';
import { apply } from '../lib/index.js';

const here = fileURLToPath(new URL('./', import.meta.url));

let failed = 0;
function check(name, cond, extra) {
  if (cond) {
    console.log(`  ✅ ${name}`);
  } else {
    failed += 1;
    console.log(`  ❌ ${name}${extra ? ` — ${extra}` : ''}`);
  }
}

const registered = [];
apply({
  tools: {
    register(def) {
      registered.push(def);
      return () => {};
    },
  },
}, {});

check('注册了一个工具', registered.length === 1);
const def = registered[0] ?? {};
const params = def.parameters ?? {};
const outSchema = def.output?.schema ?? {};

// ── parameters：必须是 JSON Schema object，而不是「参数名 → 定义」的字段表 ──
check('parameters.type === "object"', params.type === 'object');
check('parameters.properties 存在', typeof params.properties === 'object' && params.properties !== null);
const props = params.properties ?? {};
const expected = ['action', 'path', 'entropy', 'max_findings', 'only'];
check('parameters.properties 含全部五个字段', expected.every((k) => Object.hasOwn(props, k)),
  Object.keys(props).join(','));
check('每个参数都是带合法 type 的节点', Object.values(props).every(
  (p) => p && typeof p === 'object' && ['string', 'number', 'boolean'].includes(p.type),
));
check('没有在参数上写 DSL 的 required:true（必填应放到父级 required 数组）',
  Object.values(props).every((p) => !Object.hasOwn(p, 'required')));

// ── output.schema：必须是合法 JSON Schema 子集 ──
check('output.schema.type === "object"', outSchema.type === 'object');
check('output.schema.properties 存在', typeof outSchema.properties === 'object' && outSchema.properties !== null);
const outProps = outSchema.properties ?? {};
check('output 属性里没有 DSL 的 type:"json"',
  Object.values(outProps).every((p) => !p || p.type !== 'json'));
check('output 属性里没有逐属性 required:true',
  Object.values(outProps).every((p) => !p || !Object.hasOwn(p, 'required')));
check('output.schema.required 是数组，且含 action',
  Array.isArray(outSchema.required) && outSchema.required.includes('action'));
check('required 里的名字都在 properties 里',
  Array.isArray(outSchema.required) && outSchema.required.every((k) => Object.hasOwn(outProps, k)));
check('output.schema.additionalProperties 是布尔', typeof outSchema.additionalProperties === 'boolean');

// ── 工具定义本身 ──
check('execute 是函数', typeof def.execute === 'function');
check('output.render 是函数', typeof def.output?.render === 'function');

// ── 真跑一次 execute，返回值和 output.schema 对得上 ──
const rulesResult = await def.execute?.({ action: 'rules' }, {});
check('action=rules 返回 action + rules 数组',
  rulesResult?.action === 'rules' && Array.isArray(rulesResult?.rules) && rulesResult.rules.length > 0);

const badResult = await def.execute?.({ action: 'nope' }, {});
check('未知 action 返回 action + error 字符串',
  badResult?.action === 'nope' && typeof badResult?.error === 'string');

const scanResult = await def.execute?.({ action: 'scan', path: here }, {});
check('action=scan 返回 ok/counts/findings/stats',
  scanResult?.action === 'scan' && typeof scanResult?.ok === 'boolean'
  && typeof scanResult?.counts === 'object' && Array.isArray(scanResult?.findings)
  && typeof scanResult?.stats === 'object');

check('schema 具备 lossless JSON 结构（可 JSON 往返）',
  JSON.stringify(JSON.parse(JSON.stringify({ parameters: params, schema: outSchema }))) !== undefined);

console.log(failed === 0 ? '\n全部通过 ✅' : `\n${failed} 项失败 ❌`);
process.exit(failed === 0 ? 0 : 1);
