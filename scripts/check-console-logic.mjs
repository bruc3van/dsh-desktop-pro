/**
 * Console pure-logic checks: smart paste, MCP JSON import, organization-tree
 * cycle safety, plugin install specs, and the line diff's edit-script invariant.
 */
import assert from 'node:assert/strict'

Object.defineProperty(globalThis, 'localStorage', { value: { getItem: () => 'zh', setItem: () => undefined } })
Object.defineProperty(globalThis, 'navigator', { value: { language: 'zh-CN' } })
Object.defineProperty(globalThis, 'document', { value: { documentElement: {}, cookie: '' } })

const { parsePastedConfig } = await import('../apps/console/paste.js')
const { parseMcpJson } = await import('../apps/console/mcp-json.js')
const { loc } = await import('../apps/console/localized.js')
const { buildOrgTree } = await import('../apps/console/org-tree.js')
const { sameDirtyScope } = await import('../apps/console/hash-scope.js')
const { diffLines, safeHttpUrl, timestamp } = await import('../apps/console/ui.js')
const { missingFleetPlatforms, parseInstallerFilename } = await import('../apps/console/page-updates.js')
const { MCP_USAGE_STATUS_FILTERS, MODEL_USAGE_STATUS_FILTERS, usageQuery, usageStatusMeta } = await import('../apps/console/page-usage.js')
const {
  addReasoningLevel, CATALOG_MODEL_ID, guessModelSpec, INPUT_MODALITIES, removeReasoningLevel, renameReasoningLevel, REASONING_LEVELS, setReasoningWire,
} = await import('../apps/console/presets.js')
const { installSpec, companyModelRoute } = await import('../apps/console/page-profiles.js')
const {
  SCENE_CATEGORIES, SCENE_PACKS, SCENE_POLICIES, buildPackSpec, defaultTargets, keywordMatches, matchDepartments, pickDefaultModel, shouldAutoSelectPack,
} = await import('../apps/console/scene-packs.js')
const { EN } = await import('../apps/console/i18n-en.js')
const {
  ALLOWED_SVG_ATTRS, ALLOWED_SVG_ELEMENTS, MAX_SVG_DEPTH, MODEL_INPUT_MODALITIES, MODEL_REASONING_LEVELS, validateProfileSpec,
} = await import('@dsh-desktop-pro/protocol')
const { CATALOG_MODEL_ID: SERVER_CATALOG_MODEL_ID } = await import('../apps/server/src/metering.ts')
const {
  ALLOWED_SVG_ATTRS: CONSOLE_SVG_ATTRS, ALLOWED_SVG_ELEMENTS: CONSOLE_SVG_ELEMENTS, MAX_SVG_DEPTH: CONSOLE_MAX_SVG_DEPTH,
} = await import('../apps/console/page-branding.js')
const { isAllowedOidcIssuer } = await import('../apps/console/page-identity.js')
const { actionTone, deviceState } = await import('../apps/console/api.js')

// Smart paste: curl, dotenv/OpenAI-style variables, OpenCode JSON and labelled plain text.
const curl = parsePastedConfig('curl https://api.deepseek.com/chat/completions -H "Authorization: Bearer sk-test123456789" -d \'{"model":"deepseek-chat"}\'')
assert.equal(curl.baseUrl, 'https://api.deepseek.com')
assert.equal(curl.apiKey, 'sk-test123456789')
assert.deepEqual(curl.models, ['deepseek-chat'])

const env = parsePastedConfig('OPENAI_BASE_URL=https://api.openai.com/v1\nOPENAI_API_KEY=sk-env123456789\nOPENAI_MODEL=gpt-4o')
assert.deepEqual([env.baseUrl, env.apiKey, env.models], ['https://api.openai.com/v1', 'sk-env123456789', ['gpt-4o']])

const openCode = parsePastedConfig('{"provider":{"acme":{"options":{"baseURL":"https://llm.example.com/v1","apiKey":"sk-json123456789"},"models":{"chat":{}}}}}')
assert.deepEqual([openCode.baseUrl, openCode.apiKey, openCode.models], ['https://llm.example.com/v1', 'sk-json123456789', ['chat']])

const plain = parsePastedConfig('Base URL: https://llm.example.com/v1\nAPI Key: sk-plain123456789\nModel: chat')
assert.deepEqual([plain.baseUrl, plain.apiKey, plain.models], ['https://llm.example.com/v1', 'sk-plain123456789', ['chat']])
console.log('✓ smart paste extracts curl, env, OpenCode JSON and labelled plain-text provider configuration')

// MCP JSON accepts the standard container forms, normalizes both transports and tolerates trailing commas.
const mcp = parseMcpJson('{"mcpServers":{"context7":{"url":"https://mcp.context7.com/mcp",},"fs":{"command":"npx","args":["-y","server-filesystem"],"env":{"ROOT":"."},},},}')
assert.equal(mcp.length, 2)
assert.equal(mcp.find(item => item.name === 'context7').config.transport, 'streamable-http')
assert.equal(mcp.find(item => item.name === 'fs').config.transport, 'stdio')
assert.deepEqual(mcp.find(item => item.name === 'fs').config.env, { ROOT: '.' })
assert.equal(parseMcpJson('not json at all'), null)
const literalArgs = ['literal,]', 'quoted ",}', 'escaped \\,]']
const literalMcp = JSON.stringify({ mcpServers: { example: { command: 'demo', args: literalArgs } } })
assert.deepEqual(parseMcpJson(literalMcp)[0].config.args, literalArgs)
assert.deepEqual(parseMcpJson(literalMcp.slice(0, -1) + ',}')[0].config.args, literalArgs, 'trailing-comma repair preserves quoted data')
console.log('✓ MCP JSON import handles streamable HTTP, stdio, environment maps and trailing commas')

// Organization-tree descendants remain finite and correct even when imported directory data contains a cycle.
const tree = buildOrgTree([
  { id: 'root', parent_id: null, name: 'Root' },
  { id: 'child', parent_id: 'root', name: 'Child' },
], [
  { id: 'u1', name: 'Alice', status: 'active', department_id: 'child' },
  { id: 'u2', name: 'Bob', status: 'active', department_id: 'root' },
])
assert.deepEqual([...tree.descendantIds('root')].sort(), ['child', 'root'])
assert.equal(tree.totalUserCount('root'), 2)
assert.equal(tree.deptPath('child'), 'Root / Child')
const cyclic = buildOrgTree([
  { id: 'a', parent_id: 'b', name: 'A' },
  { id: 'b', parent_id: 'a', name: 'B' },
], [])
assert.deepEqual([...cyclic.descendantIds('a')].sort(), ['a', 'b'])
console.log('✓ organization tree computes paths/counts and terminates on cyclic directory data')

// Localized text falls back predictably in Chinese mode.
assert.equal(loc({ zh: '中文', en: 'English' }), '中文')
assert.equal(loc({ en: 'English' }), 'English')
assert.equal(loc('plain'), 'plain')

// Git install specs are canonical whether the administrator pasted the repository with or without .git.
for (const url of ['https://git.example.com/team/plugin', 'https://git.example.com/team/plugin.git', 'https://git.example.com/team/plugin.git/']) {
  assert.equal(
    installSpec({ name: 'plugin', version: { version: '1.0.0', source: { type: 'git', url, commit: 'a'.repeat(40), path: 'packages/plugin' } } }),
    'git+https://git.example.com/team/plugin.git#' + 'a'.repeat(40) + '&path:/packages/plugin',
  )
}
assert.equal(installSpec({ name: 'plugin', version: { version: '1.2.3', source: { type: 'npm' } } }), 'plugin@1.2.3')
assert.equal(installSpec({ name: '@acme/helper', version: { version: '1.4.2', source: { type: 'hosted', sha256: 'x', integrity: 'y', sizeBytes: 10, externalDependencies: [] } } }), '@acme/helper@1.4.2')
console.log('✓ localized text and plugin install specs are canonical')

assert.equal(sameDirtyScope('#/profiles/prg_1', '#/profiles/prg_1'), true)
assert.equal(sameDirtyScope('#/profiles/prg_1', '#/profiles/prg_1/tools'), true)
assert.equal(sameDirtyScope('#/profiles/prg_1', '#/profiles/prg_1?x=1'), true)
assert.equal(sameDirtyScope('#/profiles/prg_1', '#/profiles/prg_10'), false)
assert.equal(sameDirtyScope('', '#/profiles/prg_1'), false)
console.log('✓ dirty-editor route scopes respect exact segment boundaries')



// A diff edit script must reconstruct both inputs after removing additions or deletions.
function assertEditScript(before, after) {
  const ops = diffLines(before, after)
  assert.equal(ops.filter(([kind]) => kind !== 'add').map(([, line]) => line).join('\n'), before)
  assert.equal(ops.filter(([kind]) => kind !== 'del').map(([, line]) => line).join('\n'), after)
}
for (const [before, after] of [
  ['', ''],
  ['a\nb\nc', 'a\nx\nc'],
  ['a\nb', 'x\na\nb\ny'],
  ['same\nold\nsame', 'same\nnew\nsame'],
]) assertEditScript(before, after)
let seed = 42
const random = () => { seed = (seed * 1103515245 + 12345) % 2147483648; return seed }
for (let test = 0; test < 100; test += 1) {
  const lines = () => Array.from({ length: random() % 16 }, () => String.fromCharCode(97 + random() % 5)).join('\n')
  assertEditScript(lines(), lines())
}
assert.deepEqual(diffLines('a\nb\nc', 'a\nx\nc'), [['same', 'a'], ['del', 'b'], ['add', 'x'], ['same', 'c']])
console.log('✓ line diffs are valid edit scripts across fixed and deterministic randomized cases')

// Built-in Chinese enterprise scene-pack templates: validity, uniqueness, matching, model routing, and i18n.
assert.ok(SCENE_PACKS.length >= 19)
for (const imId of ['im-feishu', 'im-dingtalk', 'im-wecom']) {
  assert.ok(SCENE_PACKS.some(p => p.id === imId), 'missing IM scene pack: ' + imId)
}
const packIds = new Set()
const packNames = new Set()
const categoryIds = new Set(SCENE_CATEGORIES.map(c => c.id))
const mockCatalogModels = [
  { id: 'deepseek-chat', name: 'DeepSeek Chat', upstreamId: 'up_1', input: ['text'], reasoningEfforts: null, recommended: true, enabled: true, contextWindow: 128000, maxTokens: 8192 },
  { id: 'deepseek-reasoner', name: 'DeepSeek Reasoner', upstreamId: 'up_1', input: ['text'], reasoningEfforts: { off: null, low: 'low', medium: 'medium', high: 'high' }, recommended: false, enabled: true, contextWindow: 128000, maxTokens: 65536 },
  { id: 'kimi-k2.5', name: 'Kimi K2.5', upstreamId: 'up_2', input: ['text', 'image'], reasoningEfforts: { off: null, low: 'low', medium: 'medium', high: 'high' }, recommended: true, enabled: true, contextWindow: 256000, maxTokens: 32768 },
  { id: 'disabled-model', name: 'Disabled', upstreamId: 'up_1', input: ['text'], reasoningEfforts: null, recommended: true, enabled: false },
]
const mockCatalog = { upstreams: [{ id: 'up_1', name: 'DeepSeek' }, { id: 'up_2', name: 'Kimi' }], models: mockCatalogModels }
const directCtx = { me: { gateway: 'direct', gatewayUrl: 'https://gw.example.com/llm/v1', gatewayCredential: 'DSH_ORG_GATEWAY_KEY' } }

const flashSpec = guessModelSpec('deepseek-flash')
assert.deepEqual(flashSpec.input, ['text', 'image'])
assert.equal(flashSpec.maxTokens, 128000)
assert.deepEqual(flashSpec.reasoningEfforts, { off: null, low: 'low', medium: 'medium', high: 'high' })
assert.equal(flashSpec.tags, undefined, 'guessModelSpec uses aligned DSH capabilities instead of incompatible tags')

// Regression check for P1 stale-closure bug in reasoning-efforts editor helpers.
let efforts = { off: null, low: 'low', medium: 'medium', high: 'high' }
efforts = setReasoningWire(efforts, 1, 'low-v1')
efforts = setReasoningWire(efforts, 2, 'med-v1')
assert.deepEqual(efforts, { off: null, low: 'low-v1', medium: 'med-v1', high: 'high' }, 'sequential wire edits preserve prior row edits')
efforts = addReasoningLevel(efforts)
assert.deepEqual(efforts, { off: null, low: 'low-v1', medium: 'med-v1', high: 'high', xhigh: 'xhigh' }, 'adding a level keeps edited wire values')
efforts = renameReasoningLevel(efforts, 1, 'minimal')
assert.equal(efforts.minimal, 'low-v1', 'renaming a level carries custom wire value')
efforts = removeReasoningLevel(efforts, 0)
assert.deepEqual(efforts, { minimal: 'low-v1', medium: 'med-v1', high: 'high', xhigh: 'xhigh' }, 'deleting a row preserves all remaining wire edits')
assert.equal(renameReasoningLevel(efforts, 0, 'off').off, null, 'renaming to off resets wire value to null')

const createdRoute = companyModelRoute(directCtx, mockCatalog, [])
assert.ok(createdRoute && createdRoute.key.startsWith('org-gateway-'))
assert.equal(createdRoute.route.models.length, 3)
assert.deepEqual(createdRoute.route.models.find(m => m.id === 'kimi-k2.5')?.input, ['text', 'image'])
assert.equal(createdRoute.route.models.find(m => m.id === 'kimi-k2.5')?.maxTokens, 32768)
assert.deepEqual(createdRoute.route.models.find(m => m.id === 'kimi-k2.5')?.reasoningEfforts, { off: null, low: 'low', medium: 'medium', high: 'high' })
assert.equal(companyModelRoute({ me: { gateway: 'litellm' } }, mockCatalog, []), undefined)
assert.equal(companyModelRoute(directCtx, { upstreams: [{ id: 'up_1', name: 'DeepSeek' }], models: [] }, []), undefined)
const existingKeyRoute = companyModelRoute(directCtx, mockCatalog, [
  { spec: { models: { providers: { 'org-gateway-existing': { baseURL: 'https://gw.example.com/llm/v1/', credential: 'DSH_ORG_GATEWAY_KEY', models: [] } } } } },
])
assert.equal(existingKeyRoute.key, 'org-gateway-existing')

for (const pack of SCENE_PACKS) {
  assert.ok(!packIds.has(pack.id), 'duplicate pack id: ' + pack.id)
  packIds.add(pack.id)
  assert.ok(!packNames.has(pack.name), 'duplicate pack name: ' + pack.name)
  packNames.add(pack.name)
  assert.ok(categoryIds.has(pack.category), 'unknown category: ' + pack.category)
  assert.ok(Object.hasOwn(SCENE_POLICIES, pack.policy), 'unknown policy: ' + pack.policy)
  assert.ok(Array.isArray(pack.skillIds) && pack.skillIds.length > 0, 'pack has no skillIds: ' + pack.id)
  assert.equal(new Set(pack.skillIds).size, pack.skillIds.length, 'duplicate skillId inside pack: ' + pack.id)
  const bareSpec = buildPackSpec(pack)
  assert.deepEqual(bareSpec.skillLibrary, pack.skillIds, pack.id + ' links skillLibrary IDs')
  assert.equal(bareSpec.skills, undefined, pack.id + ' does not embed inline skills')
  const bare = validateProfileSpec(bareSpec)
  assert.equal(bare.ok, true, pack.id + ' bare invalid: ' + JSON.stringify(bare))
  const withModels = validateProfileSpec(buildPackSpec(pack, { modelRoute: createdRoute, catalogModels: mockCatalogModels }))
  assert.equal(withModels.ok, true, pack.id + ' with models invalid: ' + JSON.stringify(withModels))
}

assert.equal(shouldAutoSelectPack(SCENE_PACKS.find(p => p.id === 'all-staff'), { exists: false, targets: [{ type: 'tenant', id: '' }] }), true)
assert.equal(shouldAutoSelectPack(SCENE_PACKS.find(p => p.id === 'im-feishu'), { exists: false, targets: [{ type: 'tenant', id: '' }] }), false)
assert.equal(shouldAutoSelectPack(SCENE_PACKS.find(p => p.id === 'im-dingtalk'), { exists: false, targets: [{ type: 'tenant', id: '' }] }), false)
assert.equal(shouldAutoSelectPack(SCENE_PACKS.find(p => p.id === 'im-wecom'), { exists: false, targets: [{ type: 'tenant', id: '' }] }), false)
assert.equal(shouldAutoSelectPack(SCENE_PACKS.find(p => p.id === 'engineering'), { exists: false, targets: [{ type: 'department', id: 'd_eng' }] }), true)
assert.equal(shouldAutoSelectPack(SCENE_PACKS.find(p => p.id === 'engineering'), { exists: false, targets: [] }), false)

assert.equal(keywordMatches('IT部', 'IT'), true)
assert.equal(keywordMatches('IT Support', 'IT'), true)
assert.equal(keywordMatches('Audit', 'IT'), false)
assert.equal(keywordMatches('Security', 'IT'), false)
assert.equal(keywordMatches('HR部', 'HR'), true)
assert.equal(keywordMatches('HRBP组', 'HRBP'), true)

const deptList = [
  { id: 'd_root', parent_id: null, name: '总部' },
  { id: 'd_eng', parent_id: 'd_root', name: '研发中心' },
  { id: 'd_fe', parent_id: 'd_eng', name: '前端开发组' },
  { id: 'd_fin', parent_id: 'd_root', name: '财务部' },
  { id: 'd_cyc_a', parent_id: 'd_cyc_b', name: '研发A' },
  { id: 'd_cyc_b', parent_id: 'd_cyc_a', name: '研发B' },
]
const engPack = SCENE_PACKS.find(p => p.id === 'engineering')
const allStaffPack = SCENE_PACKS.find(p => p.id === 'all-staff')
assert.deepEqual(matchDepartments(engPack, deptList).map(d => d.id), ['d_eng'])
assert.deepEqual(defaultTargets(allStaffPack, deptList), [{ type: 'tenant', id: '' }])
assert.deepEqual(defaultTargets(engPack, deptList), [{ type: 'department', id: 'd_eng' }])

const legalPack = SCENE_PACKS.find(p => p.id === 'legal')
const pickedLegal = pickDefaultModel(legalPack, mockCatalogModels.filter(m => m.enabled))
assert.equal(pickedLegal.id, 'kimi-k2.5')
const designPack = SCENE_PACKS.find(p => p.id === 'design')
assert.equal(pickDefaultModel(designPack, mockCatalogModels.filter(m => m.enabled)).id, 'kimi-k2.5', 'vision picks image-capable model')
const tiedPack = { modelTags: ['reasoning'] }
assert.equal(pickDefaultModel(tiedPack, [
  { id: 'a', input: ['text'], reasoningEfforts: { off: null, low: 'low', medium: 'medium', high: 'high' }, recommended: false },
  { id: 'b', input: ['text'], reasoningEfforts: { off: null, low: 'low', medium: 'medium', high: 'high' }, recommended: true },
]).id, 'b')

for (const policy of Object.values(SCENE_POLICIES)) {
  assert.ok(Object.hasOwn(EN, policy.label), 'missing EN for policy label: ' + policy.label)
  assert.ok(Object.hasOwn(EN, policy.desc), 'missing EN for policy desc: ' + policy.desc)
  if (policy.message) assert.ok(Object.hasOwn(EN, policy.message), 'missing EN for policy message: ' + policy.message)
}
for (const category of SCENE_CATEGORIES) {
  assert.ok(Object.hasOwn(EN, category.label), 'missing EN for category label: ' + category.label)
  assert.ok(Object.hasOwn(EN, category.desc), 'missing EN for category desc: ' + category.desc)
}
for (const pack of SCENE_PACKS) {
  assert.ok(Object.hasOwn(EN, pack.name), 'missing EN for pack name: ' + pack.name)
  assert.ok(Object.hasOwn(EN, pack.description), 'missing EN for pack description: ' + pack.description)
  if (pack.cliNote) assert.ok(Object.hasOwn(EN, pack.cliNote), 'missing EN for pack cliNote: ' + pack.cliNote)
}
console.log('✓ built-in scene-pack templates, matching, model routing and EN strings are valid')

assert.deepEqual(REASONING_LEVELS, [...MODEL_REASONING_LEVELS])
assert.deepEqual(INPUT_MODALITIES, [...MODEL_INPUT_MODALITIES])
assert.deepEqual(CATALOG_MODEL_ID, SERVER_CATALOG_MODEL_ID)
assert.equal(CONSOLE_MAX_SVG_DEPTH, MAX_SVG_DEPTH)
assert.deepEqual([...CONSOLE_SVG_ELEMENTS].sort(), [...ALLOWED_SVG_ELEMENTS].sort())
assert.deepEqual([...CONSOLE_SVG_ATTRS].sort(), [...ALLOWED_SVG_ATTRS].sort())
console.log('✓ console model ID validation matches the server catalog; reasoning levels, input modalities and SVG whitelist match the protocol package')

assert.equal(isAllowedOidcIssuer('http://idp.example'), false)
assert.equal(isAllowedOidcIssuer('https://idp.example'), true)
assert.equal(isAllowedOidcIssuer('http://127.0.0.1'), true)
assert.equal(isAllowedOidcIssuer('http://127.0.0.1:9999'), true)
assert.equal(isAllowedOidcIssuer('http://localhost'), true)
assert.equal(isAllowedOidcIssuer('http://foo.localhost'), true)
assert.equal(isAllowedOidcIssuer('http://[::1]'), true)
assert.equal(isAllowedOidcIssuer('https://idp.example/?x=1'), false)
assert.equal(isAllowedOidcIssuer('https://idp.example/#frag'), false)
assert.equal(isAllowedOidcIssuer('https://user:pass@idp.example'), false)
assert.equal(isAllowedOidcIssuer('ftp://idp.example'), false)
console.log('✓ OIDC issuer client check rejects remote HTTP and accepts https plus loopback HTTP')

assert.equal(safeHttpUrl('https://example.com/path'), 'https://example.com/path')
assert.equal(safeHttpUrl('http://127.0.0.1/x'), 'http://127.0.0.1/x')
assert.equal(safeHttpUrl('javascript:alert(1)'), undefined)
assert.equal(safeHttpUrl('data:text/html,x'), undefined)
assert.equal(safeHttpUrl('//evil.example'), undefined)
assert.equal(safeHttpUrl('https://example.com'), 'https://example.com')
console.log('✓ safeHttpUrl keeps http(s) hrefs and drops javascript/data/protocol-relative URLs')

for (const key of [
  'Agent 运行环境',
  '64 位十六进制 SHA-256（留空则使用客户端内置包）',
  '可选，例如 https://intranet.example.com/runtime.zip',
  'SHA-256 必须是 64 位十六进制字符',
  '固定运行时包 zip 的校验哈希；固定哈希后即使没有官方发布签名也可导入企业自建包',
  '内网下载地址（可选）',
  '客户端本地无匹配包时从该地址下载，支持 HTTP/HTTPS',
  '控制员工电脑上 Agent 执行 Python 脚本及办公库时的运行时来源；企业模式默认与个人版一致，优先使用本机 Python 3.10+，缺少时自动使用内置运行时',
  'Python 运行时策略',
  '跟随默认（自动：本机优先，缺少时使用内置运行时）',
  '自动（优先使用本机 Python 3.10+，缺少时自动使用内置运行时）',
  '强制使用内置运行时（环境一致，不回退本机 Python）',
  '若场景包同时禁用了 bash / pwsh 等命令行工具，Python 脚本将无法执行',
  '加固 {ver}',
  '内置 {ver}',
  '本机 {ver}',
  'Agent 运行时完整性异常：{reason}',
  '部署与信任',
  '加固部署（只读系统目录）',
  '服务端托管运行时包',
  '上传运行时包 (.zip)',
  '填入当前策略',
  '确认强制删除正在使用的运行时包？',
]) {
  assert.ok(Object.hasOwn(EN, key), 'missing EN translation for console Agent runtime key: ' + key)
}
console.log('✓ console Agent runtime configuration copy has complete EN translations')

// Requirement 2: Request detail timestamp formatting (YYYY-MM-DD HH:mm:ss, h23 midnight, time zone aware).
assert.equal(timestamp(Date.parse('2026-12-11T00:05:09Z'), 'UTC'), '2026-12-11 00:05:09')
assert.equal(timestamp(Date.parse('2026-12-11T00:05:09Z'), 'Asia/Shanghai'), '2026-12-11 08:05:09')
assert.equal(timestamp(Date.parse('2026-12-11T16:00:00Z'), 'Asia/Shanghai'), '2026-12-12 00:00:00', 'midnight formats as 00:00:00 not 24:00:00')
assert.equal(timestamp(0, 'Asia/Shanghai'), '—')
assert.equal(timestamp(null, 'Asia/Shanghai'), '—')
assert.match(timestamp(Date.parse('2026-12-11T00:05:09Z'), 'Invalid/Zone'), /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/)
console.log('✓ request detail timestamp formatter renders exact YYYY-MM-DD HH:mm:ss in server time zone')

// Requirement 1: Client installer filename detection & fleet coverage check.
assert.deepEqual(parseInstallerFilename('dsh-desktop-pro-0.11.0-win-x64.exe'), { version: '0.11.0', platform: 'win-x64' })
assert.deepEqual(parseInstallerFilename('dsh-desktop-pro-0.11.0-mac-arm64.dmg'), { version: '0.11.0', platform: 'mac-arm64' })
assert.deepEqual(parseInstallerFilename('dsh-desktop-pro-0.11.0-mac-x64.dmg'), { version: '0.11.0', platform: 'mac-x64' })
assert.deepEqual(parseInstallerFilename('dsh-desktop-pro-0.11.0-linux-amd64.deb'), { version: '0.11.0', platform: 'linux-deb-x64' })
assert.deepEqual(parseInstallerFilename('dsh-desktop-pro-0.11.0-linux-x86_64.AppImage'), { version: '0.11.0', platform: 'linux-x64' })
assert.deepEqual(parseInstallerFilename('custom-company-build.exe'), { version: '', platform: 'win-x64' })
assert.equal(parseInstallerFilename('notes.txt'), undefined)

const fleetBuckets = [
  { os: 'win32', arch: 'x64', count: 10 },
  { os: 'darwin', arch: 'arm64', count: 4 },
  { os: 'linux', arch: 'x64', count: 2 },
]
assert.equal(missingFleetPlatforms(fleetBuckets, [{ platform: 'win-x64', filePresent: true }]).length, 2)
assert.equal(missingFleetPlatforms(fleetBuckets, [
  { platform: 'win-x64', filePresent: true },
  { platform: 'mac-arm64', filePresent: true },
  { platform: 'linux-deb-x64', filePresent: true },
]).length, 0)
assert.equal(missingFleetPlatforms(fleetBuckets, [
  { platform: 'win-x64', filePresent: true },
  { platform: 'mac-arm64', filePresent: false },
  { platform: 'linux-x64', filePresent: true },
]).length, 1, 'missing disk file counts as uncovered')

for (const key of [
  '客户端更新',
  '客户端升级策略',
  '跟随服务端托管（推荐 · 企业内网）',
  '官方 GitHub 更新源',
  '强制升级',
  '最低要求版本（可选）',
  '服务端托管客户端版本',
  '设为当前发布版本',
  '取消发布',
  '在用设备版本分布',
  '更新了客户端升级策略',
  '发布了客户端版本',
  '设备数量管控',
  '静默超时退出',
  '账号密码登录',
  '修改密码',
  '因达到设备上限自动下线旧设备',
  '因达到设备上限拒绝新设备接入',
  '登录态静默超时退出',
  '连续输错密码触发账号锁定',
  '修改了登录密码',
  '重置了成员密码',
  '清除了成员本地密码',
  '解除了成员登录锁定',
  '已下线',
  '修改密码校验失败',
  '当前会话已绑定其他活跃设备，请刷新后重试',
  '关闭账号密码登录？',
  '当前配置已是该数值',
]) {
  assert.ok(Object.hasOwn(EN, key), 'missing EN translation for client updates key: ' + key)
}
assert.equal(actionTone('user.unlocked'), 'ok')
assert.equal(actionTone('login.locked'), 'bad')
assert.equal(actionTone('device.evicted'), 'warn')
assert.equal(deviceState({ status: 'evicted' }), 'evicted')
console.log('✓ client update installer detection, fleet coverage and EN translations verified')

// Usage detail filters expose success as a first-class outcome and carry validated status filters into summary/detail/export queries.
assert.deepEqual(MODEL_USAGE_STATUS_FILTERS.map(([value]) => value), ['', 'ok', 'error', 'refused', 'fallback'])
assert.deepEqual(MCP_USAGE_STATUS_FILTERS.map(([value]) => value), ['', 'ok', 'error', 'refused'])
assert.deepEqual(usageStatusMeta('ok'), { label: '成功', tone: 'ok' })
assert.deepEqual(usageStatusMeta('error'), { label: '失败', tone: 'bad' })
assert.deepEqual(usageStatusMeta('refused'), { label: '被拦截', tone: 'warn' })
const usageCtx = { me: { today: '2026-01-31' }, query: new URLSearchParams('range=7&user=u_1&status=ok') }
assert.equal(usageQuery(usageCtx).params.get('status'), 'ok')
assert.equal(usageQuery({ ...usageCtx, query: new URLSearchParams('status=fallback') }).params.get('status'), 'fallback')
assert.equal(usageQuery({ ...usageCtx, query: new URLSearchParams('status=not-a-status') }).params.get('status'), null)
console.log('✓ usage detail status filters include success and are validated before server queries')

console.log('console-logic: PASS')
