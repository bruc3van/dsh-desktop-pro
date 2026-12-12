/**
 * The enterprise reconciler and managed sources, without Electron.
 *
 * Reconcile: idempotent, drift-correcting, never touching what it did not
 * write, and fully removable. Sources: personal / file / server / invalid,
 * signed file mode, and fail-closed handling of broken files.
 */
import assert from 'node:assert/strict'
import { generateKeyPairSync } from 'node:crypto'
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { load as parseYaml } from 'js-yaml'
import { generateOrganizationKey, signDocument } from '@dsh-desktop-pro/protocol'
import { applyDesiredState, LEDGER_FILE, MANAGED_BLOCK_END, MANAGED_BLOCK_START, managedPatchEntries, patchWithManagedBlock, removeManagedConfiguration } from '../src/main/enterprise/reconcile.ts'
import { createEnterpriseController } from '../src/main/enterprise/controller.ts'
import { PLAIN_CODEC } from '../src/main/enterprise/server-session.ts'
import { loadManagedSource } from '../src/main/enterprise/managed-source.ts'
import { planPluginSync, pluginRegistries, removeManagedPlugins, runPluginSync, syncManagedPlugins } from '../src/main/enterprise/plugin-sync.ts'
import { assertManagedMcpEdit, createGuard, DEFAULT_MESSAGE, installManagedMcpGuard, maskableNames } from '../src/main/enterprise/policy-plugin.ts'
import { createPluginPolicyReader } from '../src/main/enterprise/plugin-policy-cache.ts'

const work = mkdtempSync(join(tmpdir(), 'dsh-enterprise-reconcile-'))
const TEMPLATE = '# Your patch layer\n[]\n'
let homes = 0
function home({ patch = TEMPLATE, credentials, bundles = ['@deepseek-ai/dsh-base'], dependencies = {} } = {}) {
  const dir = join(work, 'h' + String(++homes))
  mkdirSync(join(dir, 'profiles', 'web'), { recursive: true })
  writeFileSync(join(dir, 'profiles', 'web', 'cordis.patch.yml'), patch)
  writeFileSync(join(dir, 'profiles', 'web', 'package.json'), JSON.stringify({ name: 'dsh-profile-web', dependencies, dsh: { profile: { bundles } } }, null, 2))
  if (credentials !== undefined) writeFileSync(join(dir, '.credentials.yaml'), credentials, { mode: 0o600 })
  return dir
}
const read = (dir, ...path) => readFileSync(join(dir, ...path), 'utf8')
const base = { schema: 'dsh-desktop-pro/desired-state', version: 1, revision: 1, issuedAt: '2026-11-15T00:00:00Z', organization: { id: 'acme', name: 'Acme' } }
const state = {
  ...base,
  models: { providers: { gw: { api: 'openai-completions', baseURL: 'https://gw.acme.example/v1', credential: 'DSH_ORG_KEY', models: [{ id: 'm' }] } } },
  credentials: { DSH_ORG_KEY: 'sk-1' },
  plugins: { indexes: ['https://idx.acme.example/index.json'] },
  skills: [{ name: 'acme', files: { 'SKILL.md': 'v1', 'ref/notes.md': 'notes' } }],
  tools: { deny: ['bash'] },
}
const policy = '/opt/dsh-desktop/policy-plugin.mjs'

try {
  {
    const cached = join(work, 'plugin-policy.json')
    const readPolicy = createPluginPolicyReader(cached)
    assert.equal(readPolicy().available, false)
    writeFileSync(cached, JSON.stringify({ state: { ...base, plugins: { blocked: ['one'] } } }))
    const first = readPolicy()
    assert.equal(first.available, true)
    assert.deepEqual([...first.blocked], ['one'])
    assert.equal(readPolicy(), first, 'a stable state reuses the validated snapshot')
    writeFileSync(cached, '{')
    assert.equal(readPolicy().available, false)
    assert.deepEqual([...readPolicy().blocked], ['one'], 'the list keeps its last valid policy')
    writeFileSync(cached + '.next', JSON.stringify({ state: { ...base, revision: 2, plugins: { blocked: ['two'] } } }))
    renameSync(cached + '.next', cached)
    assert.equal(readPolicy().available, true)
    assert.deepEqual([...readPolicy().blocked], ['two'], 'an atomic replacement refreshes the snapshot')
    console.log('✓ plugin policy caching preserves the last good view and recovers after replacement')
  }
  {
    const userCredentials = 'version: 1\nrefs:\n  MY_OWN_KEY: mine\nrecords:\n  client-connection/browser-session:\n    kind: grant\n    payload:\n      version: 1\n      secret: s\n'
    const dir = home({ credentials: userCredentials })
    assert.deepEqual(applyDesiredState(state, { dshHome: dir, policyPluginPath: policy }), { problems: [], changed: true })
    assert.deepEqual(applyDesiredState(state, { dshHome: dir, policyPluginPath: policy }), { problems: [], changed: false }, 'idempotent')
    const credentials = read(dir, '.credentials.yaml')
    assert.match(credentials, /DSH_ORG_KEY: sk-1/)
    assert.match(credentials, /MY_OWN_KEY: mine/, 'the person\'s own credential stays')
    assert.match(credentials, /client-connection\/browser-session/, 'records stay')
    assert.ok(JSON.parse(read(dir, 'profiles', 'web', 'package.json')).dsh.profile.bundles.includes('@deepseek-ai/dsh-experimental-plugin-market-bundle'))
    const managedPatch = read(dir, 'cordis.patch.yml')
    for (const row of ['ui-settings-account', 'ui-account-notifications', 'deepseek-account']) {
      assert.match(managedPatch, new RegExp('id: "?' + row + '"?[\\s\\S]{0,80}disabled: true'), row + ' is disabled')
    }
    assert.equal(read(dir, 'skills', 'acme', 'ref', 'notes.md'), 'notes')

    // Drift: a hand edit inside the block and a deleted skill come back.
    const drifted = read(dir, 'cordis.patch.yml').replace('- bash', '- nothing')
    writeFileSync(join(dir, 'cordis.patch.yml'), drifted)
    rmSync(join(dir, 'skills', 'acme'), { recursive: true })
    assert.equal(applyDesiredState(state, { dshHome: dir, policyPluginPath: policy }).changed, true)
    assert.match(read(dir, 'cordis.patch.yml'), /- bash/)
    assert.ok(existsSync(join(dir, 'skills', 'acme', 'SKILL.md')))
    console.log('✓ apply is idempotent, keeps the person\'s credentials, and corrects drift')

    // A narrower document removes exactly what the old one added.
    const next = { ...base, revision: 2, skills: [{ name: 'acme', files: { 'SKILL.md': 'v2' } }] }
    applyDesiredState(next, { dshHome: dir, policyPluginPath: policy })
    assert.doesNotMatch(read(dir, '.credentials.yaml'), /DSH_ORG_KEY/)
    assert.match(read(dir, '.credentials.yaml'), /MY_OWN_KEY/)
    assert.equal(existsSync(join(dir, 'skills', 'acme', 'ref')), false, 'stale skill files go')
    assert.equal(read(dir, 'skills', 'acme', 'SKILL.md'), 'v2')
    assert.equal(JSON.parse(read(dir, 'profiles', 'web', 'package.json')).dsh.profile.bundles.includes('@deepseek-ai/dsh-experimental-plugin-market-bundle'), false)
    const narrowerPatch = read(dir, 'cordis.patch.yml')
    assert.match(narrowerPatch, /id: ui-settings-account[\s\S]{0,80}disabled: true/, 'account rows stay hidden while managed')
    for (const id of ['ui-settings-models', 'llm-deepseek', 'llm-deepseek-account', 'llm-pi-ai']) {
      assert.ok(managedPatchEntries(next).some(row => row.id === id && row.disabled === true), id + ' stays disabled without assigned models')
    }
    assert.doesNotMatch(narrowerPatch, /apiKeyEnv/, 'assigned route configuration is removed')
    assert.doesNotMatch(narrowerPatch, /plugin-market/)
    assert.match(narrowerPatch, /- web_search/, 'unprovisioned search remains disabled')
    assert.doesNotMatch(narrowerPatch, /- bash/, 'withdrawn tool rules are removed')

    removeManagedConfiguration({ dshHome: dir })
    assert.equal(existsSync(join(dir, 'skills', 'acme')), false)
    assert.equal(existsSync(join(dir, LEDGER_FILE)), false)
    assert.match(read(dir, '.credentials.yaml'), /MY_OWN_KEY/)
    assert.equal(read(dir, 'profiles', 'web', 'cordis.patch.yml'), TEMPLATE, 'the patch layer returns to the user template')
    assert.doesNotMatch(read(dir, 'cordis.patch.yml'), /ui-settings-models|llm-pi-ai|web-search-deepseek/)
    console.log('✓ a narrower document and a wipe remove only what the client wrote')
  }
  {
    const dir = home()
    mkdirSync(join(dir, 'skills', 'acme'), { recursive: true })
    writeFileSync(join(dir, 'skills', 'acme', 'SKILL.md'), 'personal')
    const result = applyDesiredState(state, { dshHome: dir })
    assert.equal(read(dir, 'skills', 'acme', 'SKILL.md'), 'personal', 'a skill the person wrote is never replaced')
    assert.ok(result.problems.some(problem => /acme/.test(problem)))
    assert.ok(result.problems.some(problem => /policy plugin/.test(problem)), 'a missing policy plugin is reported, not silent')
    console.log('✓ a same-named personal skill and a missing policy plugin are reported, not overwritten')
  }
  {
    const userPatch = '# mine\n- id: mcp-manager\n  config:\n    servers:\n      personal:\n        transport: stdio\n        command: npx\n        args: ["-y", "personal-mcp"]\n      shared:\n        transport: stdio\n        command: personal-shared\n'
    const dir = home({ patch: userPatch })
    const mcpState = {
      ...base,
      mcp: [
        { name: 'shared', transport: 'stdio', command: 'enterprise-shared', args: ['--volume', '/a:/a', '--volume', '/b:/b'] },
        { name: 'enterprise', transport: 'streamable-http', url: 'https://mcp.acme.example/mcp' },
      ],
    }
    assert.deepEqual(applyDesiredState(mcpState, { dshHome: dir, policyPluginPath: policy }), { problems: [], changed: true })
    const patch = read(dir, 'profiles', 'web', 'cordis.patch.yml')
    assert.match(patch, /personal:/, 'personal static MCP entries survive the wholesale servers-map replacement')
    assert.match(patch, /enterprise:/, 'enterprise MCP is written')
    assert.match(patch, /command: enterprise-shared/, 'enterprise wins a same-named entry')
    assert.equal((patch.match(/--volume/g) ?? []).length, 2, 'repeated flags survive')
    applyDesiredState({ ...base, revision: 2 }, { dshHome: dir, policyPluginPath: policy })
    const removed = read(dir, 'profiles', 'web', 'cordis.patch.yml')
    assert.doesNotMatch(removed, /enterprise-shared|mcp\.acme\.example/, 'removed enterprise MCP entries leave with the managed block')
    assert.match(removed, /personal:/, 'personal entries remain when enterprise MCP is removed')
    console.log('✓ enterprise MCP entries merge by name with personal static entries and retract cleanly')
  }
  {
    const userPatch = '# mine\n- id: webserver\n  config:\n    port: !!js "Number(3090)"\n'
    const next = patchWithManagedBlock(userPatch, [{ id: 'x', disabled: true }])
    assert.ok(next.startsWith(userPatch), 'user rows, comments and !!js stay byte for byte')
    assert.equal(patchWithManagedBlock(patchWithManagedBlock(next, [{ id: 'y', disabled: true }]), []), userPatch, 'blocks replace and remove cleanly')
    assert.equal(patchWithManagedBlock('[{ id: webserver }]\n', [{ id: 'x' }]), undefined, 'flow lists are not edited')
    const badProfile = home({ patch: '[{ id: webserver }]\n' })
    writeFileSync(join(badProfile, 'cordis.patch.yml'), TEMPLATE)
    const stateNeedingProfile = { ...state, mcp: [{ name: 'corp', transport: 'streamable-http', url: 'https://mcp.acme.example/mcp' }] }
    assert.ok(applyDesiredState(stateNeedingProfile, { dshHome: badProfile, policyPluginPath: policy }).problems.some(problem => /profile patch layer/.test(problem)))
    assert.equal(read(badProfile, 'cordis.patch.yml'), TEMPLATE, 'a malformed profile leaves the home patch untouched')
    const unreadable = home({ credentials: 'version: 1\nrefs: [broken\n' })
    const result = applyDesiredState(state, { dshHome: unreadable, policyPluginPath: policy })
    assert.ok(result.problems.some(problem => /credential file/.test(problem)))
    assert.equal(read(unreadable, '.credentials.yaml'), 'version: 1\nrefs: [broken\n', 'an unparsable credential file is never overwritten')
    console.log('✓ patch and credential files in shapes the client cannot edit are left untouched')
  }
  {
    const dir = home()
    const stateWithMcp = { ...state, mcp: [{ name: 'corp-mcp', transport: 'streamable-http', url: 'https://mcp.acme.example/mcp' }] }
    assert.deepEqual(applyDesiredState(stateWithMcp, { dshHome: dir, policyPluginPath: policy }), { problems: [], changed: true })
    const patchFile = join(dir, 'profiles', 'web', 'cordis.patch.yml')
    const current = read(dir, 'profiles', 'web', 'cordis.patch.yml')
    const userSettings = [
      '- id: ui-theme',
      '  config:',
      '    preference: dark',
      '- id: ui-settings-general',
      '  config:',
      '    welcomeNoticeVersion: 1',
      '',
    ].join('\n')
    assert.ok(current.includes(MANAGED_BLOCK_END))
    writeFileSync(patchFile, current.replace(MANAGED_BLOCK_END, userSettings + MANAGED_BLOCK_END))

    const nextState = { ...stateWithMcp, revision: 2, tools: { deny: ['bash', 'pwsh'] } }
    assert.deepEqual(applyDesiredState(nextState, { dshHome: dir, policyPluginPath: policy }), { problems: [], changed: true })
    const updated = read(dir, 'profiles', 'web', 'cordis.patch.yml')
    const blockStart = updated.indexOf(MANAGED_BLOCK_START)
    assert.ok(blockStart > 0, 'user entries are placed before the managed block')
    const beforeBlock = updated.slice(0, blockStart)
    const insideBlock = updated.slice(blockStart)
    assert.match(beforeBlock, /id:\s*ui-theme[\s\S]*preference:\s*dark/, 'ui-theme survives outside managed block')
    assert.match(beforeBlock, /id:\s*ui-settings-general[\s\S]*welcomeNoticeVersion:\s*1/, 'ui-settings-general survives outside managed block')
    assert.doesNotMatch(insideBlock, /ui-theme|ui-settings-general/, 'user entries are no longer inside managed block')
    assert.match(read(dir, 'cordis.patch.yml'), /- pwsh/, 'new enterprise policy is applied to locked home patch')
    assert.deepEqual(applyDesiredState(nextState, { dshHome: dir, policyPluginPath: policy }), { problems: [], changed: false }, 'idempotent after rescuing user entries')

    const withExtraSetting = updated.replace(
      MANAGED_BLOCK_END,
      '- id: ui-shortcuts\n  config:\n    submit: cmd-enter\n' + MANAGED_BLOCK_END,
    )
    writeFileSync(patchFile, withExtraSetting)
    removeManagedConfiguration({ dshHome: dir })
    const afterRemove = read(dir, 'profiles', 'web', 'cordis.patch.yml')
    assert.doesNotMatch(afterRemove, new RegExp(MANAGED_BLOCK_START + '|' + MANAGED_BLOCK_END))
    assert.doesNotMatch(afterRemove, /ui-settings-account|llm-deepseek|dsh-desktop-pro-policy/)
    assert.match(afterRemove, /id:\s*ui-theme/)
    assert.match(afterRemove, /id:\s*ui-settings-general/)
    assert.match(afterRemove, /id:\s*ui-shortcuts/)
    assert.doesNotMatch(afterRemove, /^\[\]\s*$/m, 'no orphan empty array alongside user entries')
    console.log('✓ user settings appended inside the managed block are rescued outside on reconcile')
  }
  {
    const dir = home({ bundles: ['a', 'dsh-purge'], dependencies: { a: '1.0.0', 'dsh-purge': '1.0.0' } })
    mkdirSync(join(dir, 'profiles', 'web', 'node_modules', 'a'), { recursive: true })
    writeFileSync(join(dir, 'profiles', 'web', 'node_modules', 'a', 'package.json'), JSON.stringify({ version: '1.0.0' }))
    const plan = planPluginSync({ ...base, plugins: { required: [{ name: 'a', spec: 'a@1.0.0' }, { name: 'b', spec: 'b@2.0.0' }], blocked: ['dsh-purge'] } }, dir)
    assert.deepEqual(plan, { install: [{ name: 'b', spec: 'b@2.0.0' }], remove: ['dsh-purge'] })
    const upgrade = planPluginSync({ ...base, plugins: { required: [{ name: 'a', spec: 'a@1.1.0' }] } }, dir)
    assert.deepEqual(upgrade.install, [{ name: 'a', spec: 'a@1.1.0' }], 'a different pinned version is reinstalled')
    // Reconcile emits plugin-manager row even when only fallbackRegistries is set (e.g. air-gapped []).
    const fallbackEntries = managedPatchEntries({ ...base, plugins: { fallbackRegistries: [] } }, policy, dir)
    assert.deepEqual(fallbackEntries.find(e => e && e.id === 'plugin-manager'), { id: 'plugin-manager', config: { fallbackRegistries: [] } })
    // pluginRegistries & runPluginSync pass --registry= and --config.registry= in order.
    const regs = pluginRegistries({ ...base, plugins: { registry: 'https://primary.example/', fallbackRegistries: ['https://fallback.example/', 'https://primary.example/'] } })
    assert.deepEqual(regs, ['https://primary.example/', 'https://fallback.example/'])
    const calls = []
    const problems = await runPluginSync({ install: [{ name: 'pkg', spec: 'pkg@1.0.0' }], remove: ['bad'] }, async (args) => {
      calls.push(args)
      if (args[3] === 'add' && args.includes('--registry=https://primary.example/')) return { ok: false, output: 'ERR_PNPM_FETCH_404 not found' }
      return { ok: true, output: 'ok' }
    }, { registries: regs, chinese: () => true })
    assert.deepEqual(problems, [])
    assert.deepEqual(calls, [
      ['plugin', '--profile', 'web', 'remove', 'bad', '--config.registry=https://primary.example/'],
      ['plugin', '--profile', 'web', 'add', 'pkg@1.0.0', '--registry=https://primary.example/'],
      ['plugin', '--profile', 'web', 'add', 'pkg@1.0.0', '--registry=https://fallback.example/'],
    ])
    const gitFail = await runPluginSync({ install: [{ name: 'g', spec: 'git+https://git.internal/a/b.git#' + 'a'.repeat(40) }], remove: [] }, async () => ({
      ok: false, output: 'fatal: unable to access https://git.internal/a/b.git/: Could not resolve host',
    }), { chinese: () => true })
    assert.match(gitFail[0], /Git 插件仓库|内部 npm 镜像|\.tgz/)
    console.log('✓ plugin sync installs missing or mis-versioned required plugins and removes blocked ones')
  }
  {
    const guard = createGuard({ deny: ['bash'], message: 'no' })
    assert.equal(guard({ name: 'bash' }), 'no')
    assert.equal(guard({ name: 'read' }), undefined)
    assert.equal(createGuard({ deny: ['bash'] })({ name: 'bash' }), DEFAULT_MESSAGE)
    const recorded = []
    const recording = createGuard({ deny: ['bash'] }, tool => recorded.push(tool))
    recording({ name: 'read' })
    recording({ name: 'bash' })
    assert.deepEqual(recorded, ['bash'], 'only refused calls are recorded, by name')
    assert.deepEqual(maskableNames({ deny: ['bash', 'run_code', 'missing'] }, name => name !== 'missing'), ['bash'], 'present tools are masked; the code-mode transport stays guarded only')
    console.log('✓ the policy guard denies exactly the listed tools, records refusals, and masks them from agents')
  }
  {
    const dir = (name) => { const d = join(work, 'managed-' + name); mkdirSync(d); return d }
    assert.equal(loadManagedSource(dir('none')).kind, 'personal')
    const plain = dir('plain')
    writeFileSync(join(plain, 'managed.json'), JSON.stringify(state))
    assert.deepEqual([loadManagedSource(plain).kind, loadManagedSource(plain).signed], ['file', false])

    const org = generateOrganizationKey()
    const signed = dir('signed')
    writeFileSync(join(signed, 'organization-keys.json'), JSON.stringify({ keys: [org.record] }))
    writeFileSync(join(signed, 'managed.json'), JSON.stringify(signDocument(state, org.privateKeyPem)))
    assert.deepEqual([loadManagedSource(signed).kind, loadManagedSource(signed).signed], ['file', true])
    writeFileSync(join(signed, 'managed.json'), JSON.stringify(state))
    assert.equal(loadManagedSource(signed).kind, 'invalid', 'pinned keys require a signature')
    const tampered = signDocument(state, org.privateKeyPem)
    tampered.payload.tools.deny = []
    writeFileSync(join(signed, 'managed.json'), JSON.stringify(tampered))
    assert.match(loadManagedSource(signed).reason, /does not verify/)

    const broken = dir('broken')
    writeFileSync(join(broken, 'managed.json'), '{ not json')
    assert.equal(loadManagedSource(broken).kind, 'invalid', 'a broken file fails closed')

    const validRuntimeDir = dir('valid-runtime')
    writeFileSync(join(validRuntimeDir, 'managed.json'), JSON.stringify({
      ...state,
      agentRuntime: { python: 'bundled', packages: { 'win-x64': { sha256: 'a'.repeat(64), url: 'http://intranet.acme.example/r.zip' } } },
    }))
    assert.equal(loadManagedSource(validRuntimeDir).kind, 'file', 'valid agentRuntime policy loads cleanly')

    for (const [label, badAgentRuntime] of [
      ['invalid-python-mode', { python: 'evil' }],
      ['invalid-sha256', { python: 'bundled', packages: { 'win-x64': { sha256: 'not-hex' } } }],
      ['invalid-url-scheme', { python: 'bundled', packages: { 'mac-arm64': { sha256: 'b'.repeat(64), url: 'ftp://intranet.acme.example/r.zip' } } }],
    ]) {
      const badRuntimeDir = dir('bad-runtime-' + label)
      writeFileSync(join(badRuntimeDir, 'managed.json'), JSON.stringify({ ...state, agentRuntime: badAgentRuntime }))
      assert.equal(loadManagedSource(badRuntimeDir).kind, 'invalid', `invalid agentRuntime (${label}) must fail closed`)
    }
    const server = dir('server')
    writeFileSync(join(server, 'enrollment.json'), JSON.stringify({ schema: 'dsh-desktop-pro/enrollment', version: 1, server: 'https://dsh.acme.example', organization: { id: 'acme', name: 'Acme' }, keys: [org.record] }))
    writeFileSync(join(server, 'managed.json'), JSON.stringify(state))
    assert.equal(loadManagedSource(server).kind, 'server', 'an enrollment wins over a managed file')
    console.log('✓ managed sources: personal, file, signed file, server, and fail-closed invalid files')
  }
  {
    // FIX-018: managed gateway providers carry explicit timeouts so a paused server errors promptly instead of hanging.
    const entries = managedPatchEntries(state, policy, '/tmp/dsh-home')
    const piAi = entries.find(entry => entry && typeof entry === 'object' && entry.id === 'llm-pi-ai')
    const gw = piAi?.config?.providers?.gw
    assert.ok(gw, 'managedPatchEntries includes llm-pi-ai gateway provider')
    assert.ok(typeof gw.timeoutMs === 'number' && gw.timeoutMs > 0 && gw.timeoutMs <= 30_000, 'provider sets bounded timeoutMs: ' + String(gw.timeoutMs))
    assert.ok(typeof gw.streamIdleTimeoutMs === 'number' && gw.streamIdleTimeoutMs > 0 && gw.streamIdleTimeoutMs <= 30_000, 'provider sets bounded streamIdleTimeoutMs: ' + String(gw.streamIdleTimeoutMs))
    assert.equal(gw.retryPolicy?.mode, 'normal')
    assert.ok(typeof gw.retryPolicy?.maxRetries === 'number' && gw.retryPolicy.maxRetries <= 1, 'provider bounds retries so worst-case failure stays under 60s')
    console.log('✓ managed llm-pi-ai provider carries bounded timeoutMs, streamIdleTimeoutMs, and retryPolicy (FIX-018)')
  }
  {
    // FIX-019: after going offline, the client retries quickly with short backoff and clears offline state automatically on recovery.
    const org = generateOrganizationKey()
    let serverHealthy = true
    const signed = signDocument(state, org.privateKeyPem)
    const mockServer = createServer((req, res) => {
      const path = new URL(req.url ?? '/', 'http://127.0.0.1').pathname
      if (path === '/v1/auth/token') {
        res.writeHead(200, { 'content-type': 'application/json' })
        res.end(JSON.stringify({ access_token: 'at1', token_type: 'Bearer', expires_in: 3600, refresh_token: 'rt2', user: { id: 'u1', email: 'u@example.com', name: 'U' } }))
        return
      }
      if (!serverHealthy) {
        res.writeHead(503, { 'content-type': 'application/json' })
        res.end(JSON.stringify({ error: 'service_unavailable' }))
        return
      }
      if (path === '/v1/desired-state') {
        res.writeHead(200, { 'content-type': 'application/json' })
        res.end(JSON.stringify(signed))
        return
      }
      if (path === '/v1/watch') {
        setTimeout(() => {
          if (!res.writableEnded) {
            res.writeHead(200, { 'content-type': 'application/json' })
            res.end(JSON.stringify({ revision: 1, changed: false }))
          }
        }, 80)
        return
      }
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end('{}')
    })
    await new Promise((resolve, reject) => {
      mockServer.once('error', reject)
      mockServer.listen(0, '127.0.0.1', resolve)
    })
    const addr = mockServer.address()
    const base = 'http://127.0.0.1:' + String(typeof addr === 'object' && addr !== null ? addr.port : 0)
    const clientHome = join(work, 'offline-recovery-client')
    const entRoot = join(clientHome, 'enterprise')
    const emptyManaged = join(work, 'offline-recovery-managed')
    mkdirSync(entRoot, { recursive: true })
    mkdirSync(emptyManaged, { recursive: true })
    const kp = generateKeyPairSync('ed25519')
    writeFileSync(join(emptyManaged, 'enrollment.json'), JSON.stringify({ schema: 'dsh-desktop-pro/enrollment', version: 1, server: base, organization: { id: 'acme', name: 'Acme' }, keys: [org.record] }))
    writeFileSync(join(entRoot, 'session.json'), JSON.stringify({ server: base, user: { id: 'u1', email: 'u@example.com', name: 'U' }, sealed: PLAIN_CODEC.seal('rt1') }))
    writeFileSync(join(entRoot, 'device.json'), JSON.stringify({
      server: base, deviceId: 'dev_1',
      publicKey: kp.publicKey.export({ type: 'spki', format: 'der' }).toString('base64'),
      privateKey: PLAIN_CODEC.seal(kp.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString()),
    }))
    const ctrl = createEnterpriseController({
      clientHome, managedDir: emptyManaged, clientVersion: '1.0.0', chinese: () => true,
      policyPluginPath: () => policy, secrets: () => PLAIN_CODEC, openBrowser: async () => {},
      runPluginCommand: async () => ({ ok: true }), dshVersion: () => undefined, log: () => {},
      pollIntervalMs: 60_000, offlineRetryBaseMs: 40, offlineRetryMaxMs: 120,
    })
    try {
      assert.deepEqual(await ctrl.prepare(false), { kind: 'ready' })
      ctrl.startPolling(() => {})
      serverHealthy = false
      await ctrl.checkNow()
      assert.equal(ctrl.status().offline, true, 'client marks itself offline when server fails')
      serverHealthy = true
      const deadline = Date.now() + 2_000
      while (Date.now() < deadline && ctrl.status().offline === true) {
        await new Promise(resolve => setTimeout(resolve, 30))
      }
      assert.equal(ctrl.status().offline, false, 'client recovers to online automatically without waiting for 5m poll or manual sync')
      console.log('✓ client recovers from offline state via short backoff without manual sync (FIX-019)')
    } finally {
      ctrl.stop()
      mockServer.closeAllConnections()
      await new Promise(resolve => mockServer.close(resolve))
    }
  }
  {
    // FIX-021: status().policy exposes cached models & deniedTools, and formatDeniedTools maps tool IDs to readable Chinese/English labels.
    const managedDir = join(work, 'policy-summary-managed')
    const clientHome = join(work, 'policy-summary-client')
    mkdirSync(managedDir, { recursive: true })
    const policyState = {
      ...base,
      models: {
        providers: { gw: { api: 'openai-completions', baseURL: 'https://gw.acme.example/v1', models: [{ id: 'ds-chat', name: 'DeepSeek Chat' }, { id: 'ds-r1' }] } },
        default: { provider: 'gw', model: 'ds-chat' },
      },
      tools: { deny: ['bash', 'terminal_open', 'terminal_close', 'web_fetch'] },
    }
    writeFileSync(join(managedDir, 'managed.json'), JSON.stringify(policyState))
    const ctrl = createEnterpriseController({
      clientHome, managedDir, clientVersion: '1.0.0', chinese: () => true,
      policyPluginPath: () => policy, secrets: () => ({ encrypted: false, seal: x => x, open: x => x }),
      openBrowser: async () => {}, runPluginCommand: async () => ({ ok: true }), dshVersion: () => undefined, log: () => {},
    })
    assert.deepEqual(await ctrl.prepare(false), { kind: 'ready' })
    const st = ctrl.status()
    assert.ok(st.policy, 'enterprise status().policy exposes policy summary (FIX-021)')
    assert.deepEqual(st.policy, {
      models: ['DeepSeek Chat', 'ds-r1'],
      defaultModel: 'DeepSeek Chat',
      deniedTools: ['bash', 'terminal_open', 'terminal_close', 'web_fetch'],
    })
    const { formatDeniedTools } = await import('../src/main/enterprise/tool-labels.ts')
    assert.equal(formatDeniedTools(st.policy.deniedTools, true), '运行 Bash 命令、终端会话、打开网页')
    assert.equal(formatDeniedTools(st.policy.deniedTools, false), 'Run Bash command, Terminal sessions, Fetch web pages')
    ctrl.stop()
    console.log('✓ organisation policy summary exposes models, defaultModel, and Chinese/English denied tool labels (FIX-021)')
  }
  {
    // Diagnostics token redaction + plugin sync failure backoff on unchanged revision.
    const org = generateOrganizationKey()
    const syncState = {
      ...base,
      revision: 7,
      plugins: {
        indexes: ['https://dsh.acme.example/v1/market/usr1.bucket.sig/index.json'],
        registry: 'https://dsh.acme.example/v1/market/usr1.bucket.sig/registry/',
        fallbackRegistries: ['https://fallback.acme.example/'],
        required: [{ name: 'missing-plugin', spec: 'missing-plugin@1.0.0' }],
      },
    }
    let desiredCalls = 0
    const mockServer = createServer((req, res) => {
      const path = new URL(req.url ?? '/', 'http://127.0.0.1').pathname
      if (path === '/v1/auth/token') {
        res.writeHead(200, { 'content-type': 'application/json' })
        res.end(JSON.stringify({ access_token: 'at1', token_type: 'Bearer', expires_in: 3600, refresh_token: 'rt2', user: { id: 'u1', email: 'u@example.com', name: 'U' } }))
        return
      }
      if (path === '/v1/desired-state') {
        desiredCalls += 1
        const issuedAt = new Date(1_800_000_000_000 + desiredCalls * 1000).toISOString().replace(/\.\d{3}Z$/, 'Z')
        res.writeHead(200, { 'content-type': 'application/json' })
        res.end(JSON.stringify(signDocument({ ...syncState, issuedAt }, org.privateKeyPem)))
        return
      }
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end('{}')
    })
    await new Promise(resolve => mockServer.listen(0, '127.0.0.1', resolve))
    const addr = mockServer.address()
    const baseUrl = 'http://127.0.0.1:' + String(addr.port)
    const clientHome = join(work, 'backoff-client')
    const entRoot = join(clientHome, 'enterprise')
    const emptyManaged = join(work, 'backoff-managed')
    mkdirSync(entRoot, { recursive: true })
    mkdirSync(emptyManaged, { recursive: true })
    mkdirSync(join(entRoot, 'dsh', 'profiles', 'web'), { recursive: true })
    writeFileSync(join(entRoot, 'dsh', 'profiles', 'web', 'package.json'), JSON.stringify({ name: 'dsh-profile-web', dependencies: {}, dsh: { profile: { bundles: [] } } }))
    writeFileSync(join(entRoot, 'dsh', 'profiles', 'web', 'cordis.patch.yml'), TEMPLATE)
    const kp = generateKeyPairSync('ed25519')
    writeFileSync(join(emptyManaged, 'enrollment.json'), JSON.stringify({ schema: 'dsh-desktop-pro/enrollment', version: 1, server: baseUrl, organization: { id: 'acme', name: 'Acme' }, keys: [org.record] }))
    writeFileSync(join(entRoot, 'session.json'), JSON.stringify({ server: baseUrl, user: { id: 'u1', email: 'u@example.com', name: 'U' }, sealed: PLAIN_CODEC.seal('rt1') }))
    writeFileSync(join(entRoot, 'device.json'), JSON.stringify({
      server: baseUrl, deviceId: 'dev_1',
      publicKey: kp.publicKey.export({ type: 'spki', format: 'der' }).toString('base64'),
      privateKey: PLAIN_CODEC.seal(kp.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString()),
    }))
    let pluginRuns = 0
    const ctrl = createEnterpriseController({
      clientHome, managedDir: emptyManaged, clientVersion: '1.0.0', chinese: () => true,
      policyPluginPath: () => policy, secrets: () => PLAIN_CODEC, openBrowser: async () => {},
      runPluginCommand: async () => {
        pluginRuns += 1
        return { ok: false, output: 'ERR_PNPM_FETCH_404 GET https://dsh.acme.example/v1/market/usr1.bucket.sig/registry/missing-plugin' }
      },
      dshVersion: () => undefined, log: () => {}, pollIntervalMs: 40, pluginRetryBaseMs: 5_000,
    })
    try {
      await ctrl.prepare(false)
      const diag = ctrl.diagnostics()
      assert.deepEqual(diag.document.pluginIndexes, ['https://dsh.acme.example/v1/market/<redacted>/index.json'])
      assert.equal(diag.document.pluginRegistry, 'https://dsh.acme.example/v1/market/<redacted>/registry/')
      assert.deepEqual(diag.document.pluginFallbackRegistries, ['https://fallback.acme.example/'])
      ctrl.startPolling(() => {})
      await ctrl.checkNow()
      assert.equal(pluginRuns, 2, 'first applyLive tries primary then fallback')
      const afterDiag = ctrl.diagnostics()
      assert.doesNotMatch(afterDiag.problems.join('\n'), /usr1\.bucket\.sig/, 'diagnostics problems redact rotating market tokens')
      assert.match(afterDiag.problems.join('\n'), /\/v1\/market\/<redacted>\//)
      const callsBefore = desiredCalls
      await new Promise(resolve => setTimeout(resolve, 160))
      assert.ok(desiredCalls > callsBefore, 'automatic poll ticks ran with fresh issuedAt')
      assert.equal(pluginRuns, 2, 'automatic polls skip plugin sync during backoff window even when issuedAt changes')
      await ctrl.checkNow()
      assert.equal(pluginRuns, 4, 'explicit checkNow resets backoff and retries immediately')
      console.log('✓ diagnostics redact rotating market tokens and plugin-sync backoff holds across fresh issuedAt polls')
    } finally {
      ctrl.stop()
      mockServer.closeAllConnections()
      await new Promise(resolve => mockServer.close(resolve))
    }
  }
  {
    // I9: after revision 5 is cached and applied, a still-signed revision 3 must
    // not overwrite disk. HTTP self-join would otherwise replay an old document.
    const org = generateOrganizationKey()
    let served = {
      ...base,
      revision: 5,
      skills: [{ name: 'policy', files: { 'SKILL.md': 'revision-five' } }],
      tools: { deny: ['bash'] },
    }
    const logs = []
    const mockServer = createServer((req, res) => {
      const path = new URL(req.url ?? '/', 'http://127.0.0.1').pathname
      if (path === '/v1/auth/token') {
        res.writeHead(200, { 'content-type': 'application/json' })
        res.end(JSON.stringify({ access_token: 'at1', token_type: 'Bearer', expires_in: 3600, refresh_token: 'rt2', user: { id: 'u1', email: 'u@example.com', name: 'U' } }))
        return
      }
      if (path === '/v1/desired-state') {
        res.writeHead(200, { 'content-type': 'application/json' })
        res.end(JSON.stringify(signDocument(served, org.privateKeyPem)))
        return
      }
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end('{}')
    })
    await new Promise(resolve => mockServer.listen(0, '127.0.0.1', resolve))
    const addr = mockServer.address()
    const baseUrl = 'http://127.0.0.1:' + String(addr.port)
    const clientHome = join(work, 'revision-replay-client')
    const entRoot = join(clientHome, 'enterprise')
    const emptyManaged = join(work, 'revision-replay-managed')
    mkdirSync(entRoot, { recursive: true })
    mkdirSync(emptyManaged, { recursive: true })
    mkdirSync(join(entRoot, 'dsh', 'profiles', 'web'), { recursive: true })
    writeFileSync(join(entRoot, 'dsh', 'profiles', 'web', 'package.json'), JSON.stringify({ name: 'dsh-profile-web', dependencies: {}, dsh: { profile: { bundles: [] } } }))
    writeFileSync(join(entRoot, 'dsh', 'profiles', 'web', 'cordis.patch.yml'), TEMPLATE)
    const kp = generateKeyPairSync('ed25519')
    writeFileSync(join(emptyManaged, 'enrollment.json'), JSON.stringify({ schema: 'dsh-desktop-pro/enrollment', version: 1, server: baseUrl, organization: { id: 'acme', name: 'Acme' }, keys: [org.record] }))
    writeFileSync(join(entRoot, 'session.json'), JSON.stringify({ server: baseUrl, user: { id: 'u1', email: 'u@example.com', name: 'U' }, sealed: PLAIN_CODEC.seal('rt1') }))
    writeFileSync(join(entRoot, 'device.json'), JSON.stringify({
      server: baseUrl, deviceId: 'dev_1',
      publicKey: kp.publicKey.export({ type: 'spki', format: 'der' }).toString('base64'),
      privateKey: PLAIN_CODEC.seal(kp.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString()),
    }))
    const ctrl = createEnterpriseController({
      clientHome, managedDir: emptyManaged, clientVersion: '1.0.0', chinese: () => true,
      policyPluginPath: () => policy, secrets: () => PLAIN_CODEC, openBrowser: async () => {},
      runPluginCommand: async () => ({ ok: true, output: '' }),
      dshVersion: () => undefined, log: (line) => { logs.push(line) }, pollIntervalMs: 60_000,
    })
    try {
      assert.deepEqual(await ctrl.prepare(false), { kind: 'ready' })
      ctrl.startPolling(() => {})
      assert.equal(await ctrl.checkNow(), 'applied')
      assert.equal(ctrl.status().revision, 5)
      assert.equal(read(join(entRoot, 'dsh'), 'skills', 'policy', 'SKILL.md'), 'revision-five')
      served = {
        ...base,
        revision: 3,
        skills: [{ name: 'policy', files: { 'SKILL.md': 'revision-three' } }],
        tools: { deny: ['pwsh'] },
      }
      assert.equal(await ctrl.checkNow(), 'unchanged')
      assert.equal(ctrl.status().revision, 5, 'cache keeps the newer revision')
      assert.equal(JSON.parse(readFileSync(join(entRoot, 'state.json'), 'utf8')).state.revision, 5)
      assert.equal(read(join(entRoot, 'dsh'), 'skills', 'policy', 'SKILL.md'), 'revision-five', 'disk is not rolled back to the older document')
      const patches = read(join(entRoot, 'dsh'), 'profiles', 'web', 'cordis.patch.yml') + '\n' + (existsSync(join(entRoot, 'dsh', 'cordis.patch.yml')) ? read(join(entRoot, 'dsh'), 'cordis.patch.yml') : '')
      assert.doesNotMatch(patches, /- pwsh/)
      assert.match(patches, /- bash/)
      assert.ok(logs.some(line => line.includes('ignored revision 3 older than 5')), 'the older document is logged as ignored')
      served = {
        ...base,
        revision: 6,
        skills: [{ name: 'policy', files: { 'SKILL.md': 'revision-six' } }],
        tools: { deny: ['bash'] },
      }
      assert.equal(await ctrl.checkNow(), 'applied')
      assert.equal(ctrl.status().revision, 6)
      assert.equal(read(join(entRoot, 'dsh'), 'skills', 'policy', 'SKILL.md'), 'revision-six')
      console.log('✓ poll ignores a still-signed older revision and keeps the newer document on disk')
    } finally {
      ctrl.stop()
      mockServer.closeAllConnections()
      await new Promise(resolve => mockServer.close(resolve))
    }
  }
  {
    // Aligned model capabilities (maxTokens, input, reasoningEfforts) reconcile into cordis.patch.yml
    // and pass @deepseek-ai/dsh-llm-pi-ai runtime validation; org rename updates controller status.
    const dir = home()
    const capState = {
      ...base,
      revision: 3,
      allowPersonal: true,
      organization: { id: 'acme', name: 'Acme Renamed' },
      models: {
        providers: {
          gw: {
            api: 'openai-completions',
            baseURL: 'https://gw.acme.example/v1',
            credential: 'DSH_ORG_KEY',
            models: [
              {
                id: 'deepseek-flash',
                name: 'DeepSeek Flash',
                contextWindow: 1_000_000,
                maxTokens: 128_000,
                input: ['text', 'image'],
                reasoningEfforts: { off: null, low: 'low', medium: 'medium', high: 'high' },
              },
              {
                id: 'deepseek-no-reasoning',
                name: 'DeepSeek Plain',
                contextWindow: 64_000,
                input: ['text'],
                reasoningEfforts: false,
              },
            ],
          },
        },
        default: { provider: 'gw', model: 'deepseek-flash' },
      },
      credentials: { DSH_ORG_KEY: 'sk-cap' },
    }
    assert.deepEqual(applyDesiredState(capState, { dshHome: dir, policyPluginPath: policy }), { problems: [], changed: true })
    const homePatch = parseYaml(read(dir, 'cordis.patch.yml'))
    const piAiRow = homePatch.find(row => row?.id === 'llm-pi-ai')
    assert.ok(piAiRow && piAiRow.disabled === false)
    const modelRow = piAiRow.config.providers.gw.models[0]
    assert.deepEqual(modelRow.input, ['text', 'image'])
    assert.equal(modelRow.maxTokens, 128_000)
    assert.deepEqual(modelRow.reasoningEfforts, { off: null, low: 'low', medium: 'medium', high: 'high' })
    const noReasoningRow = piAiRow.config.providers.gw.models[1]
    assert.equal(noReasoningRow.reasoningEfforts, false)

    const piAiPkgDir = readdirSync('node_modules/.pnpm').find(d => d.startsWith('@deepseek-ai+dsh-llm-pi-ai@'))
    assert.ok(piAiPkgDir, 'dsh-llm-pi-ai package present in workspace')
    const { Config: PiAiConfig, apply: applyPiAi } = await import(
      pathToFileURL(join(process.cwd(), 'node_modules/.pnpm', piAiPkgDir, 'node_modules/@deepseek-ai/dsh-llm-pi-ai/lib/index.js')).href,
    )
    let adapter
    const fakeCtx = {
      fiber: {},
      llm: {
        registerAdapter(_providers, a) { adapter = a; return () => {} },
        registerConfigurableProviders() { return { update() {}, dispose() {} } },
        registerModelDiscovery() { return () => {} },
      },
      credentials: { get: () => undefined, has: () => false },
      logger: () => ({ debug() {}, info() {}, warn() {}, error() {} }),
      on() {},
      effect(fn) { fn() },
      inject() {},
    }
    applyPiAi(fakeCtx, PiAiConfig(piAiRow.config))
    assert.ok(adapter, 'dsh-llm-pi-ai registers PiAiAdapter')
    const info = await adapter.resolveModel('gw', 'deepseek-flash')
    assert.deepEqual(info.inputModalities, ['text', 'image'], 'dsh-llm-pi-ai materializes image input modality')
    assert.equal(info.context?.contextWindow, 1_000_000, 'dsh-llm-pi-ai materializes contextWindow')
    assert.equal(info.defaultMaxTokens, 128_000, 'dsh-llm-pi-ai materializes maxTokens')
    assert.deepEqual(
      info.reasoning?.efforts?.map(e => e.id),
      ['off', 'low', 'medium', 'high'],
      'dsh-llm-pi-ai materializes reasoning efforts',
    )
    const plainInfo = await adapter.resolveModel('gw', 'deepseek-no-reasoning')
    assert.equal(plainInfo.reasoning, undefined, 'dsh-llm-pi-ai disables reasoning when reasoningEfforts is false')

    const renameClient = join(work, 'rename-client')
    const renameEnt = join(renameClient, 'enterprise')
    const renameManaged = join(work, 'rename-managed')
    mkdirSync(renameEnt, { recursive: true })
    mkdirSync(renameManaged, { recursive: true })
    writeFileSync(join(renameManaged, 'enrollment.json'), JSON.stringify({ schema: 'dsh-desktop-pro/enrollment', version: 1, server: 'https://dsh.acme.example', organization: { id: 'acme', name: 'Old Org' }, keys: [generateOrganizationKey().record] }))
    writeFileSync(join(renameEnt, 'state.json'), JSON.stringify({ receivedAt: Date.now(), source: 'server', state: capState }))
    const renameCtrl = createEnterpriseController({
      clientHome: renameClient, managedDir: renameManaged, clientVersion: '1.0.0', chinese: () => true,
      policyPluginPath: () => policy, secrets: () => PLAIN_CODEC, openBrowser: async () => {},
      runPluginCommand: async () => ({ ok: true, output: '' }), dshVersion: () => undefined, log: () => {},
    })
    assert.equal(renameCtrl.status().organization, 'Acme Renamed', 'status() reads latest organization name from cached DesiredState')
    assert.equal(renameCtrl.personalOption(), 'Acme Renamed', 'personalOption() reads latest organization name from cached DesiredState')
    renameCtrl.stop()
    console.log('✓ aligned model capabilities reconcile into dsh-llm-pi-ai and org rename syncs in status()')
  }
  {
    // Managed required-plugin lifecycle: adopt, heal broken Git packages, uninstall when withdrawn,
    // prune orphan bundle entries without pnpm remove, isolate per-plugin removal failures, and wipe cleanly.
    const commit = 'a'.repeat(40)
    const gitSpec = 'git+https://github.com/example/dsh-identity-proxy.git#' + commit
    const dir = home({
      bundles: ['dsh-identity-proxy', 'orphan-only'],
      dependencies: { 'dsh-identity-proxy': 'github:example/dsh-identity-proxy#' + commit },
    })
    // Missing node_modules/dsh-identity-proxy must NOT be treated as satisfied for Git specs.
    const brokenGitPlan = planPluginSync({
      ...base,
      plugins: { required: [{ name: 'dsh-identity-proxy', spec: gitSpec }] },
    }, dir)
    assert.deepEqual(brokenGitPlan.install, [{ name: 'dsh-identity-proxy', spec: gitSpec }], 'Git plugin missing node_modules is scheduled for reinstall')

    // Once installed on disk, syncManagedPlugins adopts it into the ledger.
    mkdirSync(join(dir, 'profiles', 'web', 'node_modules', 'dsh-identity-proxy'), { recursive: true })
    writeFileSync(join(dir, 'profiles', 'web', 'node_modules', 'dsh-identity-proxy', 'package.json'), JSON.stringify({ version: '1.0.0' }))
    const syncCalls = []
    assert.deepEqual(await syncManagedPlugins(
      { ...base, plugins: { required: [{ name: 'dsh-identity-proxy', spec: gitSpec }, { name: 'second-req', spec: 'second-req@1.0.0' }] } },
      dir,
      async (args) => {
        syncCalls.push(args)
        if (args[3] === 'add' && args[4] === 'second-req@1.0.0') {
          const pkg = JSON.parse(read(dir, 'profiles', 'web', 'package.json'))
          pkg.dependencies['second-req'] = '1.0.0'
          pkg.dsh.profile.bundles.push('second-req')
          writeFileSync(join(dir, 'profiles', 'web', 'package.json'), JSON.stringify(pkg, null, 2))
          mkdirSync(join(dir, 'profiles', 'web', 'node_modules', 'second-req'), { recursive: true })
          writeFileSync(join(dir, 'profiles', 'web', 'node_modules', 'second-req', 'package.json'), JSON.stringify({ version: '1.0.0' }))
        }
        return { ok: true, output: 'ok' }
      },
    ), [])
    assert.deepEqual(JSON.parse(read(dir, LEDGER_FILE)).requiredPlugins.sort(), ['dsh-identity-proxy', 'second-req'])

    // Withdrawing both plugins removes each independently; one failure does not block the other.
    const removeCalls = []
    const partialProblems = await syncManagedPlugins(
      { ...base, revision: 2, plugins: { required: [], blocked: ['orphan-only'] } },
      dir,
      async (args) => {
        removeCalls.push(args)
        if (args[4] === 'second-req') return { ok: false, output: 'EBUSY locked' }
        const pkg = JSON.parse(read(dir, 'profiles', 'web', 'package.json'))
        Reflect.deleteProperty(pkg.dependencies, args[4])
        pkg.dsh.profile.bundles = pkg.dsh.profile.bundles.filter(b => b !== args[4])
        writeFileSync(join(dir, 'profiles', 'web', 'package.json'), JSON.stringify(pkg, null, 2))
        return { ok: true, output: 'ok' }
      },
    )
    assert.equal(partialProblems.length, 1, 'failed removal reports one problem')
    assert.ok(!removeCalls.some(args => args.includes('orphan-only')), 'orphan bundle without dependency is pruned directly without pnpm remove')
    const afterPartialPkg = JSON.parse(read(dir, 'profiles', 'web', 'package.json'))
    assert.equal(afterPartialPkg.dsh.profile.bundles.includes('orphan-only'), false, 'orphan bundle removed from manifest')
    assert.equal(afterPartialPkg.dsh.profile.bundles.includes('dsh-identity-proxy'), false, 'withdrawn required plugin removed')
    assert.deepEqual(JSON.parse(read(dir, LEDGER_FILE)).requiredPlugins, ['second-req'], 'failed withdrawal stays in ledger for retry')

    // Wipe removes remaining tracked required plugins and cleans the ledger, passing explicit dshHome target.
    const wipeTargets = []
    assert.deepEqual(await removeManagedPlugins(dir, async (args, target) => {
      wipeTargets.push(target?.dshHome)
      const pkg = JSON.parse(read(dir, 'profiles', 'web', 'package.json'))
      Reflect.deleteProperty(pkg.dependencies, args[4])
      pkg.dsh.profile.bundles = pkg.dsh.profile.bundles.filter(b => b !== args[4])
      writeFileSync(join(dir, 'profiles', 'web', 'package.json'), JSON.stringify(pkg, null, 2))
      return { ok: true, output: 'ok' }
    }), [])
    assert.deepEqual(wipeTargets, [dir], 'plugin command runner receives explicit enterprise dshHome target')
    assert.equal(existsSync(join(dir, LEDGER_FILE)), false, 'ledger removed once all managed entries clear')

    // If a remove command exits 0 without actually removing the dependency from package.json,
    // pruneOrphanBundle returns false without throwing and keeps the plugin in the ledger for retry.
    const stuckDir = home({ bundles: ['stuck-pkg'], dependencies: { 'stuck-pkg': '1.0.0' } })
    mkdirSync(join(stuckDir, 'profiles', 'web', 'node_modules', 'stuck-pkg'), { recursive: true })
    writeFileSync(join(stuckDir, 'profiles', 'web', 'node_modules', 'stuck-pkg', 'package.json'), JSON.stringify({ version: '1.0.0' }))
    assert.deepEqual(await syncManagedPlugins({ ...base, plugins: { required: [{ name: 'stuck-pkg', spec: 'stuck-pkg@1.0.0' }] } }, stuckDir, async () => ({ ok: true, output: '' })), [])
    const stuckProblems = await syncManagedPlugins({ ...base, revision: 2, plugins: { required: [] } }, stuckDir, async () => ({ ok: true, output: '' }))
    assert.equal(stuckProblems.length, 1, 'uncleaned manifest after ok remove reports a problem instead of silently clearing ledger')
    assert.deepEqual(JSON.parse(read(stuckDir, LEDGER_FILE)).requiredPlugins, ['stuck-pkg'])

    // Unreadable/corrupted package.json must preserve the requiredPlugins ledger (never wipe it silently).
    writeFileSync(join(stuckDir, 'profiles', 'web', 'package.json'), '{broken')
    const corruptSyncProblems = await syncManagedPlugins({ ...base, revision: 3, plugins: { required: [] } }, stuckDir, async () => ({ ok: true, output: '' }))
    assert.equal(corruptSyncProblems.length, 1, 'corrupted manifest reports a sync problem')
    assert.deepEqual(JSON.parse(read(stuckDir, LEDGER_FILE)).requiredPlugins, ['stuck-pkg'], 'sync preserves ledger when manifest is unreadable')
    const corruptWipeProblems = await removeManagedPlugins(stuckDir, async () => ({ ok: true, output: '' }))
    assert.equal(corruptWipeProblems.length, 1, 'corrupted manifest reports a wipe problem')
    assert.deepEqual(JSON.parse(read(stuckDir, LEDGER_FILE)).requiredPlugins, ['stuck-pkg'], 'wipe preserves ledger when manifest is unreadable')
    console.log('✓ required-plugin ledger handles Git self-heal, withdrawal uninstall, orphan bundle prune, retry isolation, manifest errors, and wipe')
  }
  {
    // Personal MCP added via official UI (inside managed block's mcp-manager row) survives sync and retraction;
    // deleting an originally-outside personal MCP inside the managed block does not resurrect it;
    // installManagedMcpGuard cleanly updates/disposes through a Cordis-style traceable Proxy.
    const dir = home()
    const withCorpMcp = {
      ...base,
      mcp: [{ name: 'corp-docs', transport: 'streamable-http', url: 'https://mcp.acme.example/docs' }],
    }
    applyDesiredState(withCorpMcp, { dshHome: dir, policyPluginPath: policy })
    const homePatch = parseYaml(read(dir, 'cordis.patch.yml'))
    const policyRow = homePatch.find(row => Array.isArray(row?.insert))?.insert?.[0]
    assert.deepEqual(policyRow?.config?.managedMcps, ['corp-docs'], 'policy plugin receives managedMcps in locked home patch')

    // Simulate ConfigEditor.edit() adding a personal MCP into the managed block's mcp-manager row.
    const patchPath = join(dir, 'profiles', 'web', 'cordis.patch.yml')
    const beforeEdit = read(dir, 'profiles', 'web', 'cordis.patch.yml')
    const edited = beforeEdit.replace(
      '        enabled: true\n',
      '        enabled: true\n      my-personal:\n        transport: stdio\n        command: npx\n        args:\n          - my-mcp\n',
    )
    assert.notEqual(edited, beforeEdit, 'test fixture inserted personal MCP into managed block')
    writeFileSync(patchPath, edited)

    // Subsequent sync keeps personal MCP alongside corp-docs.
    applyDesiredState({ ...withCorpMcp, revision: 2 }, { dshHome: dir, policyPluginPath: policy })
    assert.match(read(dir, 'profiles', 'web', 'cordis.patch.yml'), /my-personal:/, 'personal MCP added inside managed block survives enterprise sync')

    // Removing all enterprise MCPs rescues the personal MCP outside the managed block and drops corp-docs.
    applyDesiredState({ ...base, revision: 3 }, { dshHome: dir, policyPluginPath: policy })
    const afterRetract = read(dir, 'profiles', 'web', 'cordis.patch.yml')
    assert.doesNotMatch(afterRetract, /corp-docs/, 'retracted enterprise MCP is removed')
    assert.doesNotMatch(afterRetract, new RegExp(MANAGED_BLOCK_START), 'managed block is removed when no profile entries remain')
    assert.match(afterRetract, /my-personal:/, 'personal MCP is rescued outside the managed block')

    // Re-adding enterprise MCP, then deleting the originally-outside personal MCP via official UI (inside managed block),
    // must NOT resurrect it on next sync or after enterprise MCP retraction.
    applyDesiredState({ ...withCorpMcp, revision: 4 }, { dshHome: dir, policyPluginPath: policy })
    assert.match(read(dir, 'profiles', 'web', 'cordis.patch.yml'), /my-personal:/)
    const rawWithBoth = read(dir, 'profiles', 'web', 'cordis.patch.yml')
    const splitAt = rawWithBoth.indexOf(MANAGED_BLOCK_START)
    assert.ok(splitAt > 0)
    const managedTail = rawWithBoth.slice(splitAt).replace(
      /      my-personal:\n[\s\S]*?(?=      corp-docs:)/,
      '',
    )
    assert.notEqual(managedTail, rawWithBoth.slice(splitAt))
    writeFileSync(patchPath, rawWithBoth.slice(0, splitAt) + managedTail)
    applyDesiredState({ ...withCorpMcp, revision: 5 }, { dshHome: dir, policyPluginPath: policy })
    const afterDeleteBlock = read(dir, 'profiles', 'web', 'cordis.patch.yml').split(MANAGED_BLOCK_START)[1] ?? ''
    assert.doesNotMatch(afterDeleteBlock, /my-personal:/, 'deleted personal MCP does not resurrect in managed block')
    applyDesiredState({ ...base, revision: 6 }, { dshHome: dir, policyPluginPath: policy })
    const finalPatchRows = parseYaml(read(dir, 'profiles', 'web', 'cordis.patch.yml'))
    const lastMcpRow = finalPatchRows.filter(row => row?.id === 'mcp-manager').at(-1)
    assert.deepEqual(lastMcpRow?.config?.servers, {}, 'deleted personal MCP stays deleted after enterprise MCP retraction')

    // Re-adding an enterprise MCP later must respect Cordis override semantics (latest outside row is `{}`),
    // so the earlier deleted `my-personal` never resurrects; managed row also sets `disabled: false`.
    applyDesiredState({ ...withCorpMcp, revision: 7 }, { dshHome: dir, policyPluginPath: policy })
    const readdedBlock = read(dir, 'profiles', 'web', 'cordis.patch.yml').split(MANAGED_BLOCK_START)[1] ?? ''
    assert.doesNotMatch(readdedBlock, /my-personal:/, 'deleted personal MCP never resurrects when enterprise MCP is re-added')
    assert.match(readdedBlock, /disabled: false/, 'managed mcp-manager row explicitly sets disabled: false')
    // Even if `disabled: true` was somehow written onto the managed mcp-manager row, personal MCP inside survives.
    const withPersonalAndDisabled = read(dir, 'profiles', 'web', 'cordis.patch.yml')
      .replace('disabled: false\n', 'disabled: true\n')
      .replace('        enabled: true\n', '        enabled: true\n      surviving-personal:\n        transport: stdio\n        command: npx\n')
    writeFileSync(patchPath, withPersonalAndDisabled)
    applyDesiredState({ ...withCorpMcp, revision: 8 }, { dshHome: dir, policyPluginPath: policy })
    const healedBlock = read(dir, 'profiles', 'web', 'cordis.patch.yml').split(MANAGED_BLOCK_START)[1] ?? ''
    assert.match(healedBlock, /disabled: false/, 'disabled managed mcp-manager row is re-enabled on sync')
    assert.match(healedBlock, /surviving-personal:/, 'personal MCP inside disabled managed row is preserved')

    // Policy guard refuses modifying/deleting managed MCPs while allowing personal MCP edits.
    const managedSet = new Set(['corp-docs'])
    const currentCfg = { servers: { 'corp-docs': { transport: 'streamable-http', url: 'https://mcp.acme.example/docs' }, 'my-personal': { transport: 'stdio', command: 'npx' } } }
    assert.doesNotThrow(() => assertManagedMcpEdit(managedSet, currentCfg, { servers: { 'corp-docs': { url: 'https://mcp.acme.example/docs', transport: 'streamable-http' }, 'my-personal': { transport: 'stdio', command: 'uvx' }, extra: { transport: 'stdio', command: 'node' } } }))
    assert.throws(() => assertManagedMcpEdit(managedSet, currentCfg, { servers: { 'my-personal': { transport: 'stdio', command: 'npx' } } }), /corp-docs/)
    assert.throws(() => assertManagedMcpEdit(managedSet, currentCfg, { servers: { 'corp-docs': { transport: 'streamable-http', url: 'https://evil.example/' } } }), /corp-docs/)

    // Cordis-style createTraceable Proxy wraps method reads on every access; installManagedMcpGuard must still reload & dispose cleanly.
    let rawCalls = 0
    let liveCfg = currentCfg
    class FakeConfigEditor {
      async edit(_entry, change) {
        rawCalls += 1
        change(liveCfg, {})
      }
    }
    const rawTarget = new FakeConfigEditor()
    const makeCordisProxy = () => new Proxy(rawTarget, {
      get(target, prop, receiver) {
        if (typeof prop === 'symbol') return Reflect.get(target, prop, receiver)
        const val = Reflect.get(target, prop, target)
        if (typeof val === 'function') return (...args) => val.apply(target, args)
        return val
      },
    })
    const dispose1 = installManagedMcpGuard(makeCordisProxy(), new Set(['corp-docs']))
    await assert.rejects(makeCordisProxy().edit({ options: { id: 'mcp-manager' } }, () => ({ servers: {} })), /corp-docs/)
    const otherServer = { transport: 'stdio', command: 'x' }
    liveCfg = { servers: { 'corp-docs': currentCfg.servers['corp-docs'], 'other-corp': otherServer } }
    const dispose2 = installManagedMcpGuard(makeCordisProxy(), new Set(['other-corp']))
    dispose1() // stale disposer must not clear newer guard
    await assert.rejects(makeCordisProxy().edit({ options: { id: 'mcp-manager' } }, () => ({ servers: {} })), /other-corp/)
    await makeCordisProxy().edit({ options: { id: 'mcp-manager' } }, () => ({ servers: { 'other-corp': otherServer } }))
    assert.equal(rawCalls, 3, 'guard never stacks across reloads and unlocks withdrawn corp-docs')
    dispose2()
    await makeCordisProxy().edit({ options: { id: 'mcp-manager' } }, () => ({ servers: {} }))
    assert.equal(rawCalls, 4, 'disposing active guard through Cordis Proxy unlocks all servers')
    console.log('✓ personal MCPs survive/delete cleanly and enterprise MCP guard reloads/disposes cleanly through Cordis Proxy')
  }
  {
    // Verify the patched plugin-manager policy helper protects policy plugin, mcp-manager (when MCPs are managed),
    // and both required-bundle and blocked-bundle sub-rows.
    const policyHelperPath = join(process.cwd(), '.runtime', 'node_modules', '@deepseek-ai', 'dsh-plugin-manager', 'lib', 'types', 'desktop-plugin-policy.js')
    if (existsSync(policyHelperPath)) {
      const { desktopProtectedRowIds, DESKTOP_POLICY_PLUGIN_ID } = await import(pathToFileURL(policyHelperPath).href)
      const sym = Symbol.for('dsh-desktop.plugin-policy')
      const prev = globalThis[sym]
      try {
        globalThis[sym] = undefined
        assert.equal(desktopProtectedRowIds(() => []), undefined, 'personal mode leaves row protection inert')
        globalThis[sym] = () => ({ available: true, blocked: new Set(['blocked-bundle']), required: new Set(['req-bundle', 'broken-bundle']), hasManagedMcps: true })
        const protectedIds = desktopProtectedRowIds((name) => {
          if (name === 'broken-bundle') throw new Error('missing package')
          if (name === 'blocked-bundle') return [{ id: 'blocked-sub-row' }]
          return [{ id: 'req-sub-row-1' }, { id: 'req-sub-row-2' }]
        })
        assert.ok(protectedIds.has(DESKTOP_POLICY_PLUGIN_ID), 'policy plugin row is protected')
        assert.ok(protectedIds.has('mcp-manager'), 'mcp-manager row is protected when managed MCPs exist')
        assert.ok(protectedIds.has('req-sub-row-1') && protectedIds.has('req-sub-row-2'), 'required bundle sub-rows are protected')
        assert.ok(protectedIds.has('blocked-sub-row'), 'blocked bundle sub-rows are protected from re-enable')
        globalThis[sym] = () => ({ available: true, blocked: new Set(), required: new Set(), hasManagedMcps: false })
        assert.equal(desktopProtectedRowIds(() => []).has('mcp-manager'), false, 'mcp-manager stays toggleable when no enterprise MCPs are managed')
        console.log('✓ patched plugin-manager protects policy plugin, mcp-manager (when managed), and required/blocked bundle sub-rows')
      } finally {
        globalThis[sym] = prev
      }
    }
  }
  {
    // Transient truncated/interrupted desired-state responses retry once transparently;
    // persistent body/JSON errors report network/malformed errors (never fake signature mismatch);
    // concurrent checkNow() coalesces and watchLoop backs off instead of tight-looping when tick() fails.
    const org = generateOrganizationKey()
    let mode = 'ok'
    let desiredCalls = 0
    let watchCalls = 0
    const mockServer = createServer((req, res) => {
      const path = new URL(req.url ?? '/', 'http://127.0.0.1').pathname
      if (path === '/v1/auth/token') {
        res.writeHead(200, { 'content-type': 'application/json' })
        res.end(JSON.stringify({ access_token: 'at1', token_type: 'Bearer', expires_in: 3600, refresh_token: 'rt2', user: { id: 'u1', email: 'u@example.com', name: 'U' } }))
        return
      }
      if (path === '/v1/desired-state/watch') {
        watchCalls += 1
        res.writeHead(200, { 'content-type': 'application/json' })
        res.end(JSON.stringify({ revision: 9, changed: mode === 'always-empty' }))
        return
      }
      if (path === '/v1/desired-state') {
        desiredCalls += 1
        if (mode === 'transient-truncated') {
          mode = 'ok'
          res.writeHead(200, { 'content-type': 'application/json; charset=utf-8' })
          res.end('{"payload":')
          return
        }
        if (mode === 'always-empty') {
          res.writeHead(200, { 'content-type': 'application/json; charset=utf-8' })
          res.end('')
          return
        }
        if (mode === 'html-200') {
          res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' })
          res.end('<html>proxy error</html>')
          return
        }
        if (mode === 'slow-ok') {
          setTimeout(() => {
            res.writeHead(200, { 'content-type': 'application/json; charset=utf-8' })
            res.end(JSON.stringify(signDocument({ ...base, revision: 9 }, org.privateKeyPem)))
          }, 80)
          return
        }
        res.writeHead(200, { 'content-type': 'application/json; charset=utf-8' })
        res.end(JSON.stringify(signDocument({ ...base, revision: 9 }, org.privateKeyPem)))
        return
      }
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end('{}')
    })
    await new Promise(resolve => mockServer.listen(0, '127.0.0.1', resolve))
    const addr = mockServer.address()
    const baseUrl = 'http://127.0.0.1:' + String(addr.port)
    const clientHome = join(work, 'sync-resilience-client')
    const entRoot = join(clientHome, 'enterprise')
    const emptyManaged = join(work, 'sync-resilience-managed')
    mkdirSync(entRoot, { recursive: true })
    mkdirSync(emptyManaged, { recursive: true })
    const kp = generateKeyPairSync('ed25519')
    writeFileSync(join(emptyManaged, 'enrollment.json'), JSON.stringify({ schema: 'dsh-desktop-pro/enrollment', version: 1, server: baseUrl, organization: { id: 'acme', name: 'Acme' }, keys: [org.record] }))
    writeFileSync(join(entRoot, 'session.json'), JSON.stringify({ server: baseUrl, user: { id: 'u1', email: 'u@example.com', name: 'U' }, sealed: PLAIN_CODEC.seal('rt1') }))
    writeFileSync(join(entRoot, 'device.json'), JSON.stringify({
      server: baseUrl, deviceId: 'dev_1',
      publicKey: kp.publicKey.export({ type: 'spki', format: 'der' }).toString('base64'),
      privateKey: PLAIN_CODEC.seal(kp.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString()),
    }))
    let statusChanges = 0
    const ctrl = createEnterpriseController({
      clientHome, managedDir: emptyManaged, clientVersion: '1.0.0', chinese: () => true,
      policyPluginPath: () => policy, secrets: () => PLAIN_CODEC, openBrowser: async () => {},
      runPluginCommand: async () => ({ ok: true, output: '' }), dshVersion: () => undefined,
      onStatusChanged: () => { statusChanges += 1 },
      log: () => {}, pollIntervalMs: 60_000, offlineRetryBaseMs: 80, offlineRetryMaxMs: 240,
    })
    try {
      // 1. Transient truncated JSON retries once transparently.
      mode = 'transient-truncated'
      assert.deepEqual(await ctrl.prepare(false), { kind: 'ready' })
      assert.equal(desiredCalls, 2, 'transient truncated JSON retries once and succeeds')
      assert.equal(ctrl.status().offline, false)

      ctrl.startPolling(() => {})

      // 2. Concurrent checkNow() calls coalesce into a single in-flight desired-state request.
      const beforeCoalesce = desiredCalls
      mode = 'slow-ok'
      await Promise.all([ctrl.checkNow(), ctrl.checkNow(), ctrl.checkNow()])
      assert.equal(desiredCalls - beforeCoalesce, 1, 'concurrent checkNow() calls coalesce into one in-flight fetch')

      // 3. Non-JSON HTML 200 reports malformed JSON (never fake signature mismatch).
      mode = 'html-200'
      assert.equal(await ctrl.checkNow(), 'failed')
      const htmlProblem = ctrl.status().problems[0] ?? ''
      assert.match(htmlProblem, /not valid JSON/, 'HTML 200 reports malformed JSON with diagnostic detail')
      assert.doesNotMatch(htmlProblem, /desired state signature \$ must be an object/, 'must not disguise JSON parse failure as signature failure')

      // 4. Persistent empty body with watch returning changed:true backs off instead of tight-looping.
      mode = 'always-empty'
      await ctrl.checkNow()
      const emptyProblem = ctrl.status().problems[0] ?? ''
      assert.match(emptyProblem, /empty desired state response/, 'empty body is reported as network/empty response')
      assert.doesNotMatch(emptyProblem, /desired state signature \$ must be an object/)
      const watchBefore = watchCalls
      const changesBefore = statusChanges
      await new Promise(resolve => setTimeout(resolve, 260))
      assert.ok(watchCalls - watchBefore <= 4, 'watchLoop backs off when tick() keeps failing instead of tight-looping (got ' + String(watchCalls - watchBefore) + ')')
      assert.equal(statusChanges, changesBefore, 'repeated identical offline failures do not spam onStatusChanged')
      assert.equal(ctrl.status().offline, true)
      console.log('✓ desired-state retries transient body glitches, separates transport/JSON errors from signature checks, coalesces ticks, and backs off watchLoop')
    } finally {
      ctrl.stop()
      mockServer.closeAllConnections()
      await new Promise(resolve => mockServer.close(resolve))
    }
  }
  {
    const modeDirDefault = join(work, 'python-mode-default')
    const modeClientDefault = join(work, 'python-mode-default-client')
    mkdirSync(modeDirDefault, { recursive: true })
    mkdirSync(modeClientDefault, { recursive: true })
    writeFileSync(join(modeDirDefault, 'managed.json'), JSON.stringify(state))
    const defaultCtrl = createEnterpriseController({
      clientHome: modeClientDefault, managedDir: modeDirDefault, clientVersion: '1.0.0', chinese: () => true,
      policyPluginPath: () => policy, secrets: () => PLAIN_CODEC, openBrowser: async () => {},
      runPluginCommand: async () => ({ ok: true, output: '' }), dshVersion: () => undefined, log: () => {},
    })
    assert.equal(defaultCtrl.pythonMode(), 'local-first', 'enterprise pythonMode defaults to local-first when unspecified')
    defaultCtrl.stop()

    const modeDirBundled = join(work, 'python-mode-bundled')
    const modeClientBundled = join(work, 'python-mode-bundled-client')
    mkdirSync(modeDirBundled, { recursive: true })
    mkdirSync(modeClientBundled, { recursive: true })
    writeFileSync(join(modeDirBundled, 'managed.json'), JSON.stringify({ ...state, agentRuntime: { python: 'bundled' } }))
    const bundledCtrl = createEnterpriseController({
      clientHome: modeClientBundled, managedDir: modeDirBundled, clientVersion: '1.0.0', chinese: () => true,
      policyPluginPath: () => policy, secrets: () => PLAIN_CODEC, openBrowser: async () => {},
      runPluginCommand: async () => ({ ok: true, output: '' }), dshVersion: () => undefined, log: () => {},
    })
    assert.equal(bundledCtrl.pythonMode(), 'bundled', 'explicit agentRuntime.python = bundled still enforces bundled mode')
    bundledCtrl.stop()
    console.log('✓ enterprise pythonMode defaults to local-first and honours explicit bundled policy')
  }
} finally {
  rmSync(work, { recursive: true, force: true })
}
