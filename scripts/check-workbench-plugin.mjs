/**
 * Verification for `.build/workbench-plugin`, overlay YAML generation,
 * `--patch` spawn args, and SVG logo sanitization.
 * @module desktop/scripts/check-workbench-plugin
 */

import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import vm from 'node:vm'
import { build } from 'esbuild'
import { load as parseYaml } from 'js-yaml'
import { logoToSafeImageUrl, validateSafeLogoSvg } from '@dsh-desktop-pro/protocol'

const APP_DIR = fileURLToPath(new URL('..', import.meta.url))
const PLUGIN_DIR = join(APP_DIR, '.build', 'workbench-plugin')

assert.ok(existsSync(join(PLUGIN_DIR, 'package.json')), 'missing .build/workbench-plugin/package.json (run npm run build)')
assert.ok(existsSync(join(PLUGIN_DIR, 'lib', 'index.js')), 'missing .build/workbench-plugin/lib/index.js')
assert.ok(existsSync(join(PLUGIN_DIR, 'lib', 'client.js')), 'missing .build/workbench-plugin/lib/client.js')

const manifest = JSON.parse(readFileSync(join(PLUGIN_DIR, 'package.json'), 'utf8'))
assert.equal(manifest.name, '@dsh-desktop-pro/workbench-plugin')
assert.equal(manifest.dsh?.client?.platform, 'web')
assert.equal(manifest.exports?.['./client'], './lib/client.js')

const hostModule = await import(pathToFileURL(join(PLUGIN_DIR, 'lib', 'index.js')).href)
assert.equal(typeof hostModule.apply, 'function')

const clientBundle = readFileSync(join(PLUGIN_DIR, 'lib', 'client.js'), 'utf8')
assert.match(clientBundle, /^window\.__ModuleLoader__\.load\(\{\s*id:\s*'@dsh-desktop-pro\/workbench-plugin'/, 'client bundle uses ModuleLoader handshake')
assert.ok(clientBundle.includes('require("react")') || clientBundle.includes("require('react')"), 'client bundle keeps react external')
assert.ok(clientBundle.includes('require("react/jsx-runtime")') || clientBundle.includes("require('react/jsx-runtime')"), 'client bundle keeps jsx-runtime external')
console.log('✓ .build/workbench-plugin artifacts and ModuleLoader handshake verified')

const tempDir = mkdtempSync(join(tmpdir(), 'dsh-workbench-plugin-check-'))
try {
  const helperOut = join(tempDir, 'workbench-plugin.mjs')
  await build({
    entryPoints: [join(APP_DIR, 'src', 'main', 'workbench-plugin.ts')],
    bundle: true,
    platform: 'node',
    format: 'esm',
    outfile: helperOut,
    logLevel: 'silent',
  })
  const helper = await import(pathToFileURL(helperOut).href)
  const winPath = 'C:\\Program Files\\DSH Desktop Pro\\resources\\workbench-plugin\\lib\\index.js'
  const yaml = helper.renderWorkbenchPatchYaml(winPath)
  const parsed = parseYaml(yaml)
  assert.ok(Array.isArray(parsed) && parsed.length === 1)
  assert.equal(parsed[0].insert[0].id, helper.WORKBENCH_PLUGIN_ID)
  assert.equal(parsed[0].insert[0].name, 'C:/Program Files/DSH Desktop Pro/resources/workbench-plugin/lib/index.js')

  const written = helper.writeWorkbenchOverlayPatch(tempDir, winPath)
  assert.equal(readFileSync(written, 'utf8'), yaml)

  assert.equal(helper.runtimeSupportsWorkbenchPatch(undefined), false)
  assert.equal(helper.runtimeSupportsWorkbenchPatch(''), false)
  assert.equal(helper.runtimeSupportsWorkbenchPatch('0.2.2-rc.5'), true)
  assert.equal(helper.runtimeSupportsWorkbenchPatch('0.2.3-alpha.3'), true)
  assert.equal(helper.runtimeSupportsWorkbenchPatch('0.1.5'), false)
  console.log('✓ overlay YAML formatting, Windows path normalization, and runtime version gate verified')

  // Verify brandWindowTitle treats replacement patterns ($&, $1) literally.
  const mainWinOut = join(tempDir, 'main-window.mjs')
  await build({
    entryPoints: [join(APP_DIR, 'src', 'main', 'main-window.ts')],
    bundle: true,
    platform: 'node',
    format: 'esm',
    plugins: [{
      name: 'stub-electron',
      setup(pluginBuild) {
        pluginBuild.onResolve({ filter: /^electron$/ }, () => ({ path: 'electron', namespace: 'stub-electron' }))
        pluginBuild.onLoad({ filter: /.*/, namespace: 'stub-electron' }, () => ({
          contents: 'export const BrowserWindow = {}; export const Menu = {}; export const clipboard = {}; export const dialog = {}; export const nativeImage = {}; export const screen = {}; export const shell = {}; export const app = { isPackaged: false, setActivationPolicy() {} };',
          loader: 'js',
        }))
      },
    }],
    outfile: mainWinOut,
    logLevel: 'silent',
  })
  const mainWin = await import(pathToFileURL(mainWinOut).href)
  assert.equal(mainWin.brandWindowTitle('DeepSeek Harness - Chat', 'ACME $& $1'), 'ACME $& $1 - Chat')

  const observerSource = readFileSync(join(APP_DIR, 'src', 'main', 'preload', 'settings-observer.ts'), 'utf8')
  const watchFn = observerSource.slice(observerSource.indexOf('export function watchSettingsDialog'))
  const teardownAt = watchFn.lastIndexOf('return () => {')
  if (teardownAt < 0 || !watchFn.slice(teardownAt, teardownAt + 600).includes('setWorkbenchPluginMounted(false)')) {
    throw new Error('watchSettingsDialog teardown must call setWorkbenchPluginMounted(false)')
  }
  console.log('✓ settings observer teardown clears workbenchPluginMounted')

  const cleanSvg = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><defs><linearGradient id="g"><stop offset="0%" stop-color="#000"/></linearGradient></defs><circle fill="url(#g)" cx="12" cy="12" r="10"/></svg>'
  assert.equal(validateSafeLogoSvg('  ' + cleanSvg + '  '), cleanSvg)
  assert.ok(logoToSafeImageUrl('<svg viewBox="0 0 24 24"><rect width="20" height="20"/></svg>')?.startsWith('data:image/svg+xml;charset=utf-8,'))
  const cleanPng = 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII='
  assert.equal(validateSafeLogoSvg(cleanPng), cleanPng)
  for (const bad of [
    '<svg><script>alert(1)</script></svg>',
    '<svg onload="alert(1)"><rect width="10" height="10"/></svg>',
    '<svg><foreignObject><div>hi</div></foreignObject></svg>',
    '<svg><a href="javascript:alert(1)"><rect/></a></svg>',
    '<svg><a href="jav&#x61;script:alert(1)"><rect/></a></svg>',
    '<svg><rect fill="url(//evil.example/x)"/></svg>',
    '<svg><style>svg{background:red}</style></svg>',
    '<svg><animate attributeName="x" to="10"/></svg>',
    '<svg><set attributeName="x" to="10"/></svg>',
    '<svg><image href="https://evil.example/x.png"/></svg>',
    'data:image/svg+xml;base64,PHN2Zz48L3N2Zz4=',
    'https://evil.example/logo.png',
    'not an svg',
    '<svg>' + 'a'.repeat(17_000) + '</svg>',
    'data:image/png;base64,' + 'A'.repeat(70_000),
  ]) {
    assert.throws(() => validateSafeLogoSvg(bad), 'must reject unsafe SVG: ' + bad.slice(0, 40))
  }
  console.log('✓ SVG/raster logo sanitizer accepts clean SVG & PNG/WebP data URLs and blocks XSS/external vectors')

  // Execute the built client ModuleLoader factory against DSH's real locale.getSnapshot() shape ({ active, revision }).
  let loadedModule
  const enterpriseStatus = {
    mode: 'local',
    targetUrl: 'http://127.0.0.1:3080',
    desktopVersion: '0.8.2',
    dshVersion: '0.2.2-rc.5',
    savedServerUrl: '',
    selectedMode: 'smart',
    canSwitch: true,
    bundledMarketEnabled: true,
    agentRuntime: {
      platform: 'win-x64',
      supportedPlatform: true,
      mode: 'bundled',
      enterpriseActive: true,
      enterpriseEnforced: true,
      personalPythonSource: 'auto',
      autoImportDisabled: false,
      python: { kind: 'bundled', version: '3.12.16', dir: 'C:\\Users\\ada\\dsh\\runtimes\\agent\\current' },
      officeLibraries: 'ready',
      bundledVersion: '3.12.16-r1',
      installedVersion: '3.12.16-r1',
      trust: 'official-signed',
      integrity: 'ok',
      repairing: false,
    },
    enterprise: {
      mode: 'server',
      organization: 'Acme Corp',
      user: 'ada@acme.example',
      revision: 3,
      problems: [],
      branding: { appName: 'Acme AI', workbenchTitle: 'Acme Space' },
    },
  }
  let statusListener
  const fakeWindow = {
    __ModuleLoader__: { load: (entry) => { loadedModule = entry } },
    desktop: {
      platform: 'win32',
      versions: { electron: '44', chrome: '130', node: '22' },
      connection: {
        getStatus: async () => enterpriseStatus,
        enterpriseSkills: async () => ({ ok: true, skills: [] }),
        enterpriseMcps: async () => ({ ok: true, mcps: [] }),
        enterpriseQuotas: async () => ({ ok: true, timeZone: 'UTC', quotas: [] }),
        subscribe: (listener) => { statusListener = listener; return () => {} },
      },
      agentRuntime: {
        setSource: async () => ({ saved: true }),
        importZip: async () => ({ ok: true, version: '3.12.16-r1' }),
        installBuiltin: async () => ({ ok: true, version: '3.12.16-r1' }),
        recheck: async () => ({ ok: true }),
        repair: async () => ({ ok: true }),
        remove: async () => ({ ok: true }),
        copyInfo: async () => ({ ok: true }),
      },
      update: {
        getStatus: async () => ({ phase: 'idle', currentVersion: '0.8.2', info: null, progress: null, error: null, dismissed: false }),
        subscribe: () => () => {},
      },
      workbench: {
        notifyMounted: () => {},
        onNavigate: () => () => {},
      },
    },
  }
  vm.runInNewContext(clientBundle, { window: fakeWindow, globalThis: fakeWindow })
  assert.ok(loadedModule !== undefined && typeof loadedModule.factory === 'function')

  const jsxStub = (type, props) => ({ type, props })
  const exportedClient = loadedModule.factory((id) => {
    if (id === 'react') {
      return {
        useState: (init) => [typeof init === 'function' ? init() : init, () => {}],
        useEffect: () => {},
        useRef: (v) => ({ current: v }),
      }
    }
    if (id === 'react/jsx-runtime') {
      return { jsx: jsxStub, jsxs: jsxStub, Fragment: Symbol('Fragment') }
    }
    return {}
  })
  assert.equal(typeof exportedClient.apply, 'function')

  let currentLocale = { active: 'zh', revision: 1 }
  const registrations = []
  const events = []
  const fakeCtx = {
    effect: (fn) => { const d = fn(); return typeof d === 'function' ? d : () => {} },
    locale: {
      register: () => () => {},
      bind: () => (key) => key,
      getSnapshot: () => currentLocale,
      subscribe: () => () => {},
    },
    layout: {
      selectPanel: (id) => { events.push(`select:${id}`) },
      panelInfo: { getSnapshot: () => ({ activePanel: 'dsh-desktop-workbench' }), subscribe: () => () => {} },
    },
    slots: {
      inject: (_key, cb) => cb(),
      register: (options, component) => {
        const key = options.key ?? options.id ?? ''
        events.push(`register:${options.name}:${key}`)
        const entry = { options, component }
        registrations.push(entry)
        return () => {
          events.push(`dispose:${options.name}:${key}`)
          const idx = registrations.indexOf(entry)
          if (idx >= 0) registrations.splice(idx, 1)
        }
      },
    },
  }
  exportedClient.apply(fakeCtx)
  await new Promise((resolve) => { setTimeout(resolve, 10) })

  const mainReg = registrations.find(r => r.options.name === 'main')
  const sidebarReg = registrations.find(r => r.options.name === 'sidebar.panellist')
  assert.ok(mainReg !== undefined && sidebarReg !== undefined, 'expected enterprise workbench slots registered')
  assert.equal(registrations.find(r => r.options.name === 'settings.section'), undefined, 'settings.section must never register in enterprise mode')
  assert.equal(sidebarReg.options.label(), 'Acme Space')

  const mainProps = mainReg.options.inject()
  assert.equal(typeof mainProps.onRepinToSidebar, 'function')
  assert.equal(mainProps.hooks.workbench.getSnapshot().sidebarPinned, true)
  assert.equal(mainProps.isChinese(), true)
  currentLocale = { active: 'en-US', revision: 2 }
  assert.equal(mainProps.isChinese(), false)
  const useEnterpriseWorkbench = (selector) => selector(mainProps.hooks.workbench.getSnapshot())
  assert.ok(mainReg.component({ ...mainProps, useWorkbench: useEnterpriseWorkbench, t: (k) => k }) !== null)

  // Simulate unpinned state in enterprise mode -> render header pin button -> click re-pin.
  mainProps.hooks.workbench.patch({ sidebarPinned: false })
  const unpinnedEnterpriseTree = mainReg.component({ ...mainProps, useWorkbench: useEnterpriseWorkbench, t: (k) => k })
  assert.ok(JSON.stringify(unpinnedEnterpriseTree).includes('wb.pinToSidebar'), 'enterprise header should render pin button when unpinned')
  events.length = 0
  mainProps.onRepinToSidebar()
  assert.equal(mainProps.hooks.workbench.getSnapshot().sidebarPinned, true, 'onRepinToSidebar should restore sidebarPinned = true')
  const selectIdx = events.indexOf('select:dsh-desktop-workbench-1')
  const disposeIdx = events.indexOf('dispose:main:dsh-desktop-workbench')
  assert.ok(selectIdx >= 0 && disposeIdx >= 0 && selectIdx < disposeIdx, 're-pin must select new epoch panel before disposing old panel')
  assert.ok(registrations.some(r => r.options.name === 'sidebar.panellist' && r.options.id === 'dsh-desktop-workbench-1'))

  const renderDeep = (node) => {
    if (node === null || node === undefined || typeof node !== 'object') return node
    if (Array.isArray(node)) return node.map(renderDeep)
    if (typeof node.type === 'function') return renderDeep(node.type(node.props ?? {}))
    if (node.props && typeof node.props === 'object') {
      return { ...node, props: { ...node.props, children: renderDeep(node.props.children) } }
    }
    return node
  }

  // Verify Enterprise Client Settings tab renders AgentRuntimeSection with managed lock & no remove button.
  mainProps.hooks.workbench.patch({ activeTab: 'client' })
  const enterpriseClientJson = JSON.stringify(renderDeep(mainReg.component({ ...mainProps, useWorkbench: useEnterpriseWorkbench, t: (k) => k })))
  assert.ok(enterpriseClientJson.includes('set.runtime.title'), 'enterprise client tab must render Agent runtime section')
  assert.ok(enterpriseClientJson.includes('set.runtime.importBtn'), 'enterprise client tab must expose runtime import action')
  assert.ok(enterpriseClientJson.includes('Managed'), 'enterprise client tab must show Managed badge')
  assert.ok(!enterpriseClientJson.includes('set.runtime.removeBtn'), 'enterprise mode must hide personal remove button')

  assert.equal(typeof statusListener, 'function', 'expected controller to subscribe to connection status')
  statusListener({
    ...enterpriseStatus,
    agentRuntime: {
      ...enterpriseStatus.agentRuntime,
      mode: 'local-first',
      enterpriseActive: false,
      enterpriseEnforced: false,
      python: { kind: 'local', version: '3.14.0', path: 'C:\\Python314\\python.exe' },
    },
    enterprise: { mode: 'personal', joinable: true, problems: [] },
  })
  assert.equal(registrations.find(r => r.options.name === 'settings.section'), undefined, 'settings.section must remain unmounted in unified personal mode')
  const personalMainReg = registrations.find(r => r.options.name === 'main')
  const personalSidebarReg = registrations.find(r => r.options.name === 'sidebar.panellist')
  assert.ok(personalMainReg !== undefined && personalSidebarReg !== undefined, 'personal mode must mount unified Desktop Settings sidebar & main panel')
  assert.equal(personalSidebarReg.options.label(), 'nav.settings')
  const personalProps = personalMainReg.options.inject()
  assert.equal(typeof personalProps.onRepinToSidebar, 'function')
  assert.equal(personalProps.isChinese(), false)
  const usePersonalWorkbench = (selector) => selector(personalProps.hooks.workbench.getSnapshot())
  assert.ok(personalMainReg.component({ ...personalProps, useWorkbench: usePersonalWorkbench, t: (k) => k }) !== null)
  personalProps.hooks.workbench.patch({ sidebarPinned: false })
  const unpinnedPersonalTree = renderDeep(personalMainReg.component({ ...personalProps, useWorkbench: usePersonalWorkbench, t: (k) => k }))
  assert.ok(JSON.stringify(unpinnedPersonalTree).includes('wb.pinToSidebar'), 'personal header should render pin button when unpinned')
  assert.ok(JSON.stringify(unpinnedPersonalTree).includes('set.tab.runtime'), 'personal Desktop Settings must expose Agent Runtime tab')

  // Verify Personal Agent Runtime tab renders guided hero, capability pills, recheck, import and remove actions.
  personalProps.hooks.workbench.patch({ activeTab: 'runtime' })
  const personalRuntimeJson = JSON.stringify(renderDeep(personalMainReg.component({ ...personalProps, useWorkbench: usePersonalWorkbench, t: (k) => k })))
  assert.ok(personalRuntimeJson.includes('Local 3.14.0'), 'personal runtime tab must render formatted Python status')
  assert.ok(personalRuntimeJson.includes('set.runtime.recheckBtn'), 'personal runtime tab must render re-check button')
  assert.ok(personalRuntimeJson.includes('Word') && personalRuntimeJson.includes('Excel'), 'personal runtime tab must render capability pills')
  assert.ok(personalRuntimeJson.includes('set.runtime.importBtn'), 'personal runtime tab must render import runtime pack button')
  assert.ok(personalRuntimeJson.includes('set.runtime.removeBtn'), 'personal runtime tab must render remove button when installed')

  // Verify local Python lacking office libraries surfaces one-click guided CTA, and footer bar reports background installing progress in personal mode.
  statusListener({
    ...enterpriseStatus,
    mode: 'probe',
    agentRuntime: {
      ...enterpriseStatus.agentRuntime,
      hasBuiltinPack: true,
      mode: 'local-first',
      enterpriseActive: false,
      enterpriseEnforced: false,
      python: { kind: 'local', version: '3.14.0', path: 'C:\\Python314\\python.exe' },
      officeLibraries: 'unavailable',
      installedVersion: undefined,
    },
    enterprise: { mode: 'personal', joinable: true, problems: [] },
  })
  const guidedJson = JSON.stringify(renderDeep(personalMainReg.component({ ...personalProps, useWorkbench: usePersonalWorkbench, t: (k) => k })))
  assert.ok(guidedJson.includes('set.runtime.externalNotice'), 'non-local connection mode must warn that built-in Python applies to client-started services only')
  assert.ok(guidedJson.includes('Enable Built-in Runtime'), 'local Python missing office libs must offer one-click Enable Built-in Runtime CTA')
  assert.ok(guidedJson.includes('set.runtime.installBtn'), 'missing built-in runtime must expose one-click Install Built-in Runtime action')

  const footerReg = registrations.find(r => r.options.name === 'shell.bottom')
  assert.ok(footerReg !== undefined, 'shell.bottom footer must stay registered in personal mode for runtime onboarding progress')
  const footerProps = footerReg.options.inject()
  const useFooterWorkbench = (selector) => selector(footerProps.hooks.workbench.getSnapshot())
  assert.equal(footerReg.component({ ...footerProps, useWorkbench: useFooterWorkbench, t: (k) => k }), null, 'footer must stay invisible when runtime is not installing or broken')
  statusListener({
    ...enterpriseStatus,
    agentRuntime: {
      ...enterpriseStatus.agentRuntime,
      mode: 'local-first',
      enterpriseActive: false,
      enterpriseEnforced: false,
      python: { kind: 'installing', progress: 42, phase: 'extracting', doneFiles: 1200, totalFiles: 3000, etaSeconds: 9 },
    },
    enterprise: { mode: 'personal', joinable: true, problems: [] },
  })
  const installingFooterJson = JSON.stringify(renderDeep(footerReg.component({ ...footerProps, useWorkbench: useFooterWorkbench, t: (k) => k })))
  assert.ok(installingFooterJson.includes('dsh_wb_toastStack') && installingFooterJson.includes('dsh_wb_toastProgress') && installingFooterJson.includes('dsh_wb_toastClose'), 'transient runtime progress notifications must render as dismissible floating toast cards')
  assert.ok(installingFooterJson.includes('42%') && installingFooterJson.includes('1200 / 3000') && installingFooterJson.includes('~9s left'), 'toast must surface phase progress, file counts, and ETA')

  // Enterprise condition toasts (sync problem, quota exhausted, offline) must be dismissible and avoid misleading cross icons on the left.
  statusListener({
    ...enterpriseStatus,
    enterprise: {
      ...enterpriseStatus.enterprise,
      problems: ['desired state signature invalid'],
    },
  })
  const entProblemToastJson = JSON.stringify(renderDeep(footerReg.component({ ...footerProps, useWorkbench: useFooterWorkbench, t: (k) => k })))
  assert.ok(entProblemToastJson.includes('dsh_wb_toast is-err') && entProblemToastJson.includes('wb.footer.problemTitle'), 'enterprise sync errors must use the top-right floating toast style')
  assert.ok(entProblemToastJson.includes('dsh_wb_toastClose'), 'enterprise sync error toast must offer an explicit close button')
  assert.ok(!entProblemToastJson.includes('M7.5 7.5l5 5M12.5 7.5l-5 5') && entProblemToastJson.includes('M10 3.2L17.4 16'), 'error toast glyph must use a warning triangle instead of a misleading close cross')

  statusListener({
    ...enterpriseStatus,
    enterprise: {
      ...enterpriseStatus.enterprise,
      problems: [],
      offline: true,
    },
  })
  const entOfflineToastJson = JSON.stringify(renderDeep(footerReg.component({ ...footerProps, useWorkbench: useFooterWorkbench, t: (k) => k })))
  assert.ok(entOfflineToastJson.includes('wb.footer.offlineTitle') && entOfflineToastJson.includes('dsh_wb_toastClose'), 'enterprise offline toast must offer a close button')

  footerProps.hooks.workbench.patch({
    quotas: [{ id: 'q1', targetType: 'llm', targetId: null, scopeType: 'user', period: 'day', metric: 'cost', amount: 100, used: 100, resetAt: null, spent: true, action: 'block', fallbackModel: null }],
  })
  const entQuotaToastJson = JSON.stringify(renderDeep(footerReg.component({ ...footerProps, useWorkbench: useFooterWorkbench, t: (k) => k })))
  assert.ok(entQuotaToastJson.includes('wb.footer.quotaExhaustedTitle') && entQuotaToastJson.includes('dsh_wb_toastClose'), 'quota-exhausted toast must offer a close button')
  footerProps.hooks.workbench.patch({ quotas: [] })

  // Verify standalone settings script serializes formatAgentRuntimeError & describeAgentRuntime cleanly with valid syntax.
  const settingsScriptOut = join(tempDir, 'settings-script.mjs')
  await build({
    entryPoints: [join(APP_DIR, 'src', 'main', 'pages', 'settings-script.ts')],
    bundle: true,
    platform: 'node',
    format: 'esm',
    outfile: settingsScriptOut,
    logLevel: 'silent',
  })
  const { renderSettingsPageScript } = await import(pathToFileURL(settingsScriptOut).href)
  for (const zhFlag of [true, false]) {
    const scriptText = renderSettingsPageScript(zhFlag)
    assert.ok(scriptText.includes('const formatAgentRuntimeError='), 'standalone settings script must serialize formatAgentRuntimeError')
    assert.ok(scriptText.includes('const describeAgentRuntime='), 'standalone settings script must serialize describeAgentRuntime')
    new vm.Script(scriptText)
    const helperEnd = scriptText.indexOf('const $ =')
    assert.ok(helperEnd > 0, 'standalone settings script must define helper functions before DOM wiring')
    const helpers = new vm.Script(
      scriptText.slice(0, helperEnd) + '; ({ formatAgentRuntimeError, describeAgentRuntime })',
    ).runInNewContext({})
    assert.equal(typeof helpers.formatAgentRuntimeError, 'function')
    assert.equal(typeof helpers.describeAgentRuntime, 'function')

    const localNoOffice = helpers.describeAgentRuntime({
      platform: 'win-x64',
      supportedPlatform: true,
      hasBuiltinPack: true,
      mode: 'local-first',
      enterpriseActive: false,
      enterpriseEnforced: false,
      personalPythonSource: 'auto',
      autoImportDisabled: false,
      python: { kind: 'local', version: '3.11.4', path: 'C:\\Python311\\python.exe' },
      officeLibraries: 'unavailable',
      capabilities: { word: false, excel: false, ppt: false, pdf: false, data: false },
      integrity: 'none',
      repairing: false,
      lastError: 'invalid runtime manifest: manifest platform mac-arm64 does not match win-x64',
    }, zhFlag)
    assert.equal(localNoOffice.attention, true, 'local Python missing office libs must mark attention true')
    assert.equal(localNoOffice.pythonTone, 'warn', 'local Python missing office libs must use warn tone')
    assert.equal(localNoOffice.primaryCta, 'enable-builtin')
    if (zhFlag) {
      assert.ok(localNoOffice.friendlyLastError.includes('操作系统或芯片架构'), 'platform does-not-match must use platform copy, not hash mismatch')
      assert.ok(helpers.formatAgentRuntimeError('ZIP CRC or size mismatch for a.py', true).includes('压缩包结构或内容已损坏'))
      assert.ok(helpers.formatAgentRuntimeError('runtime zip sha256 mismatch', true).includes('哈希不匹配'))
    } else {
      assert.ok(localNoOffice.friendlyLastError.includes('operating system or CPU architecture'), 'platform does-not-match must use platform copy, not hash mismatch')
      assert.ok(helpers.formatAgentRuntimeError('ZIP CRC or size mismatch for a.py', false).includes('archive is corrupted'))
      assert.ok(helpers.formatAgentRuntimeError('runtime zip sha256 mismatch', false).includes('hash mismatch'))
    }

    const placeholderNoBuiltin = helpers.describeAgentRuntime({
      platform: 'win-x64',
      supportedPlatform: true,
      hasBuiltinPack: false,
      mode: 'local-first',
      enterpriseActive: false,
      enterpriseEnforced: false,
      personalPythonSource: 'auto',
      autoImportDisabled: false,
      python: { kind: 'placeholder', reason: 'Microsoft Store stub' },
      officeLibraries: 'unavailable',
      integrity: 'none',
      repairing: false,
    }, zhFlag)
    assert.equal(placeholderNoBuiltin.primaryCta, 'none')
    assert.ok(
      zhFlag ? !placeholderNoBuiltin.heroSummary.includes('点击即可一键安装') : !placeholderNoBuiltin.heroSummary.includes('in one click'),
      'placeholder copy without builtin pack must not promise one-click install',
    )
  }

  // Verify settings.ts HTML DOM IDs cover every $("...") lookup in settings-script.ts.
  const settingsPageOut = join(tempDir, 'settings-page.mjs')
  const emptyElectronStub = join(tempDir, 'electron-empty.mjs')
  writeFileSync(emptyElectronStub, 'export const app = {}; export const net = {}; export const shell = {};\n')
  await build({
    entryPoints: [join(APP_DIR, 'src', 'main', 'pages', 'settings.ts')],
    bundle: true,
    platform: 'node',
    format: 'esm',
    alias: { electron: emptyElectronStub },
    outfile: settingsPageOut,
    logLevel: 'silent',
  })
  const { renderSettingsPageHtml } = await import(pathToFileURL(settingsPageOut).href)
  const settingsHtml = renderSettingsPageHtml(true, '')
  const settingsScriptText = renderSettingsPageScript(true)
  const htmlIds = new Set([...settingsHtml.matchAll(/\bid="([^"]+)"/g)].map(m => m[1]))
  const referencedIds = new Set([...settingsScriptText.matchAll(/\$\("([^"]+)"\)/g)].map(m => m[1]))
  for (const id of referencedIds) {
    assert.ok(htmlIds.has(id), 'settings.ts HTML missing DOM id referenced by settings-script.ts: ' + id)
  }
  console.log('✓ client bundle runtime smoke check passed for unified enterprise and personal panels (including Agent runtime onboarding)')
} finally {
  rmSync(tempDir, { recursive: true, force: true })
}
