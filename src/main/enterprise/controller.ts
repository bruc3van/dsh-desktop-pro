/**
 * Enterprise mode, as one object the main process consults.
 *
 * Personal mode is the absence of a managed source, and in that case every
 * method here is inert: the client behaves exactly as before. With a source:
 *
 * - the runtime always runs from the bundled DSH (the version IT tested) in a
 *   separate data home under the client's own directory, so organisation
 *   data never mixes with a personal `~/.dsh` and signing out can remove it;
 * - connection, runtime-source and data-environment settings are fixed;
 * - before each launch the accepted desired state is cached and the launcher
 *   applies it to the profile; after the runtime is up, plugin packages are
 *   synchronised and (server mode) the result is reported;
 * - in server mode the document is re-fetched every few minutes and applied
 *   live; a cached document keeps working offline within its grace period.
 * @module dsh-desktop-pro/enterprise/controller
 */

import { appendFileSync, existsSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { ENROLLMENT_SCHEMA, keyFingerprint, normalizeKeyFingerprint, usableOffline, validateDesiredState, type AuditEventInput, type CompanyMcpServer, type CompanySkill, type DesiredState, type DeviceAgentRuntimeReport, type EnterpriseBranding, type QuotaListResponse, type StatusReport } from '@dsh-desktop-pro/protocol'
import type { ClientSettings } from '../client-settings.ts'
import { MANAGED_STATE_VARIABLE, type ManagedBootRequest } from './managed-boot.ts'
import { ENROLLMENT_FILE, loadManagedSource, type ManagedSource } from './managed-source.ts'
import { planPluginSync, pluginRegistries, redactMarketTokens, removeManagedPlugins, syncManagedPlugins, type PluginCommandRunner } from './plugin-sync.ts'
import { WEB_PROFILE } from '../web-profile.ts'
import { applyDesiredState, DENIAL_LOG_FILE, removeManagedConfiguration } from './reconcile.ts'
import { discoverServer, LOCAL_SESSION_FILE, ServerSession, SessionError, type SecretCodec } from './server-session.ts'

export { MANAGED_STATE_VARIABLE }

/** How often server mode asks for a newer document. */
export const POLL_INTERVAL_MS = 5 * 60 * 1000
/** Initial delay before retrying synchronisation after going offline. */
export const OFFLINE_RETRY_BASE_MS = 10_000
/** Maximum delay between synchronisation retries while offline (< 2 min recovery). */
export const OFFLINE_RETRY_MAX_MS = 30_000

export type Readiness =
  | { kind: 'ready' }
  | { kind: 'sign-in'; organization: string; server: string; personalAllowed: boolean; reason?: string; reasonKind?: 'retired' | 'sign-in-required' }
  | { kind: 'blocked'; title: string; reason: string; personalAllowed?: boolean }

interface CachedState { receivedAt: number; source: 'file' | 'server'; state: DesiredState }

type SyncOutcome = 'unavailable' | 'failed' | 'unchanged' | 'applied' | 'partial'

export interface EnterpriseOptions {
  clientHome: string
  managedDir: string
  clientVersion: string
  chinese(): boolean
  /** Absolute path of the shipped policy plugin, when this build has one. */
  policyPluginPath(): string | undefined
  secrets(): SecretCodec | Promise<SecretCodec>
  openBrowser(url: string): Promise<void>
  /** Bring the client back in front once the browser sign-in has finished. */
  focusApp?(): void
  /** Run `dsh <args>` with the runtime that is serving, for plugin installation. */
  runPluginCommand: PluginCommandRunner
  /** The bundled runtime version, for status reports. */
  dshVersion(): string | undefined
  /** Sanitised local Agent Python runtime summary for device status reports. */
  agentRuntimeReport?(): DeviceAgentRuntimeReport | undefined
  /** Override poll / offline-retry intervals in tests. */
  pollIntervalMs?: number
  offlineRetryBaseMs?: number
  offlineRetryMaxMs?: number
  pluginRetryBaseMs?: number
  /** Query OS user-idle duration (seconds) for session idle-timeout heartbeats. */
  systemIdleSeconds?: () => number
  /** Query whether the OS session is currently locked. */
  isSystemLocked?: () => boolean
  /** Override periodic activity heartbeat interval in tests. */
  activityIntervalMs?: number
  /** Notifies the host shell when organisation status, policy, or branding changes. */
  onStatusChanged?: () => void
  /** Override HTTP transport for organisation API calls (e.g. Electron net.fetch). */
  fetchImpl?: typeof fetch
  log(line: string): void
}

export interface EnterpriseStatus {
  mode: 'personal' | 'file' | 'server' | 'invalid'
  organization?: string
  user?: string
  revision?: number
  receivedAt?: number
  offline?: boolean
  signed?: boolean
  problems: string[]
  credentialProtection?: 'os' | 'file-permissions'
  /** Last time the server answered with a document (server mode). */
  lastCheckedAt?: number
  /** Where the managed configuration file sits (file mode). */
  managedFile?: string
  /** The organisation's update settings, so the UI can say who decides. */
  updates?: { feedManaged: boolean; autoCheck?: boolean; force?: boolean; minVersion?: string }
  /** Personal mode chosen on an enrolled machine: the organisation it can return to. */
  available?: string
  /** The organisation lets this person switch to personal mode. */
  personalAllowed?: boolean
  /** Nothing is managed here, so the person may join an organisation from settings. */
  joinable?: boolean
  /** The person joined this organisation themselves; leaving returns the client to personal use. */
  joined?: boolean
  /** Summary of cached company policy (models and denied tools). */
  policy?: { models: string[]; defaultModel?: string; deniedTools: string[]; agentRuntimePython?: 'bundled' | 'local-first'; agentRuntimePinnedPlatforms?: string[] }
  /** Optional organisation branding (app name, workbench title, sanitized SVG logo). */
  branding?: EnterpriseBranding
}

export type JoinResult =
  | { ok: true; organization: string }
  | { ok: false; cancelled?: boolean; error?: string }

export interface CompanySkillUpdate {
  skills: CompanySkill[]
  /** True only when the document carrying this change was applied locally without problems. */
  synced: boolean
}

export interface CompanyMcpUpdate {
  mcps: CompanyMcpServer[]
  /** True only when the document carrying this change was applied locally without problems. */
  synced: boolean
}

/** A join address, as the console shows it: `<server>/#key=<check code>`. */
export interface JoinAddress {
  /** The server's origin. */
  server: string
  /** The check code of the organisation's keys, when the address carries one. */
  fingerprint?: string
}

export type JoinAddressProblem = 'empty' | 'invalid' | 'bad-code' | 'needs-code'

/**
 * Read the address a person pasted. HTTPS needs nothing more. Plain HTTP —
 * common on internal networks — is accepted only with the check code from
 * the console, because the organisation's keys then cross the network in the
 * clear and the code is the only way to tell them from a stranger's. This
 * machine (127.0.0.1, localhost) is exempt, for trying the server out.
 */
export function parseJoinAddress(input: string): JoinAddress | { problem: JoinAddressProblem } {
  const text = input.trim()
  if (text === '') return { problem: 'empty' }
  let url: URL
  try {
    url = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(text) ? text : 'https://' + text)
  } catch {
    return { problem: 'invalid' }
  }
  if ((url.protocol !== 'https:' && url.protocol !== 'http:') || url.username !== '' || url.password !== '') return { problem: 'invalid' }
  const code = new URLSearchParams(url.hash.replace(/^#/, '')).get('key')
  const fingerprint = code === null ? undefined : normalizeKeyFingerprint(code)
  if (code !== null && fingerprint === undefined) return { problem: 'bad-code' }
  const loopback = url.hostname === '127.0.0.1' || url.hostname === 'localhost' || url.hostname === '[::1]'
  if (url.protocol === 'http:' && fingerprint === undefined && !loopback) return { problem: 'needs-code' }
  return { server: url.origin, ...fingerprint !== undefined && { fingerprint } }
}

/** What the confirmation can tell the person about the address they gave. */
export interface JoinCheck {
  /** The organisation's keys will be checked against the code in the address. */
  checked: boolean
  /** The server is reached over plain HTTP. */
  plainHttp: boolean
}

export function createEnterpriseController(options: EnterpriseOptions) {
  const root = join(options.clientHome, 'enterprise')
  let source: ManagedSource = loadManagedSource(options.managedDir, root)
  /** Present when the person joined from settings; removing it is leaving. */
  const joinedPath = join(root, ENROLLMENT_FILE)
  let joined = source.kind === 'server' && source.joined === true
  const statePath = join(root, 'state.json')
  const retiredNoticePath = join(root, 'retired-notice.json')
  /** Present when the person chose personal mode on an enrolled machine that allows it. */
  const personalChoicePath = join(root, 'personal-mode.json')
  // Server mode: synced DesiredState overrides enrollment default so IT can tighten or relax centrally.
  function isPersonalAllowed(): boolean {
    if (source.kind === 'file') return source.state.allowPersonal === true
    if (source.kind === 'server') {
      const cached = readCache()
      if (cached !== undefined && cached.source === 'server' && cached.state.allowPersonal !== undefined) {
        return cached.state.allowPersonal === true
      }
      return joined || source.enrollment.allowPersonal === true
    }
    return false
  }
  // Switching either way restarts the client; refresh only before freeze / prepare.
  let personalChosen = isPersonalAllowed() && existsSync(personalChoicePath)
  /** Re-read enrollment after client-home migration. Call only before freeze / prepare. */
  function reloadManagedSource(): void {
    source = loadManagedSource(options.managedDir, root)
    joined = source.kind === 'server' && source.joined === true
    personalChosen = isPersonalAllowed() && existsSync(personalChoicePath)
  }
  let session: ServerSession | undefined
  let problems: string[] = []
  /** The newest revision whose local application finished, and whether it finished cleanly. */
  let lastApplication: { revision: number; applied: boolean } | undefined
  let pluginSyncFailures = 0
  let nextPluginRetryAt = 0
  const zh = (chinese: string, english: string): string => (options.chinese() ? chinese : english)

  function errorDetail(error: unknown): string {
    return error instanceof Error ? error.message : String(error)
  }

  /** Session errors are already employee-facing; anything else needs a safe explanation around its technical detail. */
  function explainSyncFailure(error: unknown): string {
    if (error instanceof SessionError) return error.message
    return zh(
      '同步企业配置时发生意外错误。客户端会稍后重试；如果仍然失败，请联系管理员/IT。',
      'An unexpected error occurred while synchronising the organisation configuration. The client will retry; if this keeps happening, contact your administrator/IT.')
      + ' (' + errorDetail(error) + ')'
  }

  function explainJoinFailure(error: unknown): string {
    if (error instanceof SessionError) return error.message
    return zh(
      '没有加入组织。请检查加入地址后重试；如果仍然失败，请联系管理员/IT。',
      'The organisation was not joined. Check the join address and try again; if it still fails, contact your administrator/IT.')
      + ' (' + errorDetail(error) + ')'
  }

  function invalidSourceProblem(): string {
    const detail = source.kind === 'invalid' ? source.file + ' ' + source.reason : ''
    return zh(
      '企业配置文件无效，客户端不会应用它。请联系管理员/IT 修复或重新下发配置。',
      'The organisation configuration file is invalid and will not be applied. Contact your administrator/IT to fix or redistribute it.')
      + (detail === '' ? '' : ' (' + detail + ')')
  }

  /**
   * Why the organisation server could not be reached on the last attempt, or
   * undefined while it answers. One value on purpose: "offline" without a
   * reason cannot be represented, so the status and the report always say why.
   */
  let offlineReason: string | undefined
  let offlineFailures = 0
  let offlineRetryTimer: NodeJS.Timeout | undefined
  let lastCheckedAt: number | undefined
  const ACTIVITY_CHECK_INTERVAL_MS = 60_000
  const ACTIVITY_REPORT_INTERVAL_MS = 5 * 60_000
  const SYSTEM_IDLE_ACTIVE_THRESHOLD_S = 120
  let pollTimer: NodeJS.Timeout | undefined
  let activityTimer: NodeJS.Timeout | undefined
  let pollTick: (() => Promise<SyncOutcome>) | undefined
  let screenLocked = false
  let suspended = false
  let lastInteractionAt = 0
  let lastActivityReportedAt = 0

  function noteUserActivity(): void {
    lastInteractionAt = Date.now()
  }

  function setScreenLocked(locked: boolean): void {
    screenLocked = locked
    if (!locked) lastInteractionAt = Date.now()
  }

  function setSuspended(value: boolean): void {
    suspended = value
  }
  let stopped = false
  let lastReportedAgentRuntimeJson = ''
  let reportingAgentRuntime = false
  let pendingAgentRuntimeReport = false

  function scheduleOfflineRetry(): void {
    if (stopped || offlineReason === undefined || pollTick === undefined || offlineRetryTimer !== undefined) return
    const base = options.offlineRetryBaseMs ?? OFFLINE_RETRY_BASE_MS
    const max = options.offlineRetryMaxMs ?? OFFLINE_RETRY_MAX_MS
    const delay = Math.min(max, base * 2 ** Math.min(offlineFailures, 3))
    offlineFailures += 1
    offlineRetryTimer = setTimeout(() => {
      offlineRetryTimer = undefined
      if (!stopped && offlineReason !== undefined) void pollTick?.()
    }, delay)
    offlineRetryTimer.unref()
  }

  function wentOffline(error: unknown): void {
    // explainSyncFailure already says what failed and what to do; the only fact
    // to add up front is that the cached configuration is still in use.
    const nextReason = zh('正在使用上次的配置。', 'Using the last configuration. ') + explainSyncFailure(error)
    const changed = offlineReason !== nextReason
    offlineReason = nextReason
    scheduleOfflineRetry()
    if (changed) options.onStatusChanged?.()
  }
  function backOnline(): void {
    const wasOffline = offlineReason !== undefined
    offlineReason = undefined
    offlineFailures = 0
    if (offlineRetryTimer !== undefined) {
      clearTimeout(offlineRetryTimer)
      offlineRetryTimer = undefined
    }
    if (wasOffline) {
      nextPluginRetryAt = 0
      options.onStatusChanged?.()
    }
  }
  /** The problems to show and report, led by the outage when there is one. */
  function knownProblems(): string[] {
    return offlineReason === undefined ? problems : [offlineReason, ...problems]
  }

  function active(): boolean { return source.kind !== 'personal' && !personalChosen }
  function dshHome(): string { return join(root, 'dsh') }

  function serverSession(): ServerSession | undefined {
    return source.kind === 'server' ? session : undefined
  }

  async function openServerSession(): Promise<ServerSession | undefined> {
    if (session !== undefined || source.kind !== 'server') return serverSession()
    const { enrollment } = source
    const secrets = await options.secrets()
    session ??= new ServerSession({
      enrollment,
      home: root,
      secrets,
      openBrowser: options.openBrowser,
      clientVersion: options.clientVersion,
      chinese: options.chinese,
      fetchImpl: options.fetchImpl,
      callbackPage: callbackPage(),
    })
    return session
  }

  function callbackPage() {
    return {
      done: zh('登录成功', 'Signed in'),
      doneDetail: zh('DSH Desktop Pro 已回到前台，可以关闭这个页面了。', 'DSH Desktop Pro is back in front. You can close this tab.'),
      failed: zh('登录没有完成', 'Sign-in did not complete'),
      failedDetail: zh('请回到 DSH Desktop Pro 重新登录。', 'Return to DSH Desktop Pro and sign in again.'),
      working: zh('正在完成登录…', 'Finishing sign-in…'),
      workingDetail: zh('正在确认账号并登记这台设备，请稍候。', 'Confirming your account and enrolling this device…'),
      lang: zh('zh-CN', 'en'),
    }
  }

  function readCache(): CachedState | undefined {
    try {
      const cached = JSON.parse(readFileSync(statePath, 'utf8')) as Partial<CachedState>
      const state = validateDesiredState(cached.state)
      if (!state.ok || typeof cached.receivedAt !== 'number' || (cached.source !== 'file' && cached.source !== 'server')) return undefined
      return { receivedAt: cached.receivedAt, source: cached.source, state: state.value }
    } catch {
      return undefined
    }
  }

  function writeCache(state: DesiredState, from: 'file' | 'server'): void {
    mkdirSync(root, { recursive: true, mode: 0o700 })
    const temporary = statePath + '.' + String(process.pid) + '.tmp'
    // The document can carry credentials; the cache is private to this user.
    writeFileSync(temporary, JSON.stringify({ receivedAt: Date.now(), source: from, state } satisfies CachedState) + '\n', { mode: 0o600 })
    renameSync(temporary, statePath)
  }

  /**
   * Cache a fetched document unless it is older than what this source already
   * holds. `ignored` means the cache was left alone — callers must not apply
   * the rejected document to disk.
   */
  function accept(state: DesiredState, from: 'file' | 'server'): 'accepted' | 'unchanged' | 'ignored' {
    const cached = readCache()
    if (cached !== undefined && cached.source === from && cached.state.organization.id === state.organization.id
      && state.revision < cached.state.revision) {
      options.log('[enterprise] ignored revision ' + String(state.revision) + ' older than ' + String(cached.state.revision))
      return 'ignored'
    }
    const stripIssuedAt = (doc: DesiredState): string => JSON.stringify({ ...doc, issuedAt: '' })
    const changed = cached === undefined || stripIssuedAt(cached.state) !== stripIssuedAt(state)
    writeCache(state, from)
    if (state.allowPersonal === false) rmSync(personalChoicePath, { force: true })
    return changed ? 'accepted' : 'unchanged'
  }

  interface RetiredNotice { reason: string; kind: 'retired' | 'sign-in-required' }

  function readRetiredNotice(): RetiredNotice | undefined {
    try {
      const parsed = JSON.parse(readFileSync(retiredNoticePath, 'utf8')) as Partial<RetiredNotice> | null
      if (typeof parsed?.reason !== 'string' || parsed.reason === '') return undefined
      if (parsed.kind !== 'retired' && parsed.kind !== 'sign-in-required') return undefined
      return { reason: parsed.reason, kind: parsed.kind }
    } catch {
      return undefined
    }
  }

  function writeRetiredNotice(reason: string, kind: 'retired' | 'sign-in-required'): void {
    mkdirSync(root, { recursive: true, mode: 0o700 })
    const temporary = retiredNoticePath + '.' + String(process.pid) + '.tmp'
    writeFileSync(temporary, JSON.stringify({ reason, kind } satisfies RetiredNotice) + '\n', { mode: 0o600 })
    renameSync(temporary, retiredNoticePath)
  }

  function clearRetiredNotice(): void {
    rmSync(retiredNoticePath, { force: true })
  }

  /** Remove everything this organisation put on the machine. */
  async function wipe(reason: string, notice?: RetiredNotice): Promise<void> {
    options.log('[enterprise] removing managed configuration: ' + reason)
    const cached = readCache()
    const pluginProblems = await removeManagedPlugins(dshHome(), options.runPluginCommand, {
      chinese: options.chinese,
      registries: cached === undefined ? [] : pluginRegistries(cached.state),
    }).catch((error: unknown) => [errorDetail(error)])
    for (const problem of pluginProblems) options.log('[enterprise] ' + problem)
    removeManagedConfiguration({ dshHome: dshHome() })
    rmSync(statePath, { force: true })
    if (notice !== undefined) writeRetiredNotice(notice.reason, notice.kind)
    else clearRetiredNotice()
    const current = serverSession()
    if (current !== undefined) {
      await current.signOut()
      current.forgetDevice()
    }
  }

  /** Decide whether the runtime may start, signing in first when asked to. */
  async function prepare(interactive: boolean, signal?: AbortSignal): Promise<Readiness> {
    problems = []
    backOnline()
    if (source.kind === 'personal' || !active()) return { kind: 'ready' }
    if (source.kind === 'invalid') {
      return {
        kind: 'blocked',
        title: zh('企业配置无效', 'The organisation configuration is invalid'),
        reason: invalidSourceProblem(),
      }
    }
    if (source.kind === 'file') {
      if (source.state.wipe === true) {
        await wipe('the managed file asks for removal')
        return { kind: 'blocked', title: zh('此设备已停用', 'This device was retired'), reason: zh('IT 管理员已移除这台设备的企业配置。', 'Your IT administrator removed the organisation configuration from this device.') }
      }
      accept(source.state, 'file')
      return { kind: 'ready' }
    }
    const organization = organizationName() ?? source.enrollment.organization.name
    const personalAllowed = isPersonalAllowed()
    const gate = { organization, server: source.enrollment.server, personalAllowed }
    const notice = readRetiredNotice()
    let signInReason = notice?.reason
    let signInReasonKind = notice?.kind
    if (!interactive && !existsSync(join(root, LOCAL_SESSION_FILE))) {
      return { kind: 'sign-in', ...gate, ...signInReason !== undefined && { reason: signInReason, reasonKind: signInReasonKind } }
    }
    const current = await openServerSession()
    if (current === undefined) return { kind: 'ready' }
    for (let attempt = 0; attempt < 2; attempt += 1) {
      if (!current.isSignedIn()) {
        if (!interactive) {
          return { kind: 'sign-in', ...gate, ...signInReason !== undefined && { reason: signInReason, reasonKind: signInReasonKind } }
        }
        try {
          await current.signIn(signal)
          options.focusApp?.()
        } catch (error) {
          return { kind: 'sign-in', ...gate, reason: error instanceof Error ? error.message : String(error) }
        }
      }
      try {
        const state = await current.fetchDesiredState()
        lastCheckedAt = Date.now()
        if (state.wipe === true) {
          const reason = zh('你的账号或这台设备已被管理员停用，请联系 IT。', 'Your account or this device has been disabled by your administrator. Please contact IT.')
          await wipe('the server retired this device', { reason, kind: 'retired' })
          return { kind: 'blocked', title: zh('此设备已停用', 'This device was retired'), reason }
        }
        accept(state, 'server')
        clearRetiredNotice()
        return { kind: 'ready' }
      } catch (error) {
        if (!(error instanceof SessionError)) throw error
        if (error.kind === 'sign-in-required') {
          signInReason = error.message
          signInReasonKind = 'sign-in-required'
          continue
        }
        if (error.kind === 'device-revoked') {
          await wipe('the server revoked this device', { reason: error.message, kind: 'retired' })
          return { kind: 'blocked', title: zh('此设备已停用', 'This device was retired'), reason: error.message }
        }
        const cached = readCache()
        if (cached !== undefined && cached.source === 'server' && usableOffline(cached.state, cached.receivedAt, Date.now())) {
          wentOffline(error)
          return { kind: 'ready' }
        }
        return {
          kind: 'blocked',
          title: zh('无法连接企业服务', 'Cannot reach the organisation server'),
          reason: explainSyncFailure(error),
          personalAllowed: isPersonalAllowed(),
        }
      }
    }
    return { kind: 'sign-in', ...gate, ...signInReason !== undefined && { reason: signInReason, reasonKind: signInReasonKind } }
  }

  /** The launcher request for a managed spawn, or undefined in personal mode. */
  function launchRequest(): string | undefined {
    if (!active() || (source.kind !== 'file' && source.kind !== 'server')) return undefined
    if (readCache() === undefined) return undefined
    const policyPluginPath = options.policyPluginPath()
    const request: ManagedBootRequest = { home: dshHome(), statePath, ...policyPluginPath !== undefined && { policyPluginPath } }
    return JSON.stringify(request)
  }

  async function report(state: DesiredState, result: 'applied' | 'partial' | 'failed'): Promise<void> {
    const current = serverSession()
    if (current === undefined) return
    const agentRuntime = options.agentRuntimeReport?.()
    const agentRuntimeJson = agentRuntime !== undefined ? JSON.stringify(agentRuntime) : ''
    const statusReport: StatusReport = {
      revision: state.revision,
      result,
      problems: knownProblems().slice(0, 20),
      clientVersion: options.clientVersion,
      appliedAt: new Date().toISOString(),
      ...options.dshVersion() !== undefined && { dshVersion: options.dshVersion() },
      ...agentRuntime !== undefined && { agentRuntime },
    }
    try {
      await current.reportStatus(statusReport)
      if (agentRuntimeJson !== '') lastReportedAgentRuntimeJson = agentRuntimeJson
    } catch (error) {
      options.log('[enterprise] status report failed: ' + (error instanceof Error ? error.message : String(error)))
    }
  }

  function reportAgentRuntimeChange(): void {
    if (stopped || source.kind !== 'server' || !active()) return
    const cached = readCache()
    if (cached === undefined) return
    const agentRuntime = options.agentRuntimeReport?.()
    if (agentRuntime === undefined) return
    if (agentRuntime.pythonKind === 'installing' || agentRuntime.integrity === 'checking') return
    const json = JSON.stringify(agentRuntime)
    if (json === lastReportedAgentRuntimeJson) return
    if (reportingAgentRuntime) {
      pendingAgentRuntimeReport = true
      return
    }
    reportingAgentRuntime = true
    void report(cached.state, problems.length === 0 ? 'applied' : 'partial').finally(() => {
      reportingAgentRuntime = false
      if (pendingAgentRuntimeReport) {
        pendingAgentRuntimeReport = false
        reportAgentRuntimeChange()
      }
    })
  }

  /** Apply a document to the serving runtime's files, then its plugin packages. */
  async function applyLive(state: DesiredState): Promise<'applied' | 'partial'> {
    const policyPluginPath = options.policyPluginPath()
    const result = applyDesiredState(state, { dshHome: dshHome(), ...policyPluginPath !== undefined && { policyPluginPath }, chinese: options.chinese })
    const pluginProblems = await syncManagedPlugins(state, dshHome(), options.runPluginCommand, {
      chinese: options.chinese,
      registries: pluginRegistries(state),
    })
    if (pluginProblems.length > 0 && result.problems.length === 0) {
      pluginSyncFailures += 1
      const base = options.pluginRetryBaseMs ?? 5 * 60_000
      nextPluginRetryAt = Date.now() + Math.min(30 * 60_000, base * 2 ** (pluginSyncFailures - 1))
    } else if (pluginProblems.length === 0) {
      pluginSyncFailures = 0
      nextPluginRetryAt = 0
    }
    problems = [...result.problems, ...pluginProblems]
    lastApplication = { revision: state.revision, applied: problems.length === 0 }
    for (const problem of problems) options.log('[enterprise] ' + problem)
    await report(state, problems.length === 0 ? 'applied' : 'partial')
    await uploadDenials()
    options.onStatusChanged?.()
    return problems.length === 0 ? 'applied' : 'partial'
  }

  /**
   * Hand the policy plugin's refused calls to the organisation's audit log.
   * The file is moved aside first, so calls refused during the upload are kept
   * for the next one; a failed upload puts the batch back. File mode has no
   * server: only the newest records are kept, for the diagnostics bundle.
   */
  async function uploadDenials(): Promise<void> {
    const file = join(dshHome(), DENIAL_LOG_FILE)
    if (!existsSync(file)) return
    const current = serverSession()
    if (current === undefined) {
      try {
        const lines = readFileSync(file, 'utf8').split('\n').filter(Boolean)
        if (lines.length > 500) writeFileSync(file, lines.slice(-200).join('\n') + '\n', { mode: 0o600 })
      } catch { /* diagnostics only */ }
      return
    }
    if (!current.isSignedIn()) return
    const sending = file + '.sending'
    try { renameSync(file, sending) } catch { return }
    const lines = readFileSync(sending, 'utf8').split('\n').filter(Boolean)
    const events: AuditEventInput[] = []
    for (const line of lines.slice(-500)) {
      try {
        const record = JSON.parse(line) as { at?: unknown; tool?: unknown }
        if (typeof record.tool === 'string') events.push({ at: typeof record.at === 'string' ? record.at : new Date().toISOString(), action: 'tool.denied', target: record.tool.slice(0, 120), detail: { tool: record.tool.slice(0, 120) } })
      } catch { /* a torn line */ }
    }
    try {
      for (let index = 0; index < events.length; index += 100) await current.sendAudit(events.slice(index, index + 100))
      rmSync(sending, { force: true })
    } catch (error) {
      options.log('[enterprise] denial upload failed: ' + (error instanceof Error ? error.message : String(error)))
      try { appendFileSync(file, readFileSync(sending, 'utf8'), { mode: 0o600 }); rmSync(sending, { force: true }) } catch { /* next time */ }
    }
  }

  /**
   * Before the runtime starts: install required plugins (and remove blocked
   * ones) with the bundled CLI, so they are there when the window opens. Only
   * when the profile already exists — on the very first start the runtime
   * creates it, and the same sync then runs once it is serving.
   */
  async function beforeLaunch(onProgress: (message: string) => void): Promise<void> {
    if (!active()) return
    const cached = readCache()
    if (cached === undefined || !existsSync(join(dshHome(), 'profiles', WEB_PROFILE, 'package.json'))) return
    const plan = planPluginSync(cached.state, dshHome())
    if (plan.install.length === 0 && plan.remove.length === 0) return
    onProgress(plan.install.length > 0
      ? zh('正在安装组织要求的插件…', 'Installing plugins your organisation requires…')
      : zh('正在同步组织插件…', 'Syncing plugins for your organisation…'))
    const pluginProblems = await syncManagedPlugins(cached.state, dshHome(), options.runPluginCommand, {
      chinese: options.chinese,
      registries: pluginRegistries(cached.state),
    })
    for (const problem of pluginProblems) options.log('[enterprise] ' + problem)
  }

  /** The runtime is serving: finish what the launcher cannot do, and report. */
  async function afterRuntimeReady(): Promise<void> {
    if (!active()) return
    const cached = readCache()
    if (cached === undefined) return
    await applyLive(cached.state)
  }

  /** Server mode: look for a newer document now and then. */
  function startPolling(onRetired: (readiness: Readiness) => void): void {
    if (source.kind !== 'server' || !active() || pollTimer !== undefined) return
    const { enrollment } = source
    let activeTick: Promise<SyncOutcome> | undefined
    let retired = false
    let retiringPromise: Promise<void> | undefined
    let reportingActivity = false

    const retireOnce = async (run: () => Promise<void>): Promise<void> => {
      if (retiringPromise !== undefined) {
        await retiringPromise
        return
      }
      if (retired) return
      retiringPromise = (async () => {
        retired = true
        await run()
      })()
      await retiringPromise
    }

    const handleTerminalSessionError = (error: SessionError): Promise<void> => retireOnce(async () => {
      if (error.kind === 'device-revoked') {
        await wipe('the server revoked this device', { reason: error.message, kind: 'retired' })
        onRetired({ kind: 'blocked', title: zh('此设备已停用', 'This device was retired'), reason: error.message })
      } else {
        writeRetiredNotice(error.message, 'sign-in-required')
        onRetired({ kind: 'sign-in', organization: organizationName() ?? enrollment.organization.name, server: enrollment.server, personalAllowed: isPersonalAllowed(), reason: error.message, reasonKind: 'sign-in-required' })
      }
    })

    const runTick = async (): Promise<SyncOutcome> => {
      const current = serverSession()
      if (current === undefined || !current.isSignedIn() || retired) return 'unavailable'
      try {
        const state = await current.fetchDesiredState()
        backOnline()
        lastCheckedAt = Date.now()
        if (state.wipe === true) {
          await retireOnce(async () => {
            const reason = zh('你的账号或这台设备已被管理员停用，请联系 IT。', 'Your account or this device has been disabled by your administrator. Please contact IT.')
            await wipe('the server retired this device', { reason, kind: 'retired' })
            onRetired({ kind: 'blocked', title: zh('此设备已停用', 'This device was retired'), reason })
          })
          return 'applied'
        }
        const outcome = accept(state, 'server')
        if (outcome === 'ignored') return 'unchanged'
        const changed = outcome === 'accepted'
        if (changed || (lastApplication !== undefined && lastApplication.revision < state.revision)) {
          pluginSyncFailures = 0
          nextPluginRetryAt = 0
        }
        // A partial application is retried even when the revision is unchanged:
        // otherwise one unavailable registry or locked file would wait for the next organisational edit.
        // An older revision is a replay or a rollback and is not applied; `changed`
        // still covers a same-revision rewrite.
        if (changed || lastApplication === undefined || lastApplication.revision < state.revision || (!lastApplication.applied && Date.now() >= nextPluginRetryAt)) {
          return await applyLive(state)
        }
        return 'unchanged'
      } catch (error) {
        if (error instanceof SessionError && (error.kind === 'device-revoked' || error.kind === 'sign-in-required')) {
          await handleTerminalSessionError(error)
        } else {
          wentOffline(error)
          options.log('[enterprise] refresh failed: ' + (error instanceof Error ? error.message : String(error)))
        }
        return 'failed'
      }
    }
    const tick = (): Promise<SyncOutcome> => {
      activeTick ??= runTick().finally(() => { activeTick = undefined })
      return activeTick
    }
    pollTick = tick
    pollTimer = setInterval(() => { void tick() }, options.pollIntervalMs ?? POLL_INTERVAL_MS)
    pollTimer.unref()
    const activityInterval = options.activityIntervalMs ?? ACTIVITY_REPORT_INTERVAL_MS
    const checkPeriod = Math.min(ACTIVITY_CHECK_INTERVAL_MS, activityInterval)
    activityTimer = setInterval(() => {
      void (async () => {
        if (stopped || retired || screenLocked || suspended || reportingActivity) return
        const current = serverSession()
        if (current === undefined || !current.isSignedIn()) return
        const now = Date.now()
        if (now - lastActivityReportedAt < activityInterval) return
        reportingActivity = true
        try {
          if (options.isSystemLocked?.() === true) return
          const idleSeconds = options.systemIdleSeconds?.()
          const systemActive = idleSeconds !== undefined && idleSeconds < SYSTEM_IDLE_ACTIVE_THRESHOLD_S
          const interactedRecently = lastInteractionAt > lastActivityReportedAt
          if (!systemActive && !interactedRecently) return
          await current.reportActivity()
          lastActivityReportedAt = Date.now()
        } catch (error) {
          if (error instanceof SessionError && (error.kind === 'device-revoked' || error.kind === 'sign-in-required')) {
            await handleTerminalSessionError(error)
          }
        } finally {
          reportingActivity = false
        }
      })()
    }, checkPeriod)
    activityTimer.unref()
    void watchLoop(tick, handleTerminalSessionError)
  }

  /**
   * Server push, as a long poll: the server answers as soon as the
   * organisation's configuration changes (or this device or person is
   * retired), and the client fetches at once. The five-minute timer above
   * stays as the fallback when the long poll cannot get through.
   */
  async function watchLoop(tick: () => Promise<SyncOutcome>, onTerminalError: (error: SessionError) => Promise<void>): Promise<void> {
    let failures = 0
    while (!stopped) {
      const current = serverSession()
      const revision = readCache()?.state.revision
      if (current === undefined || !current.isSignedIn() || revision === undefined) {
        await new Promise(resolve => setTimeout(resolve, options.offlineRetryBaseMs ?? 30_000).unref())
        continue
      }
      const wasOffline = offlineReason !== undefined
      try {
        const answer = await current.watch(revision)
        if (wasOffline || answer.changed) {
          const outcome = await tick()
          if (outcome === 'failed') {
            failures += 1
            const base = options.offlineRetryBaseMs ?? OFFLINE_RETRY_BASE_MS
            const max = options.offlineRetryMaxMs ?? OFFLINE_RETRY_MAX_MS
            const delay = Math.min(max, base * 2 ** Math.min(failures - 1, 3))
            await new Promise(resolve => setTimeout(resolve, delay).unref())
            continue
          }
          failures = 0
        } else {
          failures = 0
          // Either answer means the server was reached and the document is current.
          backOnline()
          lastCheckedAt = Date.now()
          await uploadDenials()
        }
      } catch (error) {
        failures += 1
        if (error instanceof SessionError && (error.kind === 'device-revoked' || error.kind === 'sign-in-required')) {
          await onTerminalError(error)
          return
        }
        const unsupportedWatch = error instanceof SessionError && /HTTP 404\b/.test(error.message)
        if (!unsupportedWatch) wentOffline(error)
        const base = options.offlineRetryBaseMs ?? OFFLINE_RETRY_BASE_MS
        const max = options.offlineRetryMaxMs ?? OFFLINE_RETRY_MAX_MS
        const delay = unsupportedWatch
          ? Math.min(300_000, 15_000 * 2 ** Math.min(failures, 4))
          : Math.min(max, base * 2 ** Math.min(failures - 1, 3))
        await new Promise(resolve => setTimeout(resolve, delay).unref())
      }
    }
  }

  /** Resume from sleep (and tests): run the poll now rather than within 5 minutes. */
  function checkNow(): Promise<SyncOutcome> {
    nextPluginRetryAt = 0
    return pollTick?.() ?? Promise.resolve('unavailable')
  }

  /** Enterprise mode fixes how the runtime is chosen and where its data lives. */
  function overlaySettings(settings: ClientSettings): ClientSettings {
    if (!active()) return settings
    const fixed: ClientSettings = { ...settings, connectionMode: 'smart', smartRuntimes: ['bundled'], dshDataMode: 'isolated' }
    Reflect.deleteProperty(fixed, 'serverUrl')
    return fixed
  }

  function summarizePolicy(state: DesiredState | undefined): EnterpriseStatus['policy'] {
    if (state === undefined) return undefined
    const models: string[] = []
    let defaultModel: string | undefined
    if (state.models !== undefined) {
      for (const [providerKey, route] of Object.entries(state.models.providers)) {
        for (const model of route.models) {
          const label = typeof model.name === 'string' && model.name !== '' ? model.name : model.id
          if (!models.includes(label)) models.push(label)
          if (state.models.default !== undefined && state.models.default.provider === providerKey && state.models.default.model === model.id) {
            defaultModel = label
          }
        }
      }
      if (state.models.default !== undefined && defaultModel === undefined) defaultModel = state.models.default.model
    }
    const pinnedPlatforms = Object.keys(state.agentRuntime?.packages ?? {})
    return {
      models,
      ...defaultModel !== undefined && { defaultModel },
      deniedTools: [...(state.tools?.deny ?? [])],
      ...state.agentRuntime?.python !== undefined && { agentRuntimePython: state.agentRuntime.python },
      ...pinnedPlatforms.length > 0 && { agentRuntimePinnedPlatforms: pinnedPlatforms },
    }
  }

  function organizationName(cached: CachedState | undefined = readCache()): string | undefined {
    if (source.kind === 'server') {
      return cached !== undefined && cached.state.organization.id === source.enrollment.organization.id
        ? cached.state.organization.name
        : source.enrollment.organization.name
    }
    return source.kind === 'file' ? source.state.organization.name : undefined
  }

  function status(): EnterpriseStatus {
    if (personalChosen) return { mode: 'personal', problems: [], ...personalOption() !== undefined && { available: personalOption() }, ...joined && { joined: true } }
    if (source.kind === 'personal') return { mode: 'personal', problems: [], joinable: true }
    const cached = readCache()
    const organization = organizationName(cached)
    const policy = summarizePolicy(cached?.state)
    return {
      mode: source.kind,
      ...organization !== undefined && { organization },
      ...source.kind === 'file' && { signed: source.signed },
      ...session?.user()?.name !== undefined && { user: session.user()?.name },
      ...cached !== undefined && { revision: cached.state.revision, receivedAt: cached.receivedAt },
      offline: offlineReason !== undefined,
      problems: source.kind === 'invalid' ? [invalidSourceProblem()] : knownProblems(),
      ...session !== undefined && { credentialProtection: session.credentialProtection() },
      ...lastCheckedAt !== undefined && { lastCheckedAt },
      ...source.kind === 'file' && { managedFile: join(source.dir, 'managed.json') },
      ...isPersonalAllowed() && { personalAllowed: true },
      ...joined && { joined: true },
      ...policy !== undefined && { policy },
      ...cached?.state.branding !== undefined && { branding: cached.state.branding },
      ...cached?.state.updates !== undefined && { updates: {
        feedManaged: cached.state.updates.feedUrl !== undefined,
        ...cached.state.updates.autoCheck !== undefined && { autoCheck: cached.state.updates.autoCheck },
        ...cached.state.updates.force !== undefined && { force: cached.state.updates.force },
        ...cached.state.updates.minVersion !== undefined && { minVersion: cached.state.updates.minVersion },
      } },
    }
  }

  /** Summary safe to hand to IT: names of things, never their values. */
  function diagnostics(): Record<string, unknown> {
    const cached = readCache()
    const state = cached?.state
    const currentStatus = status()
    return {
      ...currentStatus,
      problems: currentStatus.problems.map(redactMarketTokens),
      managedDir: options.managedDir,
      dshHome: active() ? dshHome() : undefined,
      server: source.kind === 'server' ? source.enrollment.server : undefined,
      deviceId: session?.deviceId(),
      document: state === undefined ? undefined : {
        revision: state.revision,
        issuedAt: state.issuedAt,
        source: state.source,
        modelRoutes: Object.keys(state.models?.providers ?? {}),
        credentialNames: Object.keys(state.credentials ?? {}),
        pluginIndexes: state.plugins?.indexes?.map(redactMarketTokens),
        pluginRegistry: state.plugins?.registry === undefined ? undefined : redactMarketTokens(state.plugins.registry),
        pluginFallbackRegistries: state.plugins?.fallbackRegistries?.map(redactMarketTokens),
        requiredPlugins: state.plugins?.required?.map(plugin => plugin.spec),
        blockedPlugins: state.plugins?.blocked,
        skills: state.skills?.map(skill => skill.name),
        mcps: state.mcp?.map(server => server.name),
        deniedTools: state.tools?.deny,
        agentRuntime: state.agentRuntime === undefined ? undefined : {
          python: state.agentRuntime.python ?? 'bundled',
          packages: Object.fromEntries(
            Object.entries(state.agentRuntime.packages ?? {}).map(([plat, spec]) => [
              plat,
              {
                sha256: spec?.sha256,
                ...spec?.url !== undefined && { urlHost: (() => { try { return new URL(spec.url).host } catch { return 'invalid' } })() },
              },
            ]),
          ),
        },
      },
    }
  }

  /** The organisation's skill library as this person sees it (server mode, signed in). */
  async function companySkills(): Promise<CompanySkill[]> {
    const current = serverSession()
    if (!active() || current?.isSignedIn() !== true) throw new Error(zh('登录企业账号后才能查看公司 Skill', 'Sign in to your organisation to see company skills'))
    return current.listSkills()
  }

  /** Install or remove one optional skill, then apply the new document right away. */
  async function setCompanySkill(id: string, installed: boolean): Promise<CompanySkillUpdate> {
    const current = serverSession()
    if (!active() || current?.isSignedIn() !== true) throw new Error(zh('登录企业账号后才能安装公司 Skill', 'Sign in to your organisation to install company skills'))
    const skills = await current.setSkill(id, installed)
    const outcome = await checkNow()
    // The server write succeeds before the local sync. The settings UI must not
    // call that "ready": only a clean application of the revision carrying the
    // subscription makes the skill available in a new conversation.
    const cached = readCache()
    const reflected = cached !== undefined && ((cached.state.skills ?? []).some(skill => skill.name === id) === installed)
    // 'unchanged' is only returned when the current revision already applied
    // cleanly, so both outcomes mean the subscription is in effect locally.
    const syncedNow = outcome === 'applied' || outcome === 'unchanged'
    return { skills, synced: reflected && syncedNow }
  }

  /** The organisation's MCP library as this person sees it (server mode, signed in). */
  async function companyMcps(): Promise<CompanyMcpServer[]> {
    const current = serverSession()
    if (!active() || current?.isSignedIn() !== true) throw new Error(zh('登录企业账号后才能查看公司 MCP', 'Sign in to your organisation to see company MCP servers'))
    return current.listMcps()
  }

  /** Enable or disable one optional MCP server, then apply the new document right away. */
  async function setCompanyMcp(id: string, installed: boolean): Promise<CompanyMcpUpdate> {
    const current = serverSession()
    if (!active() || current?.isSignedIn() !== true) throw new Error(zh('登录企业账号后才能安装公司 MCP', 'Sign in to your organisation to install company MCP servers'))
    const mcps = await current.setMcp(id, installed)
    const outcome = await checkNow()
    // As with skills, the server write is not enough: the signed revision must
    // reach the managed profile before a new conversation can use the server.
    const cached = readCache()
    const reflected = cached !== undefined && ((cached.state.mcp ?? []).some(server => server.name === id) === installed)
    const syncedNow = outcome === 'applied' || outcome === 'unchanged'
    return { mcps, synced: reflected && syncedNow }
  }

  /**
   * Sign out. For an organisation the person joined themselves this is also
   * leaving: the enrollment goes, and the next start is personal use again.
   * The organisation's sessions stay in its data home.
   */
  async function signOut(): Promise<void> {
    if (source.kind !== 'server') return
    const current = existsSync(join(root, LOCAL_SESSION_FILE)) ? await openServerSession() : serverSession()
    if (current !== undefined) await current.leave().catch(() => undefined)
    await wipe(joined ? 'the person left the organisation' : 'the person signed out')
    session = undefined
    if (joined) {
      rmSync(joinedPath, { force: true })
      rmSync(personalChoicePath, { force: true })
    }
  }

  /**
   * Join an organisation from the client's settings, on a machine IT does not
   * manage. The person signs in first, in their own browser; only then does
   * the server hand over the organisation's keys, and only then is anything
   * written. `confirm` is asked between finding the server and opening the
   * browser, with the organisation's name. The caller restarts on success.
   */
  async function joinOrganisation(input: string, confirm: (organization: string, server: string, check: JoinCheck) => Promise<boolean>): Promise<JoinResult> {
    if (source.kind !== 'personal') return { ok: false, error: zh('这台电脑已经由组织管理', 'This computer is already managed by an organisation') }
    const address = parseJoinAddress(input)
    if ('problem' in address) {
      const messages: Record<JoinAddressProblem, string> = {
        'empty': zh('请先填写加入地址', 'Enter the join address first'),
        'invalid': zh('加入地址格式不对。请向管理员/IT 索取完整的加入地址，例如 https://dsh.example.com', 'That is not a valid join address. Ask your administrator/IT for the complete join address, such as https://dsh.example.com'),
        'bad-code': zh('加入地址末尾的校验码不完整。请向管理员/IT 索取完整的加入地址。', 'The check code at the end of the address is incomplete. Ask your administrator/IT for the complete join address.'),
        'needs-code': zh('这是 HTTP 地址：请向管理员/IT 索取完整的加入地址（末尾带 #key= 校验码）。', 'This is an HTTP address: ask your administrator/IT for the complete join address (it ends with #key= and a check code).'),
      }
      return { ok: false, error: messages[address.problem] }
    }
    const { server, fingerprint } = address
    const checkCodeMismatch = (): string => zh(
      '组织公钥和加入地址里的校验码对不上。可能是地址抄错了、组织换过公钥，也可能有人冒充这个服务端；请向管理员/IT 索取新的完整加入地址。',
      'The organisation\'s keys do not match the check code in the join address. The address may be mistyped or out of date after a key change, or someone may be posing as this server; ask your administrator/IT for a new complete join address.')
    let organization: { id: string; name: string }
    let discoveredFingerprint: string | undefined
    try {
      const discovered = await discoverServer(server, options.fetchImpl ?? fetch, options.chinese)
      organization = discovered.organization
      discoveredFingerprint = discovered.keyFingerprint
    } catch (error) {
      return {
        ok: false,
        error: error instanceof SessionError ? error.message : zh(
          '无法连接这个企业服务器。请检查网络或公司 VPN 后重试；如果仍然失败，请联系管理员/IT。',
          'This organisation server cannot be reached. Check your network or company VPN and try again; if it still fails, contact your administrator/IT.') + ' (' + errorDetail(error) + ')',
      }
    }
    if (fingerprint !== undefined && discoveredFingerprint !== undefined && discoveredFingerprint !== fingerprint) {
      return { ok: false, error: checkCodeMismatch() }
    }
    if (!await confirm(organization.name, server, { checked: fingerprint !== undefined, plainHttp: server.startsWith('http:') })) return { ok: false, cancelled: true }
    let secrets: SecretCodec
    try {
      secrets = await options.secrets()
    } catch (error) {
      return { ok: false, error: zh('企业登录已暂停。', 'Organisation sign-in is paused. ') + errorDetail(error) }
    }
    const trial = new ServerSession({
      // Keys are not known yet; nothing signed is verified before fetchEnrollment.
      enrollment: { schema: ENROLLMENT_SCHEMA, version: 1, server, organization, keys: [] },
      home: root,
      secrets,
      openBrowser: options.openBrowser,
      clientVersion: options.clientVersion,
      chinese: options.chinese,
      fetchImpl: options.fetchImpl,
      callbackPage: callbackPage(),
    })
    try {
      await trial.signIn()
      options.focusApp?.()
      const enrollment = await trial.fetchEnrollment()
      if (fingerprint !== undefined && keyFingerprint(enrollment.keys) !== fingerprint) {
        throw new SessionError('invalid-response', checkCodeMismatch())
      }
      mkdirSync(root, { recursive: true, mode: 0o700 })
      const temporary = joinedPath + '.' + String(process.pid) + '.tmp'
      writeFileSync(temporary, JSON.stringify(enrollment, undefined, 2) + '\n', { mode: 0o600 })
      renameSync(temporary, joinedPath)
      rmSync(personalChoicePath, { force: true })
      clearRetiredNotice()
      options.log('[enterprise] joined ' + enrollment.organization.id + ' at ' + server)
      return { ok: true, organization: enrollment.organization.name }
    } catch (error) {
      // Leave nothing half-joined: mark any newly registered server device as left, then clear local credentials.
      await trial.leave().catch(() => undefined)
      await trial.signOut().catch(() => undefined)
      trial.forgetDevice()
      if (error instanceof SessionError && error.kind === 'cancelled') return { ok: false, cancelled: true, error: zh('登录没有完成。请重新登录。', 'Sign-in did not complete. Sign in again.') }
      return { ok: false, error: explainJoinFailure(error) }
    }
  }

  function managedUpdates(): DesiredState['updates'] | undefined {
    if (!active()) return undefined
    const cached = readCache()
    if (cached !== undefined) return cached.state.updates
    // File-mode documents are already on disk; the first session has no cache yet.
    return source.kind === 'file' ? source.state.updates : undefined
  }

  function agentRuntimePolicy(): DesiredState['agentRuntime'] | undefined {
    if (!active()) return undefined
    const cached = readCache()
    if (cached !== undefined) return cached.state.agentRuntime
    return source.kind === 'file' ? source.state.agentRuntime : undefined
  }

  /** Both enterprise and personal modes default to auto (local-first). */
  function pythonMode(): 'bundled' | 'local-first' {
    if (!active()) return 'local-first'
    return agentRuntimePolicy()?.python ?? 'local-first'
  }

  /** The organisation's name when this machine lets the person opt out to personal mode. */
  function personalOption(): string | undefined {
    if (!isPersonalAllowed()) return undefined
    return organizationName()
  }

  /**
   * Switch modes on an enrolled machine that allows it. The caller restarts:
   * which runtime, data home and policy apply is decided once at start-up.
   * The organisation's data home is left as it is, so coming back is quick.
   */
  async function choosePersonal(personal: boolean): Promise<boolean> {
    if (!isPersonalAllowed()) return false
    if (personal) {
      // Tell the console, so the device does not just look abandoned. Best effort.
      const current = serverSession()
      if (current?.isSignedIn() === true) {
        await Promise.race([
          current.sendAudit([{ at: new Date().toISOString(), action: 'mode.personal' }]).catch(() => undefined),
          new Promise(resolve => setTimeout(resolve, 5_000)),
        ])
      }
      mkdirSync(root, { recursive: true, mode: 0o700 })
      writeFileSync(personalChoicePath, JSON.stringify({ chosenAt: new Date().toISOString() }) + '\n', { mode: 0o600 })
    } else {
      rmSync(personalChoicePath, { force: true })
    }
    return true
  }

  /** The usage limits applying to this person (server mode, signed in). */
  async function companyQuotas(): Promise<QuotaListResponse> {
    const current = serverSession()
    if (!active() || current?.isSignedIn() !== true) return { timeZone: 'UTC', quotas: [] }
    return current.listQuotas()
  }

  return {
    get source() { return source },
    reloadManagedSource, active, dshHome, prepare, launchRequest, afterRuntimeReady, startPolling, checkNow,
    noteUserActivity, setScreenLocked, setSuspended,
    overlaySettings, status, diagnostics, signOut, joinOrganisation, companySkills, setCompanySkill, companyMcps, setCompanyMcp, companyQuotas, managedUpdates, agentRuntimePolicy, pythonMode, reportAgentRuntimeChange, personalOption, choosePersonal, beforeLaunch,
    stop: () => {
      stopped = true
      if (pollTimer !== undefined) clearInterval(pollTimer)
      if (activityTimer !== undefined) clearInterval(activityTimer)
      if (offlineRetryTimer !== undefined) clearTimeout(offlineRetryTimer)
    },
  }
}

export type EnterpriseController = ReturnType<typeof createEnterpriseController>
