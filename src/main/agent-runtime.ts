/**
 * Offline Agent runtime (Python + office libraries) detection, verification,
 * streaming import, integrity checks and tool environment resolution.
 *
 * Intentionally free of any `electron` import so all pure logic, ZIP safety,
 * signing/pinning trust rules, and integrity repair can run in plain Node tests.
 * @module dsh-desktop-pro/agent-runtime
 */

import { createHash, randomBytes } from 'node:crypto'
import { spawn, spawnSync, type SpawnSyncReturns } from 'node:child_process'
import { createWriteStream, closeSync, existsSync, lstatSync, mkdirSync, openSync, readdirSync, readFileSync, readlinkSync, realpathSync, statfsSync, unlinkSync, writeFileSync, chmodSync, type Stats } from 'node:fs'
import { chmod, lstat, mkdir, readdir, readlink, rename, rm, symlink, writeFile } from 'node:fs/promises'
import { basename, dirname, join, posix, resolve, sep, win32 } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  isSignedDocument, verifyDocument, type AgentRuntimePlatform, type AgentRuntimePolicy,
  type AgentRuntimePythonMode, type DeviceAgentRuntimeReport, type PublicKeyRecord,
} from '@dsh-desktop-pro/protocol'
import { AGENT_RUNTIME_PUBLIC_KEYS } from './agent-runtime-keys.ts'
import { MAX_ZIP_ENTRIES, MAX_ZIP_UNCOMPRESSED_BYTES, openZipArchive, sha256File } from './agent-runtime-zip.ts'
import type { CompactExtractTuple } from './agent-runtime-worker.ts'
import type { SecretCodec } from './enterprise/server-session.ts'
import { isSameDirectory, normalizePathEntry } from './runtime-resolution.ts'

export { sha256File }

export const AGENT_RUNTIME_MANIFEST_SCHEMA = 'dsh-desktop-pro/agent-runtime-manifest'
export const AGENT_RUNTIME_MANIFEST_VERSION = 1
export const MAX_DOWNLOAD_ZIP_BYTES = 1024 * 1024 * 1024 // 1 GB
export const MAX_MANIFEST_JSON_BYTES = 16 * 1024 * 1024 // 16 MB

export type RuntimeInstallPhase = 'verifying' | 'downloading' | 'extracting' | 'finalizing'

export interface ImportProgressDetail {
  percent: number
  phase: RuntimeInstallPhase
  doneFiles?: number
  totalFiles?: number
  etaSeconds?: number
}

export type PythonStatus =
  | { kind: 'bundled'; version: string; dir: string }
  | { kind: 'local'; version: string; path: string }
  | { kind: 'placeholder' }
  | {
    kind: 'installing'
    progress: number
    phase?: RuntimeInstallPhase
    doneFiles?: number
    totalFiles?: number
    etaSeconds?: number
  }
  | { kind: 'missing'; enforced: boolean }
  | { kind: 'unsupported' }

export interface AgentToolEnv {
  prepend: string[]
  env: Record<string, string>
  python: PythonStatus
}

export interface AgentRuntimeManifestEntry {
  path: string
  kind: 'file' | 'symlink'
  executable?: boolean
  size: number
  sha256: string
  target?: string
}

export interface AgentRuntimeManifest {
  schema: typeof AGENT_RUNTIME_MANIFEST_SCHEMA
  version: typeof AGENT_RUNTIME_MANIFEST_VERSION
  runtimeVersion: string
  platform: AgentRuntimePlatform
  pythonVersion: string
  abi: string
  builtAt: string
  pythonPackages: Record<string, string>
  nodePackages: Record<string, string>
  entries: AgentRuntimeManifestEntry[]
}

export interface AgentRuntimePinPlatform {
  fileName: string
  sha256: string
  pythonInterpreter: {
    url: string
    sha256: string
    version: string
  }
}

export interface AgentRuntimePin {
  schema: 'dsh-desktop-pro/agent-runtime-pin'
  version: 1
  runtimeVersion: string
  minAllowedVersion: string
  releaseTag: string
  packages: Partial<Record<AgentRuntimePlatform, AgentRuntimePinPlatform>>
}

export type RuntimeTrustKind = 'official-signed' | 'org-pinned'

export interface InstalledRuntimeRecord {
  runtimeVersion: string
  pythonVersion: string
  platform: AgentRuntimePlatform
  zipSha256?: string
  manifestSha256?: string
  manifestSha256Sealed?: string
  trust: RuntimeTrustKind
  sourceKind: 'builtin' | 'builtin-unpacked' | 'system' | 'download' | 'manual'
  sourceHint?: string
  installedAt: string
  belowMinAllowed?: boolean
  hardened?: boolean
  hardenedDir?: string
  preinstalledDir?: string
}

export type RuntimeFetch = (
  url: string,
  init?: { credentials?: 'omit'; redirect?: 'follow'; signal?: AbortSignal },
) => Promise<{
  ok: boolean
  status: number
  headers: { get(name: string): string | null }
  body: { getReader(): { read(): Promise<{ done: boolean; value?: Uint8Array }> } } | null
}>

export interface AgentRuntimeCapabilities {
  word: boolean
  excel: boolean
  ppt: boolean
  pdf: boolean
  data: boolean
}

export interface AgentRuntimeDiagnostics {
  platform?: AgentRuntimePlatform
  supportedPlatform: boolean
  hasBuiltinPack: boolean
  mode: AgentRuntimePythonMode
  enterpriseActive: boolean
  enterpriseEnforced: boolean
  personalPythonSource: 'auto' | 'bundled'
  autoImportDisabled: boolean
  python: PythonStatus
  officeLibraries: 'ready' | 'unavailable' | 'unknown'
  capabilities?: AgentRuntimeCapabilities
  bundledVersion?: string
  installedVersion?: string
  installedPythonVersion?: string
  pinnedVersion?: string
  pinnedSha256?: string
  minAllowedVersion?: string
  trust?: RuntimeTrustKind
  belowMinAllowed?: boolean
  hardened?: boolean
  integrity: 'ok' | 'checking' | 'corrupted' | 'none'
  corruptReason?: string
  repairing: boolean
  lastError?: string
  currentDir?: string
  nodePath?: string
}

export type LocalPythonProbe =
  | { kind: 'found'; version: string; path: string }
  | { kind: 'placeholder' }
  | { kind: 'none' }

export interface RuntimeVersionTuple {
  major: number
  minor: number
  patch: number
  rev: number
}

const RUNTIME_VERSION_RE = /^(\d+)\.(\d+)\.(\d+)-r(\d+)$/
const SHA256_HEX_RE = /^[0-9a-f]{64}$/i

export function normalizePinnedSha256(value: string | undefined): string | undefined {
  if (typeof value !== 'string') return undefined
  const trimmed = value.trim()
  return SHA256_HEX_RE.test(trimmed) ? trimmed.toLowerCase() : undefined
}
const WINDOWS_RESERVED_NAMES = new Set([
  'CON', 'PRN', 'AUX', 'NUL',
  'COM1', 'COM2', 'COM3', 'COM4', 'COM5', 'COM6', 'COM7', 'COM8', 'COM9',
  'LPT1', 'LPT2', 'LPT3', 'LPT4', 'LPT5', 'LPT6', 'LPT7', 'LPT8', 'LPT9',
])

export function parseRuntimeVersion(version: string): RuntimeVersionTuple | undefined {
  const match = RUNTIME_VERSION_RE.exec(version.trim())
  if (match === null) return undefined
  return {
    major: Number(match[1]),
    minor: Number(match[2]),
    patch: Number(match[3]),
    rev: Number(match[4]),
  }
}

export function compareRuntimeVersion(a: string, b: string): number {
  const pa = parseRuntimeVersion(a)
  const pb = parseRuntimeVersion(b)
  if (pa === undefined || pb === undefined) return a.localeCompare(b)
  if (pa.major !== pb.major) return pa.major < pb.major ? -1 : 1
  if (pa.minor !== pb.minor) return pa.minor < pb.minor ? -1 : 1
  if (pa.patch !== pb.patch) return pa.patch < pb.patch ? -1 : 1
  if (pa.rev !== pb.rev) return pa.rev < pb.rev ? -1 : 1
  return 0
}

export function currentAgentPlatform(
  platform: NodeJS.Platform = process.platform,
  arch: string = process.arch,
): AgentRuntimePlatform | undefined {
  if (platform === 'win32' && arch === 'x64') return 'win-x64'
  if (platform === 'darwin' && arch === 'arm64') return 'mac-arm64'
  return undefined
}

export function runtimeBinDir(currentDir: string, platform: NodeJS.Platform = process.platform): string {
  return platform === 'win32' ? join(currentDir, 'python') : join(currentDir, 'python', 'bin')
}

export function runtimePythonExecutable(currentDir: string, platform: NodeJS.Platform = process.platform): string {
  return join(runtimeBinDir(currentDir, platform), platform === 'win32' ? 'python.exe' : 'python3')
}

export function runtimeNodeModulesDir(currentDir: string): string {
  return join(currentDir, 'node_modules')
}

/** Validate a relative POSIX path inside the runtime pack against traversal and OS hazards. */
export function validateManifestEntryPath(entryPath: string, seenLower: Set<string>): string | undefined {
  if (entryPath === '' || entryPath.length > 512) return 'empty or overly long entry path'
  if (entryPath.startsWith('/') || entryPath.endsWith('/') || entryPath.includes('\\')) {
    return 'entry path must be a relative forward-slash file path: ' + entryPath
  }
  if (entryPath.includes(':')) return 'entry path contains colon: ' + entryPath
  for (let i = 0; i < entryPath.length; i++) {
    if (entryPath.charCodeAt(i) < 32) return 'entry path contains control character: ' + entryPath
  }
  const parts = entryPath.split('/')
  for (const part of parts) {
    if (part === '' || part === '.' || part === '..') return 'entry path contains invalid segment: ' + entryPath
    const stem = part.split('.')[0]?.toUpperCase() ?? ''
    if (WINDOWS_RESERVED_NAMES.has(stem)) return 'entry path uses Windows reserved name: ' + entryPath
  }
  const lower = entryPath.toLowerCase()
  if (lower === 'runtime.json') return 'entry path conflicts with runtime.json: ' + entryPath
  if (seenLower.has(lower)) return 'case-insensitive duplicate entry path: ' + entryPath
  seenLower.add(lower)
  return undefined
}

/** Symlinks are forbidden on Windows and must remain inside the pack root on macOS. */
export function validateSymlinkTarget(
  entryPath: string,
  target: string,
  platform: AgentRuntimePlatform,
): string | undefined {
  if (platform === 'win-x64') return 'symlinks are not allowed in Windows runtime packs: ' + entryPath
  if (target === '' || target.startsWith('/') || target.includes('\\') || target.includes('\0')) {
    return 'symlink target must be a relative intra-pack path: ' + entryPath
  }
  const dir = posix.dirname(entryPath)
  const resolved = posix.normalize(dir === '.' ? target : posix.join(dir, target))
  if (resolved === '.' || resolved === '..' || resolved.startsWith('../') || resolved.startsWith('/')) {
    return 'symlink escapes runtime pack root: ' + entryPath + ' -> ' + target
  }
  return undefined
}

export function validateAgentRuntimeManifest(
  raw: unknown,
  expectedPlatform: AgentRuntimePlatform,
): { ok: true; value: AgentRuntimeManifest; totalBytes: number } | { ok: false; reason: string } {
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) {
    return { ok: false, reason: 'manifest must be a JSON object' }
  }
  const doc = raw as Record<string, unknown>
  if (doc['schema'] !== AGENT_RUNTIME_MANIFEST_SCHEMA) return { ok: false, reason: 'invalid manifest schema' }
  if (doc['version'] !== AGENT_RUNTIME_MANIFEST_VERSION) return { ok: false, reason: 'unsupported manifest version' }
  if (typeof doc['runtimeVersion'] !== 'string' || parseRuntimeVersion(doc['runtimeVersion']) === undefined) {
    return { ok: false, reason: 'invalid runtimeVersion' }
  }
  if (doc['platform'] !== expectedPlatform) {
    return { ok: false, reason: `manifest platform ${String(doc['platform'])} does not match ${expectedPlatform}` }
  }
  if (typeof doc['pythonVersion'] !== 'string' || !/^\d+\.\d+\.\d+$/.test(doc['pythonVersion'])) {
    return { ok: false, reason: 'invalid pythonVersion' }
  }
  if (typeof doc['abi'] !== 'string' || doc['abi'] === '') return { ok: false, reason: 'missing abi' }
  if (typeof doc['builtAt'] !== 'string' || doc['builtAt'] === '') return { ok: false, reason: 'missing builtAt' }
  if (!Array.isArray(doc['entries'])) return { ok: false, reason: 'entries must be an array' }
  if (doc['entries'].length === 0 || doc['entries'].length > MAX_ZIP_ENTRIES) {
    return { ok: false, reason: 'manifest entry count out of bounds' }
  }

  const validatePkgMap = (value: unknown, label: string): Record<string, string> | undefined => {
    if (value === null || typeof value !== 'object' || Array.isArray(value)) return undefined
    const out: Record<string, string> = {}
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (typeof v !== 'string') return undefined
      out[k] = v
    }
    void label
    return out
  }
  const pythonPackages = validatePkgMap(doc['pythonPackages'], 'pythonPackages')
  const nodePackages = validatePkgMap(doc['nodePackages'], 'nodePackages')
  if (pythonPackages === undefined || nodePackages === undefined) {
    return { ok: false, reason: 'invalid package maps in manifest' }
  }

  const entries: AgentRuntimeManifestEntry[] = []
  const seenLower = new Set<string>()
  let totalBytes = 0

  for (const item of doc['entries']) {
    if (item === null || typeof item !== 'object' || Array.isArray(item)) {
      return { ok: false, reason: 'manifest entry must be an object' }
    }
    const rec = item as Record<string, unknown>
    const path = rec['path']
    const kind = rec['kind']
    const size = rec['size']
    const sha256 = rec['sha256']
    if (typeof path !== 'string') return { ok: false, reason: 'manifest entry missing path' }
    const pathErr = validateManifestEntryPath(path, seenLower)
    if (pathErr !== undefined) return { ok: false, reason: pathErr }
    if (kind !== 'file' && kind !== 'symlink') return { ok: false, reason: 'invalid entry kind: ' + path }
    if (typeof size !== 'number' || !Number.isInteger(size) || size < 0) {
      return { ok: false, reason: 'invalid entry size: ' + path }
    }
    if (typeof sha256 !== 'string' || !/^[0-9a-f]{64}$/.test(sha256)) {
      return { ok: false, reason: 'invalid entry sha256: ' + path }
    }
    totalBytes += size
    if (totalBytes > MAX_ZIP_UNCOMPRESSED_BYTES) {
      return { ok: false, reason: 'manifest total uncompressed size exceeds 2 GB limit' }
    }
    if (kind === 'symlink') {
      const target = rec['target']
      if (typeof target !== 'string') return { ok: false, reason: 'symlink entry missing target: ' + path }
      const linkErr = validateSymlinkTarget(path, target, expectedPlatform)
      if (linkErr !== undefined) return { ok: false, reason: linkErr }
      entries.push({ path, kind: 'symlink', size, sha256, target })
    } else {
      const executable = rec['executable'] === true
      entries.push({ path, kind: 'file', executable, size, sha256 })
    }
  }

  return {
    ok: true,
    totalBytes,
    value: {
      schema: AGENT_RUNTIME_MANIFEST_SCHEMA,
      version: AGENT_RUNTIME_MANIFEST_VERSION,
      runtimeVersion: doc['runtimeVersion'],
      platform: expectedPlatform,
      pythonVersion: doc['pythonVersion'],
      abi: doc['abi'],
      builtAt: doc['builtAt'],
      pythonPackages,
      nodePackages,
      entries,
    },
  }
}

export function loadPinManifest(pinPath: string): AgentRuntimePin | undefined {
  try {
    if (!existsSync(pinPath)) return undefined
    const parsed = JSON.parse(readFileSync(pinPath, 'utf8')) as Partial<AgentRuntimePin>
    if (parsed.schema !== 'dsh-desktop-pro/agent-runtime-pin' || parsed.version !== 1) return undefined
    if (typeof parsed.runtimeVersion !== 'string' || typeof parsed.minAllowedVersion !== 'string') return undefined
    if (typeof parsed.releaseTag !== 'string' || parsed.packages === undefined) return undefined
    return parsed as AgentRuntimePin
  } catch {
    return undefined
  }
}

function readPathEnv(env: NodeJS.ProcessEnv, platform: NodeJS.Platform): string {
  if (platform !== 'win32') return env['PATH'] ?? ''
  for (const [k, v] of Object.entries(env)) {
    if (k.toUpperCase() === 'PATH' && typeof v === 'string') return v
  }
  return ''
}

export interface DetectPythonDeps {
  platform?: NodeJS.Platform
  env?: NodeJS.ProcessEnv
  excludeDirs?: readonly string[]
  existsSync?: (p: string) => boolean
  lstatSync?: (p: string) => Pick<Stats, 'isSymbolicLink' | 'isFile' | 'size'>
  readlinkSync?: (p: string) => string
  spawnSync?: (cmd: string, args: string[], opts: { encoding: 'utf8'; timeout: number; windowsHide: boolean }) => Pick<SpawnSyncReturns<string>, 'status' | 'stdout' | 'error'>
}

function isWindowsAppsPath(pathValue: string): boolean {
  return pathValue.toLowerCase().split(/[\\/]/).includes('windowsapps')
}

/**
 * Locate a usable Python >= 3.10 on PATH while never triggering OS placeholder
 * dialogs (Windows Store App Execution Aliases or macOS CLT `/usr/bin/python3`).
 */
function isPathInsideDir(targetPath: string, parentDir: string, platform: NodeJS.Platform = process.platform): boolean {
  const norm = (p: string): string => {
    const resolved = resolve(p).replace(/[\\/]+$/, '')
    return platform === 'win32' ? resolved.toLowerCase() : resolved
  }
  const t = norm(targetPath)
  const parent = norm(parentDir)
  return t !== '' && parent !== '' && t.startsWith(parent + sep)
}

function resolvePosixSymlinkChain(
  candidate: string,
  fsLstat: (p: string) => Pick<Stats, 'isSymbolicLink' | 'isFile' | 'size'>,
  fsReadlink: (p: string) => string,
  maxHops = 10,
): string {
  let cur = candidate
  for (let hop = 0; hop < maxHops; hop++) {
    let st: Pick<Stats, 'isSymbolicLink' | 'isFile' | 'size'>
    try {
      st = fsLstat(cur)
    } catch {
      return cur
    }
    if (!st.isSymbolicLink()) return cur
    try {
      const target = fsReadlink(cur)
      cur = posix.isAbsolute(target) ? posix.normalize(target) : posix.resolve(posix.dirname(cur), target)
    } catch {
      return cur
    }
  }
  return cur
}

export function detectLocalPython(deps: DetectPythonDeps = {}): LocalPythonProbe {
  const platform = deps.platform ?? process.platform
  const env = deps.env ?? process.env
  const fsExists = deps.existsSync ?? existsSync
  const fsLstat = deps.lstatSync ?? lstatSync
  const fsReadlink = deps.readlinkSync ?? readlinkSync
  const runSync = deps.spawnSync ?? ((cmd, args, opts) => spawnSync(cmd, args, opts))
  const excluded = (deps.excludeDirs ?? []).map(d => normalizePathEntry(d))

  const pathVar = readPathEnv(env, platform)
  if (pathVar.trim() === '') return { kind: 'none' }

  const pathDelimiter = platform === 'win32' ? ';' : ':'
  const joinPlatform = platform === 'win32' ? win32.join : posix.join
  const names = platform === 'win32' ? ['python.exe', 'python3.exe'] : ['python3']
  const dirs = pathVar.split(pathDelimiter).map(d => normalizePathEntry(d)).filter(Boolean)
  let sawPlaceholder = false
  let cltChecked: boolean | undefined

  const hasMacClt = (): boolean => {
    if (cltChecked !== undefined) return cltChecked
    try {
      const res = runSync('/usr/bin/xcode-select', ['-p'], { encoding: 'utf8', timeout: 2_000, windowsHide: true })
      cltChecked = res.status === 0 && (res.stdout ?? '').trim() !== ''
    } catch {
      cltChecked = false
    }
    return cltChecked
  }

  for (const normDir of dirs) {
    if (excluded.some(ex => isSameDirectory(normDir, ex, platform))) continue
    if (platform === 'win32' && isWindowsAppsPath(normDir)) {
      for (const name of names) {
        if (fsExists(joinPlatform(normDir, name))) sawPlaceholder = true
      }
      continue
    }

    for (const name of names) {
      const candidate = joinPlatform(normDir, name)
      if (!fsExists(candidate)) continue

      let stat: Pick<Stats, 'isSymbolicLink' | 'isFile' | 'size'>
      try {
        stat = fsLstat(candidate)
      } catch {
        continue
      }

      if (platform === 'win32') {
        // Store app execution aliases are 0-byte reparse points or symlinks. Never spawn them.
        if (stat.isSymbolicLink() || stat.size === 0) {
          sawPlaceholder = true
          continue
        }
        if (!stat.isFile()) continue
      } else {
        if (!stat.isFile() && !stat.isSymbolicLink()) continue
        if (platform === 'darwin') {
          const resolved = candidate === '/usr/bin/python3'
            ? candidate
            : resolvePosixSymlinkChain(candidate, fsLstat, fsReadlink)
          if (resolved === '/usr/bin/python3' && !hasMacClt()) {
            sawPlaceholder = true
            continue
          }
        }
      }

      try {
        const probe = runSync(candidate, ['-c', 'import sys;print(*sys.version_info[:3])'], {
          encoding: 'utf8',
          timeout: 3_000,
          windowsHide: true,
        })
        if (probe.status !== 0 || probe.error !== undefined) continue
        const parts = (probe.stdout ?? '').trim().split(/\s+/).map(Number)
        const major = parts[0] ?? 0
        const minor = parts[1] ?? 0
        const patch = parts[2] ?? 0
        if (!Number.isInteger(major) || !Number.isInteger(minor)) continue
        if (major > 3 || (major === 3 && minor >= 10)) {
          return {
            kind: 'found',
            version: `${String(major)}.${String(minor)}.${String(Number.isInteger(patch) ? patch : 0)}`,
            path: candidate,
          }
        }
      } catch {
        // Ignore broken candidates on PATH.
      }
    }
  }

  return sawPlaceholder ? { kind: 'placeholder' } : { kind: 'none' }
}

export function probeLocalOfficeCapabilities(
  pythonPath: string,
  runSync: DetectPythonDeps['spawnSync'] = (cmd, args, opts) => spawnSync(cmd, args, opts),
): AgentRuntimeCapabilities {
  const script = [
    'import importlib.util as u',
    'has=lambda *ns:any(u.find_spec(n) is not None for n in ns)',
    'print(int(has("docx")),int(has("openpyxl")),int(has("pptx")),int(has("pypdf","pdfplumber","reportlab")),int(has("pandas") and has("matplotlib")))',
  ].join(';')
  try {
    const res = runSync(pythonPath, ['-c', script], {
      encoding: 'utf8',
      timeout: 3_000,
      windowsHide: true,
    })
    if (res.status !== 0 || res.error !== undefined) {
      return { word: false, excel: false, ppt: false, pdf: false, data: false }
    }
    const lines = (res.stdout ?? '').trim().split(/\r?\n/).map(line => line.trim()).filter(Boolean)
    const parts = (lines.at(-1) ?? '').split(/\s+/)
    return {
      word: parts[0] === '1',
      excel: parts[1] === '1',
      ppt: parts[2] === '1',
      pdf: parts[3] === '1',
      data: parts[4] === '1',
    }
  } catch {
    return { word: false, excel: false, ppt: false, pdf: false, data: false }
  }
}

export function probeLocalOfficeLibraries(
  pythonPath: string,
  runSync: DetectPythonDeps['spawnSync'] = (cmd, args, opts) => spawnSync(cmd, args, opts),
): boolean {
  const caps = probeLocalOfficeCapabilities(pythonPath, runSync)
  return caps.word && caps.excel && caps.ppt
}

/** Check whether `python` (not just `python3`) already exists on PATH outside our own bin shim dir. */
export function hasSystemPythonCommandOnPath(
  pathValue: string,
  excludeDirs: readonly string[],
  platform: NodeJS.Platform = process.platform,
  fsExists: (p: string) => boolean = existsSync,
): boolean {
  if (platform === 'win32') return true
  const pathDelimiter = ':'
  const excluded = excludeDirs.map(d => normalizePathEntry(d))
  for (const dir of pathValue.split(pathDelimiter).map(d => d.trim()).filter(Boolean)) {
    if (excluded.some(ex => isSameDirectory(normalizePathEntry(dir), ex, platform))) continue
    if (fsExists(posix.join(dir, 'python'))) return true
  }
  return false
}

/**
 * Pure decision function mapping mode + local probe + installed runtime state
 * to the exact PATH prepends, environment variables, and reported PythonStatus.
 */
export function computeAgentToolEnv(input: {
  platform: NodeJS.Platform
  arch: string
  currentDir: string
  missingDir: string
  mode: AgentRuntimePythonMode
  enterpriseActive: boolean
  enterpriseEnforced: boolean
  hasBundledPack: boolean
  hasOrgPackage: boolean
  installed?: { version: string; pythonVersion: string; dir: string; usable: boolean }
  installingProgress?: number
  installingDetail?: ImportProgressDetail
  localPython: LocalPythonProbe
}): AgentToolEnv {
  const {
    platform, currentDir, missingDir, mode, enterpriseEnforced,
    hasBundledPack, hasOrgPackage, installed, installingProgress, installingDetail, localPython,
  } = input
  const supportsPack = hasBundledPack || hasOrgPackage
  const usableInstalled = installed !== undefined && installed.usable ? installed : undefined
  const binDir = runtimeBinDir(currentDir, platform)
  const nodeModulesDir = runtimeNodeModulesDir(currentDir)
  const makeInstallingStatus = (progress: number): PythonStatus => ({
    kind: 'installing',
    progress,
    ...installingDetail?.phase !== undefined && { phase: installingDetail.phase },
    ...installingDetail?.doneFiles !== undefined && { doneFiles: installingDetail.doneFiles },
    ...installingDetail?.totalFiles !== undefined && { totalFiles: installingDetail.totalFiles },
    ...installingDetail?.etaSeconds !== undefined && { etaSeconds: installingDetail.etaSeconds },
  })

  const bundledEnv = (): Record<string, string> => ({
    PYTHONNOUSERSITE: '1',
    PYTHONDONTWRITEBYTECODE: '1',
    PYTHONUTF8: '1',
    MPLBACKEND: 'Agg',
    PIP_NO_INDEX: '1',
    PIP_DISABLE_PIP_VERSION_CHECK: '1',
    NODE_PATH: nodeModulesDir,
  })

  // Platforms without a bundled pack (and without an enterprise-supplied pack)
  // always behave as local-first and never block local Python with error shims.
  if (!supportsPack && usableInstalled === undefined) {
    if (localPython.kind === 'found') {
      return {
        prepend: [],
        env: {},
        python: { kind: 'local', version: localPython.version, path: localPython.path },
      }
    }
    return {
      prepend: [],
      env: {},
      python: { kind: 'unsupported' },
    }
  }

  if (mode === 'bundled') {
    const prepend = enterpriseEnforced ? [binDir, missingDir] : [binDir]
    if (usableInstalled !== undefined) {
      return {
        prepend,
        env: bundledEnv(),
        python: { kind: 'bundled', version: usableInstalled.pythonVersion, dir: usableInstalled.dir },
      }
    }
    if (installingProgress !== undefined) {
      return {
        prepend,
        env: bundledEnv(),
        python: makeInstallingStatus(installingProgress),
      }
    }
    return {
      prepend,
      env: bundledEnv(),
      python: { kind: 'missing', enforced: enterpriseEnforced },
    }
  }

  // local-first
  if (localPython.kind === 'found') {
    return {
      prepend: [],
      env: usableInstalled !== undefined ? { NODE_PATH: nodeModulesDir } : {},
      python: { kind: 'local', version: localPython.version, path: localPython.path },
    }
  }

  if (usableInstalled !== undefined) {
    return {
      prepend: [binDir],
      env: bundledEnv(),
      python: { kind: 'bundled', version: usableInstalled.pythonVersion, dir: usableInstalled.dir },
    }
  }

  if (installingProgress !== undefined) {
    return {
      prepend: [binDir],
      env: bundledEnv(),
      python: makeInstallingStatus(installingProgress),
    }
  }

  return {
    prepend: supportsPack ? [binDir] : [],
    env: supportsPack ? bundledEnv() : {},
    python: localPython.kind === 'placeholder'
      ? { kind: 'placeholder' }
      : { kind: 'missing', enforced: false },
  }
}

export function writeMissingPythonShims(
  missingDir: string,
  platform: NodeJS.Platform = process.platform,
  chinese = true,
): void {
  mkdirSync(missingDir, { recursive: true })
  const message = chinese
    ? '组织要求使用内置 Python 运行时，但本机还没准备好。如果刚启动客户端，请稍候再试；否则请联系 IT。'
    : 'Your organisation requires the built-in Python runtime, which is not ready on this device yet. Wait a moment if the client just started, or contact IT.'

  if (platform === 'win32') {
    const body = [
      '@echo off',
      'echo ' + message + ' 1>&2',
      'exit /b 9009',
      '',
    ].join('\r\n')
    writeFileSync(join(missingDir, 'python.cmd'), body)
    writeFileSync(join(missingDir, 'python3.cmd'), body)
    return
  }

  const script = [
    '#!/bin/sh',
    'printf "%s\\n" "' + message.replace(/"/g, '\\"') + '" >&2',
    'exit 127',
    '',
  ].join('\n')
  for (const name of ['python3', 'python']) {
    const file = join(missingDir, name)
    writeFileSync(file, script)
    chmodSync(file, 0o755)
  }
}

export interface SyncPlan {
  action: 'none' | 'import-builtin' | 'activate-builtin-unpacked' | 'import-system' | 'download' | 'error'
  reason?: string
  expectedSha256?: string
  url?: string
  requireSigned: boolean
}

export function planRuntimeSync(input: {
  platform?: AgentRuntimePlatform
  mode: AgentRuntimePythonMode
  enterpriseActive: boolean
  policy?: AgentRuntimePolicy
  pin?: AgentRuntimePin
  builtinZipExists: boolean
  builtinZipSha256?: string
  builtinUnpackedExists?: boolean
  builtinUnpackedVersion?: string
  builtinUnpackedZipSha256?: string
  builtinUnpackedCorrupted?: boolean
  systemZipPath?: string
  systemZipSha256?: string
  systemManifestVersion?: string
  systemManifestSigned?: boolean
  installed?: InstalledRuntimeRecord
  installedCorrupted: boolean
  localPython: LocalPythonProbe
  autoImportDisabled: boolean
}): SyncPlan {
  const {
    platform, mode, enterpriseActive, policy, pin, builtinZipExists, builtinZipSha256,
    builtinUnpackedExists = false, builtinUnpackedVersion, builtinUnpackedZipSha256, builtinUnpackedCorrupted = false,
    systemZipPath, systemZipSha256, systemManifestVersion, systemManifestSigned,
    installed, installedCorrupted, localPython, autoImportDisabled,
  } = input

  if (platform === undefined) return { action: 'none', requireSigned: true }
  const orgPkg = enterpriseActive ? policy?.packages?.[platform] : undefined
  const pinPkg = pin?.packages[platform]
  const usableInstalled = installed !== undefined && !installedCorrupted ? installed : undefined
  const usableUnpacked = builtinUnpackedExists && !builtinUnpackedCorrupted && builtinUnpackedVersion !== undefined

  // 1. Organisation pinned a specific sha256 for this platform.
  if (orgPkg !== undefined) {
    const expected = orgPkg.sha256.toLowerCase()
    if (usableInstalled !== undefined && usableInstalled.zipSha256?.toLowerCase() === expected) {
      return { action: 'none', requireSigned: false }
    }
    if (usableUnpacked && builtinUnpackedZipSha256?.toLowerCase() === expected) {
      return { action: 'activate-builtin-unpacked', expectedSha256: expected, requireSigned: false }
    }
    if (builtinZipExists && builtinZipSha256?.toLowerCase() === expected) {
      return { action: 'import-builtin', expectedSha256: expected, requireSigned: false }
    }
    if (systemZipPath !== undefined && systemZipSha256?.toLowerCase() === expected) {
      return { action: 'import-system', expectedSha256: expected, requireSigned: false }
    }
    if (orgPkg.url !== undefined) {
      return { action: 'download', expectedSha256: expected, url: orgPkg.url, requireSigned: false }
    }
    return {
      action: 'error',
      reason: 'organisation-pinned package hash is not available locally and no download URL was provided',
      requireSigned: false,
    }
  }

  // 2. Decide whether this mode/machine should automatically install or upgrade a pack.
  const shouldAutoInstall = mode === 'bundled'
    || (usableInstalled !== undefined)
    || (!autoImportDisabled && (localPython.kind === 'none' || localPython.kind === 'placeholder'))

  if (!shouldAutoInstall) return { action: 'none', requireSigned: true }

  // 3. Choose highest version among installed, pre-unpacked built-in, built-in zip, and signed system-dir zip (A).
  let bestSource: 'none' | 'activate-builtin-unpacked' | 'import-builtin' | 'import-system' = 'none'
  let bestVersion = usableInstalled?.runtimeVersion
  let bestExpectedSha: string | undefined

  if (usableUnpacked) {
    if (bestVersion === undefined || compareRuntimeVersion(builtinUnpackedVersion, bestVersion) > 0) {
      bestSource = 'activate-builtin-unpacked'
      bestVersion = builtinUnpackedVersion
      bestExpectedSha = builtinUnpackedZipSha256
    }
  }

  if (builtinZipExists && pin !== undefined) {
    const builtinVer = pin.runtimeVersion
    if (bestVersion === undefined || compareRuntimeVersion(builtinVer, bestVersion) > 0) {
      bestSource = 'import-builtin'
      bestVersion = builtinVer
      bestExpectedSha = normalizePinnedSha256(pinPkg?.sha256)
    }
  }

  if (systemZipPath !== undefined && systemManifestSigned === true && systemManifestVersion !== undefined) {
    if (bestVersion === undefined || compareRuntimeVersion(systemManifestVersion, bestVersion) > 0) {
      bestSource = 'import-system'
      bestVersion = systemManifestVersion
      bestExpectedSha = undefined
    }
  }

  if (bestSource === 'none') {
    if (installedCorrupted) {
      if (usableUnpacked) {
        return {
          action: 'activate-builtin-unpacked',
          ...builtinUnpackedZipSha256 !== undefined && { expectedSha256: builtinUnpackedZipSha256 },
          requireSigned: true,
        }
      }
      if (systemZipPath !== undefined && systemManifestSigned === true) {
        return { action: 'import-system', requireSigned: true }
      }
      if (builtinZipExists) {
        return { action: 'import-builtin', expectedSha256: normalizePinnedSha256(pinPkg?.sha256), requireSigned: true }
      }
    }
    return { action: 'none', requireSigned: true }
  }

  return {
    action: bestSource,
    ...bestExpectedSha !== undefined && { expectedSha256: bestExpectedSha },
    requireSigned: true,
  }
}

export async function inspectZipManifestHeader(
  zipPath: string,
  platform: AgentRuntimePlatform,
  publicKeys: readonly PublicKeyRecord[] = AGENT_RUNTIME_PUBLIC_KEYS,
): Promise<{
  ok: true
  signed: boolean
  manifest: AgentRuntimeManifest
  manifestSha256: string
} | { ok: false; reason: string }> {
  let archive: Awaited<ReturnType<typeof openZipArchive>> | undefined
  try {
    archive = await openZipArchive(zipPath)
    const entry = archive.entries.find(item => item.name === 'runtime.json')
    if (entry === undefined) return { ok: false, reason: 'zip is missing runtime.json' }
    const buf = await archive.readEntryBuffer(entry, MAX_MANIFEST_JSON_BYTES)
    const manifestSha256 = createHash('sha256').update(buf).digest('hex')
    const raw = JSON.parse(buf.toString('utf8')) as unknown
    let signed = false
    let payload = raw
    if (isSignedDocument(raw)) {
      const verified = verifyDocument(raw, publicKeys)
      if (verified.ok) {
        signed = true
        payload = verified.value
      } else {
        payload = raw.payload
      }
    }
    const checked = validateAgentRuntimeManifest(payload, platform)
    if (!checked.ok) return { ok: false, reason: checked.reason }
    return { ok: true, signed, manifest: checked.value, manifestSha256 }
  } catch (err) {
    return { ok: false, reason: err instanceof Error ? err.message : String(err) }
  } finally {
    await archive?.close().catch(() => undefined)
  }
}

export async function downloadRuntimeZip(options: {
  url: string
  downloadDir: string
  expectedSha256: string
  fetchImpl?: RuntimeFetch
  onProgress?: (percent: number) => void
  signal?: AbortSignal
}): Promise<{ filePath: string; sha256: string; size: number }> {
  const { url, downloadDir, expectedSha256, fetchImpl = fetch, onProgress, signal } = options
  await mkdir(downloadDir, { recursive: true })
  const dest = join(downloadDir, 'runtime-' + randomBytes(8).toString('hex') + '.zip')
  const abortController = new AbortController()
  const onCallerAbort = (): void => {
    abortController.abort(signal?.reason ?? new Error('download aborted'))
  }
  if (signal?.aborted === true) {
    abortController.abort(signal.reason ?? new Error('download aborted'))
  } else {
    signal?.addEventListener('abort', onCallerAbort, { once: true })
  }
  const totalTimer = setTimeout(() => {
    abortController.abort(new Error('runtime pack download timed out after 10 minutes'))
  }, 10 * 60_000)
  let idleTimer: NodeJS.Timeout | undefined
  const resetIdleTimer = (): void => {
    if (idleTimer !== undefined) clearTimeout(idleTimer)
    idleTimer = setTimeout(() => {
      abortController.abort(new Error('runtime pack download stalled for 60 seconds'))
    }, 60_000)
  }

  let reader: { read(): Promise<{ done: boolean; value?: Uint8Array }>; cancel?: () => Promise<unknown> } | undefined
  let out: ReturnType<typeof createWriteStream> | undefined
  try {
    resetIdleTimer()
    const response = await fetchImpl(url, { credentials: 'omit', redirect: 'follow', signal: abortController.signal })
    if (!response.ok || response.body === null) {
      throw new Error(`HTTP ${String(response.status)} downloading runtime pack`)
    }
    const contentLength = Number(response.headers.get('content-length') ?? '0')
    if (Number.isFinite(contentLength) && contentLength > MAX_DOWNLOAD_ZIP_BYTES) {
      throw new Error('runtime pack download exceeds 1 GB size limit')
    }

    const writeStream = createWriteStream(dest, { flags: 'w', mode: 0o600 })
    out = writeStream
    let streamError: Error | undefined
    let abortWaiter: ((err: Error) => void) | undefined
    writeStream.on('error', (err) => {
      if (streamError === undefined) streamError = err instanceof Error ? err : new Error(String(err))
      const abort = abortWaiter
      abortWaiter = undefined
      abort?.(streamError)
    })

    const sha = createHash('sha256')
    let bytes = 0
    const bodyReader = response.body.getReader() as {
      read(): Promise<{ done: boolean; value?: Uint8Array }>
      cancel?: () => Promise<unknown>
    }
    reader = bodyReader

    for (;;) {
      resetIdleTimer()
      const { done, value } = await bodyReader.read()
      if (done) break
      if (value === undefined) continue
      const chunk = Buffer.from(value)
      bytes += chunk.length
      if (bytes > MAX_DOWNLOAD_ZIP_BYTES) {
        throw new Error('runtime pack download exceeded 1 GB limit')
      }
      sha.update(chunk)
      await new Promise<void>((resolveWrite, rejectWrite) => {
        if (streamError !== undefined) {
          rejectWrite(streamError)
          return
        }
        if (!writeStream.write(chunk)) {
          const onDrain = (): void => {
            if (abortWaiter === onFail) abortWaiter = undefined
            writeStream.off('close', onClose)
            resolveWrite()
          }
          const onFail = (err: Error): void => {
            writeStream.off('drain', onDrain)
            writeStream.off('close', onClose)
            rejectWrite(err)
          }
          const onClose = (): void => {
            onFail(streamError ?? new Error('download output stream closed prematurely'))
          }
          abortWaiter = onFail
          writeStream.once('drain', onDrain)
          writeStream.once('close', onClose)
        } else {
          resolveWrite()
        }
      })
      if (contentLength > 0) {
        onProgress?.(Math.min(45, Math.round((bytes / contentLength) * 45)))
      }
    }
    await new Promise<void>((resolveEnd, rejectEnd) => {
      if (streamError !== undefined) {
        rejectEnd(streamError)
        return
      }
      const onErr = (err: Error): void => {
        writeStream.off('close', onClose)
        rejectEnd(err)
      }
      const onClose = (): void => {
        if (streamError !== undefined) rejectEnd(streamError)
        else resolveEnd()
      }
      abortWaiter = onErr
      writeStream.once('close', onClose)
      writeStream.end(() => {
        writeStream.off('close', onClose)
        if (abortWaiter === onErr) abortWaiter = undefined
        if (streamError !== undefined) rejectEnd(streamError)
        else resolveEnd()
      })
    })
    const digest = sha.digest('hex')
    if (digest.toLowerCase() !== expectedSha256.toLowerCase()) {
      throw new Error(`downloaded zip sha256 mismatch (expected ${expectedSha256.slice(0, 12)}…, got ${digest.slice(0, 12)}…)`)
    }
    return { filePath: dest, sha256: digest, size: bytes }
  } catch (err) {
    await reader?.cancel?.().catch(() => undefined)
    out?.destroy()
    await rm(dest, { force: true }).catch(() => undefined)
    throw err
  } finally {
    clearTimeout(totalTimer)
    if (idleTimer !== undefined) clearTimeout(idleTimer)
    signal?.removeEventListener('abort', onCallerAbort)
  }
}

async function renameWithRetry(from: string, to: string): Promise<void> {
  let lastError: unknown
  for (let attempt = 0; attempt < 6; attempt++) {
    try {
      await rename(from, to)
      return
    } catch (err) {
      lastError = err
      const code = (err as NodeJS.ErrnoException).code
      if (code !== 'EPERM' && code !== 'EBUSY' && code !== 'EACCES') throw err
      await new Promise(resolve => setTimeout(resolve, 150 * (attempt + 1)))
    }
  }
  throw lastError
}

/** Atomically point `<agentRoot>/current` to `targetVersionDir`. */
export async function switchCurrentLink(
  agentRoot: string,
  targetVersionDir: string,
  platform: NodeJS.Platform = process.platform,
): Promise<void> {
  const currentLink = join(agentRoot, 'current')
  const stagingLink = join(agentRoot, '.current-next-' + randomBytes(6).toString('hex'))
  const linkType = platform === 'win32' ? 'junction' : 'dir'
  await symlink(targetVersionDir, stagingLink, linkType)
  const swapViaBackup = async (): Promise<void> => {
    const backup = join(agentRoot, '.current-prev-' + randomBytes(6).toString('hex'))
    let movedOld = false
    try {
      try {
        await renameWithRetry(currentLink, backup)
        movedOld = true
      } catch {
        // currentLink may not exist yet
      }
      await renameWithRetry(stagingLink, currentLink)
    } catch (err) {
      if (movedOld && !existsSync(currentLink)) {
        await renameWithRetry(backup, currentLink).catch(() => undefined)
      }
      await rm(stagingLink, { recursive: true, force: true }).catch(() => undefined)
      throw err
    }
    if (movedOld) await rm(backup, { recursive: true, force: true }).catch(() => undefined)
  }

  // Windows NTFS cannot rename a junction over an existing target; go straight to backup swap.
  if (platform === 'win32' && existsSync(currentLink)) {
    await swapViaBackup()
    return
  }

  try {
    await renameWithRetry(stagingLink, currentLink)
  } catch {
    await swapViaBackup()
  }
}

export async function clearCurrentLink(agentRoot: string): Promise<void> {
  const currentLink = join(agentRoot, 'current')
  try {
    const stat = await lstat(currentLink)
    if (stat.isSymbolicLink() || stat.isDirectory()) {
      await rm(currentLink, { recursive: true, force: true })
    } else {
      await rm(currentLink, { force: true })
    }
  } catch {
    // Already absent
  }
}

export async function cleanupStaleRuntimeArtifacts(clientHome: string): Promise<void> {
  const runtimesDir = join(clientHome, 'runtimes')
  const agentRoot = join(runtimesDir, 'agent')
  const downloadDir = join(runtimesDir, '.download')

  for (const dir of [agentRoot, downloadDir]) {
    if (!existsSync(dir)) continue
    try {
      const entries = await readdir(dir, { withFileTypes: true })
      for (const entry of entries) {
        if (
          dir === downloadDir
          || entry.name.startsWith('.staging-')
          || entry.name.startsWith('.current-')
          || entry.name.startsWith('.old-')
        ) {
          const full = join(dir, entry.name)
          await setWritableTree(full, process.platform)
          await rm(full, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }).catch(() => undefined)
        }
      }
    } catch {
      // Best-effort cleanup
    }
  }
}

async function setReadOnlyTree(
  rootDir: string,
  entries: readonly AgentRuntimeManifestEntry[],
  platform: NodeJS.Platform,
  onBatchProgress?: (ratio: number) => void,
  opts?: { skipFiles?: boolean },
): Promise<void> {
  const skipFiles = opts?.skipFiles === true
  if (skipFiles && platform === 'win32') {
    onBatchProgress?.(1)
    return
  }
  const fileTargets: Array<{ path: string; mode: number }> = []
  const dirs = new Set<string>(platform === 'win32' ? [] : [rootDir])
  for (const entry of entries) {
    if (platform !== 'win32') {
      let cur = dirname(join(rootDir, entry.path))
      while (cur.startsWith(rootDir) && cur !== rootDir) {
        dirs.add(cur)
        cur = dirname(cur)
      }
    }
    if (!skipFiles && entry.kind === 'file') {
      fileTargets.push({
        path: join(rootDir, entry.path),
        mode: platform !== 'win32' && entry.executable === true ? 0o555 : 0o444,
      })
    }
  }
  const CHMOD_BATCH_SIZE = 128
  for (let i = 0; i < fileTargets.length; i += CHMOD_BATCH_SIZE) {
    const batch = fileTargets.slice(i, i + CHMOD_BATCH_SIZE)
    await Promise.all(batch.map(item => chmod(item.path, item.mode).catch(() => undefined)))
    if (onBatchProgress !== undefined && fileTargets.length > 0) {
      onBatchProgress(Math.min(1, (i + batch.length) / fileTargets.length))
    }
  }
  if (platform === 'win32') return
  const sortedDirs = [...dirs].sort((a, b) => b.length - a.length)
  for (let i = 0; i < sortedDirs.length; i += CHMOD_BATCH_SIZE) {
    const batch = sortedDirs.slice(i, i + CHMOD_BATCH_SIZE)
    await Promise.all(batch.map(dir => chmod(dir, 0o555).catch(() => undefined)))
  }
  if (skipFiles) {
    onBatchProgress?.(1)
  }
}

async function setWritableTree(rootDir: string, platform: NodeJS.Platform): Promise<void> {
  if (!existsSync(rootDir)) return
  const files: string[] = []
  const collect = async (dir: string): Promise<void> => {
    try {
      if (platform !== 'win32') await chmod(dir, 0o755).catch(() => undefined)
      const entries = await readdir(dir, { withFileTypes: true })
      for (const entry of entries) {
        const full = join(dir, entry.name)
        if (entry.isSymbolicLink()) continue
        if (entry.isDirectory()) {
          await collect(full)
        } else if (entry.isFile()) {
          files.push(full)
        }
      }
    } catch {
      // Best-effort
    }
  }
  await collect(rootDir)
  const fileMode = platform === 'win32' ? 0o666 : 0o644
  const CHMOD_BATCH_SIZE = 128
  for (let i = 0; i < files.length; i += CHMOD_BATCH_SIZE) {
    const batch = files.slice(i, i + CHMOD_BATCH_SIZE)
    await Promise.all(batch.map(f => chmod(f, fileMode).catch(() => undefined)))
  }
}

export interface ImportRuntimeZipOptions {
  zipPath: string
  clientHome: string
  platform: AgentRuntimePlatform
  hostPlatform?: NodeJS.Platform
  sourceKind: InstalledRuntimeRecord['sourceKind']
  sourceHint?: string
  expectedSha256?: string
  precomputedZipSha256?: string
  minAllowedVersion?: string
  publicKeys?: readonly PublicKeyRecord[]
  allowOrgPinnedUnsigned?: boolean
  secrets?: () => SecretCodec | Promise<SecretCodec>
  workerPath?: string
  onProgress?: (percent: number) => void
  onProgressDetail?: (detail: ImportProgressDetail) => void
  baseProgress?: number
}

const EXTRACT_CONCURRENCY = 16
const PROGRESS_THROTTLE_MS = 500

interface CompactExtractEntry {
  offset: number
  compressedSize: number
  uncompressedSize: number
  method: number
  crc32: number
  destPath: string
  sha256: string
  executable: boolean
}

export function resolveRuntimeWorkerPath(hints?: {
  workerPath?: string
  appDir?: string
  resourcesPath?: string
  isPackaged?: boolean
}): string | undefined {
  const selfDir = dirname(fileURLToPath(import.meta.url))
  const candidates: Array<string | undefined> = [
    hints?.workerPath,
    hints?.isPackaged === true && hints.resourcesPath !== undefined
      ? join(hints.resourcesPath, 'agent-runtime-worker.mjs')
      : undefined,
    join(selfDir, 'agent-runtime-worker.mjs'),
    hints?.appDir !== undefined ? join(hints.appDir, '.build', 'agent-runtime-worker.mjs') : undefined,
    typeof process.resourcesPath === 'string'
      ? join(process.resourcesPath, 'agent-runtime-worker.mjs')
      : undefined,
  ]
  for (const candidate of candidates) {
    if (candidate !== undefined && candidate !== '' && existsSync(candidate)) {
      return candidate
    }
  }
  return undefined
}

async function extractEntriesInProcess(options: {
  zipPath: string
  hostPlatform: NodeJS.Platform
  dirs: readonly string[]
  entries: readonly CompactExtractEntry[]
  extractStartPct: number
  extractEndPct: number
  totalBytes: number
  emitProgress: (detail: ImportProgressDetail, force?: boolean) => void
}): Promise<{ filesAlreadyReadOnly: boolean }> {
  const { zipPath, hostPlatform, dirs, entries, extractStartPct, extractEndPct, totalBytes, emitProgress } = options
  const uniqueDirs = [...dirs].sort((a, b) => a.length - b.length || a.localeCompare(b))
  for (const dir of uniqueDirs) {
    await mkdir(dir, { recursive: true })
  }
  const archive = await openZipArchive(zipPath)
  try {
    const entryByOffset = new Map(archive.entries.map(e => [e.localHeaderOffset, e]))
    let processedBytes = 0
    let doneFiles = 0
    const totalFiles = Math.max(1, entries.length)
    const extractStartedAt = Date.now()
    let nextIndex = 0
    let firstError: unknown

    const runWorker = async (): Promise<void> => {
      while (firstError === undefined) {
        const idx = nextIndex++
        if (idx >= entries.length) return
        const item = entries[idx]
        if (item === undefined) return
        const zEntry = entryByOffset.get(item.offset)
        if (zEntry === undefined) {
          firstError = new Error(`zip entry missing for ${item.destPath}`)
          return
        }
        const fileMode = hostPlatform !== 'win32' && item.executable ? 0o755 : 0o644
        try {
          const extracted = await archive.extractEntryToFile(zEntry, item.destPath, item.uncompressedSize, fileMode)
          if (extracted.size !== item.uncompressedSize || extracted.sha256 !== item.sha256) {
            throw new Error(`extracted file integrity mismatch for ${item.destPath}`)
          }
          if (hostPlatform !== 'win32') {
            await chmod(item.destPath, fileMode)
          }
          processedBytes += item.uncompressedSize
          doneFiles += 1
          const ratio = 0.5 * (doneFiles / totalFiles) + 0.5 * (processedBytes / totalBytes)
          const pct = extractStartPct + Math.round((extractEndPct - extractStartPct) * ratio)
          const elapsedMs = Date.now() - extractStartedAt
          const etaSeconds = elapsedMs >= 1_500 && ratio >= 0.03 && ratio < 0.99
            ? Math.max(1, Math.round(((elapsedMs / ratio) - elapsedMs) / 1000))
            : undefined
          emitProgress({
            percent: Math.min(extractEndPct, pct),
            phase: 'extracting',
            doneFiles,
            totalFiles: entries.length,
            ...etaSeconds !== undefined && { etaSeconds },
          })
        } catch (err) {
          if (firstError === undefined) firstError = err
          return
        }
      }
    }

    const workerCount = Math.min(EXTRACT_CONCURRENCY, Math.max(1, entries.length))
    await Promise.all(Array.from({ length: workerCount }, () => runWorker()))
    if (firstError !== undefined) throw firstError
    return { filesAlreadyReadOnly: false }
  } finally {
    await archive.close().catch(() => undefined)
  }
}

async function extractEntriesInSubprocess(options: {
  zipPath: string
  hostPlatform: NodeJS.Platform
  dirs: readonly string[]
  entries: readonly CompactExtractEntry[]
  extractStartPct: number
  extractEndPct: number
  totalBytes: number
  workerPath?: string
  emitProgress: (detail: ImportProgressDetail, force?: boolean) => void
}): Promise<{ filesAlreadyReadOnly: boolean }> {
  const { zipPath, hostPlatform, dirs, entries, extractStartPct, extractEndPct, totalBytes, workerPath, emitProgress } = options
  if (entries.length === 0) return { filesAlreadyReadOnly: true }

  const resolvedWorker = resolveRuntimeWorkerPath({ workerPath })
  if (resolvedWorker === undefined) {
    return extractEntriesInProcess(options)
  }

  const compactTuples: CompactExtractTuple[] = entries.map(item => [
    item.offset,
    item.compressedSize,
    item.uncompressedSize,
    item.method,
    item.crc32,
    item.destPath,
    item.sha256,
    item.executable ? 1 : 0,
  ])

  return await new Promise<{ filesAlreadyReadOnly: boolean }>((resolvePromise, rejectPromise) => {
    let settled = false
    let receivedChildOutput = false
    let stdoutBuf = ''
    let stderrBuf = ''
    let childErrorMsg: string | undefined
    let doneResult: { filesAlreadyReadOnly: boolean } | undefined

    let child: ReturnType<typeof spawn>
    try {
      child = spawn(process.execPath, [resolvedWorker, 'extract'], {
        env: {
          ...process.env,
          ELECTRON_RUN_AS_NODE: '1',
          UV_THREADPOOL_SIZE: hostPlatform === 'win32' ? '32' : '16',
        },
        windowsHide: true,
        stdio: ['pipe', 'pipe', 'pipe'],
      })
    } catch {
      void extractEntriesInProcess(options).then(resolvePromise, rejectPromise)
      return
    }

    const handleLine = (line: string): void => {
      if (line.trim() === '') return
      receivedChildOutput = true
      let msg: {
        type?: unknown
        percent?: unknown
        doneFiles?: unknown
        totalFiles?: unknown
        etaSeconds?: unknown
        filesAlreadyReadOnly?: unknown
        message?: unknown
      }
      try {
        msg = JSON.parse(line) as typeof msg
      } catch {
        return
      }
      if (msg.type === 'progress' && typeof msg.percent === 'number') {
        emitProgress({
          percent: msg.percent,
          phase: 'extracting',
          ...typeof msg.doneFiles === 'number' && { doneFiles: msg.doneFiles },
          ...typeof msg.totalFiles === 'number' && { totalFiles: msg.totalFiles },
          ...typeof msg.etaSeconds === 'number' && { etaSeconds: msg.etaSeconds },
        })
      } else if (msg.type === 'done') {
        doneResult = { filesAlreadyReadOnly: msg.filesAlreadyReadOnly === true }
      } else if (msg.type === 'error' && typeof msg.message === 'string') {
        childErrorMsg = msg.message
      }
    }

    child.stdout?.on('data', (chunk: Buffer) => {
      stdoutBuf += chunk.toString('utf8')
      let nl = stdoutBuf.indexOf('\n')
      while (nl !== -1) {
        const line = stdoutBuf.slice(0, nl)
        stdoutBuf = stdoutBuf.slice(nl + 1)
        handleLine(line)
        nl = stdoutBuf.indexOf('\n')
      }
    })
    child.stderr?.on('data', (chunk: Buffer) => {
      if (stderrBuf.length < 4096) stderrBuf += chunk.toString('utf8')
    })

    child.once('error', () => {
      if (settled || receivedChildOutput) return
      settled = true
      void extractEntriesInProcess(options).then(resolvePromise, rejectPromise)
    })

    child.once('close', (code) => {
      if (settled) return
      settled = true
      if (stdoutBuf.trim() !== '') handleLine(stdoutBuf)
      if (childErrorMsg !== undefined) {
        rejectPromise(new Error(childErrorMsg))
        return
      }
      if (code === 0 && doneResult !== undefined) {
        resolvePromise(doneResult)
        return
      }
      const detail = stderrBuf.trim()
      rejectPromise(new Error(`extraction subprocess failed (code=${String(code)})${detail !== '' ? ': ' + detail : ''}`))
    })

    child.stdin?.on('error', () => {
      // Ignore EPIPE if the subprocess exited early.
    })
    child.stdin?.end(JSON.stringify({
      zipPath,
      hostPlatform,
      extractStartPct,
      extractEndPct,
      totalBytes,
      throttleMs: PROGRESS_THROTTLE_MS,
      dirs,
      entries: compactTuples,
    }))
  })
}

export async function importRuntimeZip(options: ImportRuntimeZipOptions): Promise<InstalledRuntimeRecord> {
  const {
    zipPath, clientHome, platform, hostPlatform = process.platform,
    sourceKind, sourceHint, expectedSha256, precomputedZipSha256, minAllowedVersion,
    publicKeys = AGENT_RUNTIME_PUBLIC_KEYS, allowOrgPinnedUnsigned = false, secrets, workerPath,
    onProgress, onProgressDetail, baseProgress = 0,
  } = options

  const agentRoot = join(clientHome, 'runtimes', 'agent')
  await mkdir(agentRoot, { recursive: true })
  const stagingDir = join(agentRoot, '.staging-' + randomBytes(8).toString('hex'))
  let archive: Awaited<ReturnType<typeof openZipArchive>> | undefined
  let lastEmitAt = 0
  let lastEmitPhase: RuntimeInstallPhase | undefined

  const emitProgress = (detail: ImportProgressDetail, force = false): void => {
    const now = Date.now()
    if (!force && detail.phase === lastEmitPhase && now - lastEmitAt < PROGRESS_THROTTLE_MS) {
      return
    }
    lastEmitAt = now
    lastEmitPhase = detail.phase
    onProgressDetail?.(detail)
    onProgress?.(detail.percent)
  }

  try {
    emitProgress({ percent: Math.max(baseProgress, 3), phase: 'verifying' }, true)
    if (
      expectedSha256 !== undefined
      && precomputedZipSha256 !== undefined
      && precomputedZipSha256.toLowerCase() !== expectedSha256.toLowerCase()
    ) {
      throw new Error(`runtime zip sha256 mismatch (expected ${expectedSha256.slice(0, 12)}…, got ${precomputedZipSha256.slice(0, 12)}…)`)
    }
    archive = await openZipArchive(zipPath)
    const zipSha256 = await archive.hashArchive()
    if (expectedSha256 !== undefined && zipSha256.toLowerCase() !== expectedSha256.toLowerCase()) {
      throw new Error(`runtime zip sha256 mismatch (expected ${expectedSha256.slice(0, 12)}…, got ${zipSha256.slice(0, 12)}…)`)
    }

    const manifestEntry = archive.entries.find(e => e.name === 'runtime.json')
    if (manifestEntry === undefined) throw new Error('runtime pack is missing runtime.json')

    const manifestBuf = await archive.readEntryBuffer(manifestEntry, MAX_MANIFEST_JSON_BYTES)
    const manifestSha256 = createHash('sha256').update(manifestBuf).digest('hex')
    const rawDoc = JSON.parse(manifestBuf.toString('utf8')) as unknown

    const orgPinned = allowOrgPinnedUnsigned && expectedSha256 !== undefined
    let trust: RuntimeTrustKind
    let manifestPayload: unknown
    if (isSignedDocument(rawDoc)) {
      const verified = verifyDocument(rawDoc, publicKeys)
      if (verified.ok) {
        trust = 'official-signed'
        manifestPayload = verified.value
      } else if (orgPinned) {
        trust = 'org-pinned'
        manifestPayload = rawDoc.payload
      } else {
        throw new Error(`runtime manifest signature verification failed: ${verified.path} ${verified.reason}`)
      }
    } else if (orgPinned) {
      trust = 'org-pinned'
      manifestPayload = rawDoc
    } else {
      throw new Error('runtime manifest is unsigned')
    }

    const validated = validateAgentRuntimeManifest(manifestPayload, platform)
    if (!validated.ok) throw new Error(`invalid runtime manifest: ${validated.reason}`)
    const manifest = validated.value

    const belowMinAllowed = minAllowedVersion !== undefined
      && compareRuntimeVersion(manifest.runtimeVersion, minAllowedVersion) < 0
    if (belowMinAllowed && !orgPinned) {
      throw new Error(`runtime version ${manifest.runtimeVersion} is below minimum allowed ${minAllowedVersion}`)
    }

    // Verify the zip entry set matches the manifest exactly (besides runtime.json and directory entries).
    const manifestMap = new Map(manifest.entries.map(e => [e.path, e]))
    const zipFileEntries = new Map<string, typeof archive.entries[number]>()
    for (const zEntry of archive.entries) {
      if (zEntry.name === 'runtime.json' || zEntry.isDirectory) continue
      if (!manifestMap.has(zEntry.name)) {
        throw new Error(`unexpected zip entry not listed in manifest: ${zEntry.name}`)
      }
      zipFileEntries.set(zEntry.name, zEntry)
    }
    for (const mEntry of manifest.entries) {
      if (!zipFileEntries.has(mEntry.path)) {
        throw new Error(`zip is missing manifest entry: ${mEntry.path}`)
      }
    }

    // Check available disk space (~2x uncompressed size).
    try {
      const fsStat = statfsSync(agentRoot)
      const available = Number(fsStat.bavail) * Number(fsStat.bsize)
      if (Number.isFinite(available) && available < validated.totalBytes * 2) {
        throw new Error(`insufficient disk space: need at least ${String(Math.ceil((validated.totalBytes * 2) / (1024 * 1024)))} MB free`)
      }
    } catch (err) {
      if (err instanceof Error && err.message.startsWith('insufficient disk space')) throw err
    }

    await mkdir(stagingDir, { recursive: true })
    await writeFile(join(stagingDir, 'runtime.json'), manifestBuf, { mode: 0o644 })

    const fileEntries: CompactExtractEntry[] = []
    const symlinks: AgentRuntimeManifestEntry[] = []
    const parentDirs = new Set<string>()

    for (const mEntry of manifest.entries) {
      const destPath = join(stagingDir, mEntry.path)
      const parent = dirname(destPath)
      if (parent !== stagingDir) parentDirs.add(parent)
      if (mEntry.kind === 'symlink') {
        symlinks.push(mEntry)
        continue
      }
      const zEntry = zipFileEntries.get(mEntry.path)
      if (zEntry === undefined || zEntry.isSymlink) {
        throw new Error(`zip entry type mismatch for ${mEntry.path}`)
      }
      fileEntries.push({
        offset: zEntry.localHeaderOffset,
        compressedSize: zEntry.compressedSize,
        uncompressedSize: mEntry.size,
        method: zEntry.compressionMethod,
        crc32: zEntry.crc32,
        destPath,
        sha256: mEntry.sha256,
        executable: mEntry.executable === true,
      })
    }

    fileEntries.sort((a, b) => a.offset - b.offset)

    await archive.close()
    archive = undefined

    const extractStartPct = Math.max(baseProgress, 8)
    const extractEndPct = 92
    emitProgress({ percent: extractStartPct, phase: 'extracting', doneFiles: 0, totalFiles: fileEntries.length }, true)

    const totalBytes = Math.max(1, validated.totalBytes)
    const { filesAlreadyReadOnly } = await extractEntriesInSubprocess({
      zipPath,
      hostPlatform,
      dirs: [...parentDirs],
      entries: fileEntries,
      extractStartPct,
      extractEndPct,
      totalBytes,
      workerPath,
      emitProgress,
    })

    for (const linkEntry of symlinks) {
      const target = linkEntry.target
      if (target === undefined) throw new Error(`missing target for symlink ${linkEntry.path}`)
      const destPath = join(stagingDir, linkEntry.path)
      const linkSha = createHash('sha256').update(target, 'utf8').digest('hex')
      if (linkSha !== linkEntry.sha256 || Buffer.byteLength(target, 'utf8') !== linkEntry.size) {
        throw new Error(`symlink metadata mismatch for ${linkEntry.path}`)
      }
      await symlink(target, destPath)
    }

    if (symlinks.length > 0) {
      const stagingReal = realpathSync(stagingDir)
      for (const linkEntry of symlinks) {
        const destPath = join(stagingDir, linkEntry.path)
        const targetReal = realpathSync(destPath)
        if (!isPathInsideDir(targetReal, stagingReal, hostPlatform)) {
          throw new Error(`symlink escapes staging directory: ${linkEntry.path}`)
        }
      }
    }

    emitProgress({ percent: 93, phase: 'finalizing', doneFiles: fileEntries.length, totalFiles: fileEntries.length }, true)
    const versionDir = join(agentRoot, manifest.runtimeVersion)
    let oldBackup: string | undefined
    await setReadOnlyTree(stagingDir, manifest.entries, hostPlatform, (ratio) => {
      emitProgress({
        percent: Math.min(98, 93 + Math.round(5 * ratio)),
        phase: 'finalizing',
        doneFiles: fileEntries.length,
        totalFiles: fileEntries.length,
      })
    }, { skipFiles: filesAlreadyReadOnly })
    emitProgress({ percent: 99, phase: 'finalizing', doneFiles: fileEntries.length, totalFiles: fileEntries.length }, true)
    const anchorSecrets = trust === 'org-pinned' ? await secrets?.() : undefined
    const sealedAnchor = anchorSecrets?.encrypted === true
      ? anchorSecrets.seal(JSON.stringify({ zipSha256, manifestSha256 }))
      : undefined
    if (existsSync(versionDir)) {
      oldBackup = join(agentRoot, '.old-' + manifest.runtimeVersion + '-' + randomBytes(6).toString('hex'))
      await renameWithRetry(versionDir, oldBackup)
    }
    try {
      await renameWithRetry(stagingDir, versionDir)
    } catch (err) {
      if (oldBackup !== undefined && existsSync(oldBackup) && !existsSync(versionDir)) {
        await renameWithRetry(oldBackup, versionDir).catch(() => undefined)
      }
      throw err
    }
    await switchCurrentLink(agentRoot, versionDir, hostPlatform)
    if (oldBackup !== undefined) {
      await setWritableTree(oldBackup, hostPlatform)
      await rm(oldBackup, { recursive: true, force: true }).catch(() => undefined)
    }

    const record: InstalledRuntimeRecord = {
      runtimeVersion: manifest.runtimeVersion,
      pythonVersion: manifest.pythonVersion,
      platform,
      zipSha256,
      manifestSha256,
      ...sealedAnchor !== undefined && { manifestSha256Sealed: sealedAnchor },
      trust,
      sourceKind,
      ...sourceHint !== undefined && { sourceHint },
      installedAt: new Date().toISOString(),
      ...belowMinAllowed && { belowMinAllowed: true },
    }
    const installedPath = join(agentRoot, 'installed.json')
    const tmpInstalled = installedPath + '.' + String(process.pid) + '.tmp'
    await writeFile(tmpInstalled, JSON.stringify(record, null, 2) + '\n', { mode: 0o600 })
    await renameWithRetry(tmpInstalled, installedPath)

    // Keep only current and previous version directories; clean older ones best-effort.
    try {
      const dirs = (await readdir(agentRoot, { withFileTypes: true }))
        .filter(d => d.isDirectory() && !d.name.startsWith('.') && d.name !== 'current' && d.name !== manifest.runtimeVersion)
        .map(d => d.name)
        .sort((a, b) => compareRuntimeVersion(b, a))
      for (const oldDir of dirs.slice(1)) {
        const oldPath = join(agentRoot, oldDir)
        await setWritableTree(oldPath, hostPlatform)
        await rm(oldPath, { recursive: true, force: true }).catch(() => undefined)
      }
    } catch {
      // Retry next launch
    }

    emitProgress({ percent: 100, phase: 'finalizing', doneFiles: fileEntries.length, totalFiles: fileEntries.length }, true)
    return record
  } finally {
    await archive?.close().catch(() => undefined)
    if (existsSync(stagingDir)) {
      await setWritableTree(stagingDir, hostPlatform)
      await rm(stagingDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }).catch(() => undefined)
    }
  }
}

async function verifyExtractedTreeInProcess(
  versionDir: string,
  entries: readonly AgentRuntimeManifestEntry[],
): Promise<{ ok: true } | { ok: false; reason: string }> {
  const expectedMap = new Map(entries.map(e => [e.path, e]))
  const seen = new Set<string>()

  const walk = async (dir: string, relBase: string): Promise<string | undefined> => {
    const dirEntries = await readdir(dir, { withFileTypes: true })
    for (const item of dirEntries) {
      const rel = relBase === '' ? item.name : relBase + '/' + item.name
      if (rel === 'runtime.json') continue
      const full = join(dir, item.name)
      const stat = await lstat(full)
      if (stat.isDirectory()) {
        const err = await walk(full, rel)
        if (err !== undefined) return err
        continue
      }
      const expected = expectedMap.get(rel)
      if (expected === undefined) return 'unexpected extra file: ' + rel
      seen.add(rel)

      if (expected.kind === 'symlink') {
        if (!stat.isSymbolicLink()) return 'expected symlink at ' + rel
        const target = await readlink(full)
        if (target !== expected.target) return 'symlink target modified at ' + rel
      } else {
        if (stat.isSymbolicLink() || !stat.isFile()) return 'expected regular file at ' + rel
        if (stat.size !== expected.size) return 'size mismatch at ' + rel
        const actualSha = await sha256File(full, expected.size)
        if (actualSha !== expected.sha256) return 'content hash mismatch at ' + rel
      }
    }
    return undefined
  }

  const walkErr = await walk(versionDir, '')
  if (walkErr !== undefined) return { ok: false, reason: walkErr }
  if (seen.size !== expectedMap.size) {
    for (const key of expectedMap.keys()) {
      if (!seen.has(key)) return { ok: false, reason: 'missing file: ' + key }
    }
  }
  return { ok: true }
}

function verifyExtractedTreeInSubprocess(
  versionDir: string,
  entries: readonly AgentRuntimeManifestEntry[],
  workerPath?: string,
): Promise<{ ok: true } | { ok: false; reason: string }> {
  const resolvedWorker = resolveRuntimeWorkerPath({ workerPath })
  if (resolvedWorker === undefined) {
    return verifyExtractedTreeInProcess(versionDir, entries)
  }
  return new Promise((resolvePromise) => {
    let settled = false
    let stdoutBuf = ''
    let stderrBuf = ''
    let child: ReturnType<typeof spawn>
    try {
      child = spawn(process.execPath, [resolvedWorker, 'verify'], {
        env: {
          ...process.env,
          ELECTRON_RUN_AS_NODE: '1',
          UV_THREADPOOL_SIZE: process.platform === 'win32' ? '32' : '16',
        },
        windowsHide: true,
        stdio: ['pipe', 'pipe', 'pipe'],
      })
    } catch {
      void verifyExtractedTreeInProcess(versionDir, entries).then(resolvePromise, (err: unknown) => {
        resolvePromise({ ok: false, reason: err instanceof Error ? err.message : String(err) })
      })
      return
    }

    const finish = (res: { ok: true } | { ok: false; reason: string }): void => {
      if (settled) return
      settled = true
      resolvePromise(res)
    }

    child.stdout?.on('data', (chunk: Buffer) => {
      stdoutBuf += chunk.toString('utf8')
    })
    child.stderr?.on('data', (chunk: Buffer) => {
      if (stderrBuf.length < 4096) stderrBuf += chunk.toString('utf8')
    })
    child.once('error', () => {
      if (settled || stdoutBuf.trim() !== '') return
      settled = true
      void verifyExtractedTreeInProcess(versionDir, entries).then(resolvePromise, (err: unknown) => {
        resolvePromise({ ok: false, reason: err instanceof Error ? err.message : String(err) })
      })
    })
    child.once('close', (code) => {
      if (settled) return
      const line = stdoutBuf.trim().split(/\r?\n/).pop() ?? ''
      if (line !== '') {
        try {
          finish(JSON.parse(line) as { ok: true } | { ok: false; reason: string })
          return
        } catch {
          // Fall through to error message below.
        }
      }
      const detail = stderrBuf.trim()
      finish({ ok: false, reason: `integrity subprocess exited unexpectedly (code=${String(code)})${detail !== '' ? ': ' + detail : ''}` })
    })
    child.stdin?.on('error', () => {
      // Ignore EPIPE if the subprocess exited early.
    })
    child.stdin?.end(JSON.stringify({ versionDir, entries }))
  })
}

export async function verifyInstalledRuntime(options: {
  versionDir: string
  record: InstalledRuntimeRecord
  platform: AgentRuntimePlatform
  publicKeys?: readonly PublicKeyRecord[]
  expectedOrgSha256?: string
  orgZipManifestSha256?: string
  secrets?: () => SecretCodec | Promise<SecretCodec>
  workerPath?: string
}): Promise<{ ok: true } | { ok: false; reason: string }> {
  const {
    versionDir,
    record,
    platform,
    publicKeys = AGENT_RUNTIME_PUBLIC_KEYS,
    expectedOrgSha256,
    orgZipManifestSha256,
    secrets,
    workerPath,
  } = options
  const manifestPath = join(versionDir, 'runtime.json')
  let manifestRaw: Buffer
  try {
    const st = lstatSync(manifestPath)
    if (st.isSymbolicLink() || !st.isFile()) return { ok: false, reason: 'runtime.json must be a regular file' }
    if (st.size > MAX_MANIFEST_JSON_BYTES) return { ok: false, reason: 'runtime.json exceeds size limit' }
    manifestRaw = readFileSync(manifestPath)
  } catch {
    return { ok: false, reason: 'missing or unreadable runtime.json' }
  }
  const actualManifestSha = createHash('sha256').update(manifestRaw).digest('hex')
  if (record.manifestSha256 !== undefined && actualManifestSha !== record.manifestSha256.toLowerCase()) {
    return { ok: false, reason: 'runtime.json hash mismatch' }
  }

  let rawDoc: unknown
  try {
    rawDoc = JSON.parse(manifestRaw.toString('utf8')) as unknown
  } catch {
    return { ok: false, reason: 'invalid runtime.json' }
  }

  const signed = isSignedDocument(rawDoc) ? rawDoc : undefined
  const signature = signed === undefined ? undefined : verifyDocument(signed, publicKeys)
  let payload: unknown
  if (signature?.ok === true) {
    payload = signature.value
  } else {
    const normalizedOrgSha = expectedOrgSha256?.toLowerCase()
    if (record.trust !== 'org-pinned' || normalizedOrgSha === undefined || record.zipSha256?.toLowerCase() !== normalizedOrgSha) {
      return { ok: false, reason: signature === undefined ? 'manifest is unsigned' : `manifest signature invalid (${signature.reason})` }
    }
    let trusted = actualManifestSha === orgZipManifestSha256?.toLowerCase()
      || (record.hardened === true && actualManifestSha === normalizedOrgSha)
    if (!trusted && typeof record.manifestSha256Sealed === 'string') {
      const anchorSecrets = await secrets?.()
      if (anchorSecrets?.encrypted === true) {
        try {
          const opened = JSON.parse(anchorSecrets.open(record.manifestSha256Sealed)) as { zipSha256?: unknown; manifestSha256?: unknown }
          trusted = typeof opened.zipSha256 === 'string' && opened.zipSha256.toLowerCase() === normalizedOrgSha
            && typeof opened.manifestSha256 === 'string' && opened.manifestSha256.toLowerCase() === actualManifestSha
        } catch {
          trusted = false
        }
      }
    }
    if (!trusted) return { ok: false, reason: 'org-pinned manifest cannot be verified without source zip or sealed anchor' }
    payload = signed === undefined ? rawDoc : signed.payload
  }

  const validated = validateAgentRuntimeManifest(payload, platform)
  if (!validated.ok) return { ok: false, reason: validated.reason }
  return verifyExtractedTreeInSubprocess(versionDir, validated.value.entries, workerPath)
}

export function isDirectoryReadOnlyForCurrentUser(dirPath: string): boolean {
  if (!existsSync(dirPath)) return false
  const probe = join(dirPath, '.dsh-write-probe-' + String(process.pid) + '-' + randomBytes(4).toString('hex'))
  try {
    const fd = openSync(probe, 'wx')
    closeSync(fd)
    try { unlinkSync(probe) } catch {}
    return false
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code
    if (code === 'EACCES' || code === 'EPERM' || code === 'EROFS') return true
    return false
  }
}

export function isHardenedTreeReadOnly(
  dirPath: string,
  managedAgentRoot: string,
  isDirReadOnly: (dir: string) => boolean = isDirectoryReadOnlyForCurrentUser,
): boolean {
  if (!isDirReadOnly(dirPath)) return false
  if (existsSync(managedAgentRoot) && !isDirReadOnly(managedAgentRoot)) return false
  for (const sub of ['python', 'node_modules']) {
    const subDir = join(dirPath, sub)
    if (existsSync(subDir) && !isDirReadOnly(subDir)) return false
  }
  return true
}

export interface HardenedRuntimeCandidate {
  dir: string
  manifest: AgentRuntimeManifest
  manifestSha256: string
  zipSha256?: string
  trust: RuntimeTrustKind
  belowMinAllowed: boolean
  orgZipManifestSha256?: string
}

export function findHardenedSystemRuntime(options: {
  managedDir: string
  platform: AgentRuntimePlatform
  publicKeys?: readonly PublicKeyRecord[]
  expectedOrgSha256?: string
  orgZipManifestSha256?: string
  minAllowedVersion?: string
  isDirReadOnly?: (dir: string) => boolean
  log?: (line: string) => void
}): HardenedRuntimeCandidate | undefined {
  const {
    managedDir,
    platform,
    publicKeys = AGENT_RUNTIME_PUBLIC_KEYS,
    expectedOrgSha256,
    orgZipManifestSha256,
    minAllowedVersion,
    isDirReadOnly = isDirectoryReadOnlyForCurrentUser,
    log,
  } = options
  const agentDir = join(managedDir, 'runtimes', 'agent')
  if (!existsSync(agentDir)) return undefined

  let agentDirReal: string
  let dirNames: string[]
  try {
    agentDirReal = realpathSync(agentDir)
    dirNames = readdirSync(agentDir, { withFileTypes: true })
      .filter(d => d.isDirectory() && parseRuntimeVersion(d.name) !== undefined)
      .map(d => d.name)
      .sort((a, b) => compareRuntimeVersion(b, a))
  } catch {
    return undefined
  }

  const normalizedOrgSha = normalizePinnedSha256(expectedOrgSha256)
  const normalizedOrgManifestSha = normalizePinnedSha256(orgZipManifestSha256)
  const orgPinned = normalizedOrgSha !== undefined

  for (const name of dirNames) {
    const dir = join(agentDir, name)
    let dirReal: string
    try {
      dirReal = realpathSync(dir)
    } catch {
      continue
    }
    if (!isPathInsideDir(dirReal, agentDirReal, process.platform)) {
      log?.(`[desktop] agent python: ignoring hardened dir outside managed root (${dir})`)
      continue
    }
    const manifestPath = join(dir, 'runtime.json')
    if (!existsSync(manifestPath)) continue

    if (!isHardenedTreeReadOnly(dir, agentDir, isDirReadOnly)) {
      log?.(`[desktop] agent python: ignoring writable system runtime dir (${dir}), falling back to normal channel`)
      continue
    }

    let manifestRaw: Buffer
    let rawDoc: unknown
    try {
      manifestRaw = readFileSync(manifestPath)
      rawDoc = JSON.parse(manifestRaw.toString('utf8')) as unknown
    } catch {
      continue
    }
    const manifestSha256 = createHash('sha256').update(manifestRaw).digest('hex')

    let trust: RuntimeTrustKind | undefined
    let payload: unknown
    let zipSha256: string | undefined

    const verified = isSignedDocument(rawDoc) ? verifyDocument(rawDoc, publicKeys) : undefined

    if (normalizedOrgSha !== undefined) {
      const matchesManifestPin = manifestSha256 === normalizedOrgSha
        || (normalizedOrgManifestSha !== undefined && manifestSha256 === normalizedOrgManifestSha)
      if (!matchesManifestPin) continue
      trust = verified?.ok === true ? 'official-signed' : 'org-pinned'
      payload = isSignedDocument(rawDoc) ? (verified?.ok === true ? verified.value : rawDoc.payload) : rawDoc
      zipSha256 = normalizedOrgSha
    } else {
      if (verified?.ok !== true) continue
      trust = 'official-signed'
      payload = verified.value
    }

    const validated = validateAgentRuntimeManifest(payload, platform)
    if (!validated.ok) continue
    const belowMinAllowed = minAllowedVersion !== undefined
      && compareRuntimeVersion(validated.value.runtimeVersion, minAllowedVersion) < 0
    if (belowMinAllowed && !orgPinned) continue

    return {
      dir,
      manifest: validated.value,
      manifestSha256,
      ...zipSha256 !== undefined && { zipSha256 },
      trust,
      belowMinAllowed,
      ...(normalizedOrgManifestSha !== undefined && { orgZipManifestSha256: normalizedOrgManifestSha }),
    }
  }

  return undefined
}

export interface BuiltinUnpackedCandidate {
  dir: string
  manifest: AgentRuntimeManifest
  manifestSha256: string
  zipSha256?: string
  belowMinAllowed: boolean
}

export function findBuiltinUnpackedRuntime(options: {
  searchDirs: readonly string[]
  platform: AgentRuntimePlatform
  publicKeys?: readonly PublicKeyRecord[]
  expectedOrgSha256?: string
  pin?: AgentRuntimePin
  minAllowedVersion?: string
  log?: (line: string) => void
}): BuiltinUnpackedCandidate | undefined {
  const {
    searchDirs,
    platform,
    publicKeys = AGENT_RUNTIME_PUBLIC_KEYS,
    expectedOrgSha256,
    pin,
    minAllowedVersion,
    log,
  } = options
  const orgPinned = normalizePinnedSha256(expectedOrgSha256) !== undefined
  const pinZipSha = normalizePinnedSha256(pin?.packages[platform]?.sha256)
  let best: BuiltinUnpackedCandidate | undefined

  for (const baseDir of searchDirs) {
    if (!existsSync(baseDir)) continue
    let baseReal: string
    let dirNames: string[]
    try {
      baseReal = realpathSync(baseDir)
      dirNames = readdirSync(baseDir, { withFileTypes: true })
        .filter(d => d.isDirectory() && parseRuntimeVersion(d.name) !== undefined)
        .map(d => d.name)
        .sort((a, b) => compareRuntimeVersion(b, a))
    } catch {
      continue
    }

    for (const name of dirNames) {
      if (best !== undefined && compareRuntimeVersion(name, best.manifest.runtimeVersion) <= 0) {
        break
      }
      const dir = join(baseDir, name)
      let dirReal: string
      try {
        dirReal = realpathSync(dir)
      } catch {
        continue
      }
      if (!isPathInsideDir(dirReal, baseReal, process.platform)) {
        log?.(`[desktop] agent python: ignoring preinstalled dir outside resource root (${dir})`)
        continue
      }

      const manifestPath = join(dir, 'runtime.json')
      let manifestRaw: Buffer
      try {
        const st = lstatSync(manifestPath)
        if (st.isSymbolicLink() || !st.isFile() || st.size > MAX_MANIFEST_JSON_BYTES) continue
        manifestRaw = readFileSync(manifestPath)
      } catch {
        continue
      }

      let rawDoc: unknown
      try {
        rawDoc = JSON.parse(manifestRaw.toString('utf8')) as unknown
      } catch {
        continue
      }
      if (!isSignedDocument(rawDoc)) continue
      const verified = verifyDocument(rawDoc, publicKeys)
      if (!verified.ok) continue

      const validated = validateAgentRuntimeManifest(verified.value, platform)
      if (!validated.ok || validated.value.runtimeVersion !== name) continue

      const belowMinAllowed = minAllowedVersion !== undefined
        && compareRuntimeVersion(validated.value.runtimeVersion, minAllowedVersion) < 0
      if (belowMinAllowed && !orgPinned) continue

      const manifestSha256 = createHash('sha256').update(manifestRaw).digest('hex')
      const zipSha256 = pin !== undefined && pin.runtimeVersion === validated.value.runtimeVersion && pinZipSha !== undefined
        ? pinZipSha
        : undefined

      best = {
        dir,
        manifest: validated.value,
        manifestSha256,
        ...zipSha256 !== undefined && { zipSha256 },
        belowMinAllowed,
      }
      break
    }
  }

  return best
}

export interface AgentRuntimeControllerOptions {
  appDir: string
  clientHome: () => string
  resourcesPath: string
  isPackaged: boolean
  managedDir: () => string
  enterpriseActive: () => boolean
  enterprisePythonMode: () => AgentRuntimePythonMode
  enterpriseRuntimePolicy: () => AgentRuntimePolicy | undefined
  personalPythonSource: () => 'auto' | 'bundled'
  setPersonalPythonSource: (source: 'auto' | 'bundled') => void
  autoImportDisabled: () => boolean
  setAutoImportDisabled: (disabled: boolean) => void
  chinese: () => boolean
  publicKeys?: readonly PublicKeyRecord[]
  secrets?: () => SecretCodec | Promise<SecretCodec>
  fetchImpl?: RuntimeFetch
  isDirReadOnly?: (dir: string) => boolean
  onStatusChanged?: () => void
  onProgressChanged?: () => void
  onRuntimeActivated?: () => void
  log?: (line: string) => void
}

export function createAgentRuntimeController(options: AgentRuntimeControllerOptions) {
  const {
    appDir, clientHome, resourcesPath, isPackaged, managedDir, enterpriseActive,
    enterprisePythonMode, enterpriseRuntimePolicy, personalPythonSource,
    setPersonalPythonSource, autoImportDisabled, setAutoImportDisabled, chinese,
    publicKeys = AGENT_RUNTIME_PUBLIC_KEYS, secrets, fetchImpl = fetch,
    isDirReadOnly = isDirectoryReadOnlyForCurrentUser,
    onStatusChanged, onProgressChanged, onRuntimeActivated, log = (line: string) => { console.log(line) },
  } = options

  const platform = currentAgentPlatform()
  const runtimeWorkerPath = resolveRuntimeWorkerPath({ appDir, resourcesPath, isPackaged })
  const pin = loadPinManifest(join(appDir, 'runtime-packs', 'agent', 'pin.json'))
    ?? loadPinManifest(join(resourcesPath, 'agent-runtime', 'pin.json'))

  let localPythonMemo: LocalPythonProbe | undefined
  let localOfficeMemo: { path: string; capabilities: AgentRuntimeCapabilities } | undefined
  let installingProgress: number | undefined
  let installingDetail: ImportProgressDetail | undefined
  let lastProgressNotifyAt = 0
  let integrityState: AgentRuntimeDiagnostics['integrity'] = 'none'
  let corruptReason: string | undefined
  let repairing = false
  let lastError: string | undefined
  let syncChain: Promise<void> = Promise.resolve()
  let lastLoggedKey = ''
  let pendingActivationRestart = false
  let missingShimsLocaleMemo: boolean | undefined

  function agentRoot(): string { return join(clientHome(), 'runtimes', 'agent') }
  function managedAgentRoot(): string { return join(managedDir(), 'runtimes', 'agent') }
  function currentDir(): string { return join(agentRoot(), 'current') }
  function missingDir(): string { return join(clientHome(), 'runtimes', 'agent-missing') }
  function downloadDir(): string { return join(clientHome(), 'runtimes', '.download') }
  function installedJsonPath(): string { return join(agentRoot(), 'installed.json') }

  function builtinResourceDirs(): string[] {
    if (platform === undefined) return []
    return isPackaged
      ? [join(resourcesPath, 'agent-runtime')]
      : [join(appDir, '.agent-runtime', platform), join(resourcesPath, 'agent-runtime')]
  }

  function findBuiltinZip(): string | undefined {
    for (const dir of builtinResourceDirs()) {
      if (!existsSync(dir)) continue
      try {
        const zip = readdirSync(dir).filter(n => n.endsWith('.zip')).sort()[0]
        if (zip !== undefined) return join(dir, zip)
      } catch {
        // Ignore unreadable dir
      }
    }
    return undefined
  }

  function findBuiltinUnpacked(expectedOrgSha256?: string): BuiltinUnpackedCandidate | undefined {
    if (platform === undefined) return undefined
    return findBuiltinUnpackedRuntime({
      searchDirs: builtinResourceDirs(),
      platform,
      publicKeys,
      expectedOrgSha256,
      pin,
      minAllowedVersion: pin?.minAllowedVersion,
      log,
    })
  }

  function findSystemZips(): string[] {
    if (platform === undefined) return []
    const dir = join(managedDir(), 'runtimes')
    if (!existsSync(dir)) return []
    try {
      const files = readdirSync(dir).filter(n => n.endsWith('.zip')).sort((a, b) => {
        const aPlat = a.includes(platform) ? 0 : 1
        const bPlat = b.includes(platform) ? 0 : 1
        return aPlat !== bPlat ? aPlat - bPlat : a.localeCompare(b)
      })
      return files.map(n => join(dir, n))
    } catch {
      return []
    }
  }

  function readInstalledRecordRaw(): InstalledRuntimeRecord | undefined {
    try {
      const raw = JSON.parse(readFileSync(installedJsonPath(), 'utf8')) as Partial<InstalledRuntimeRecord>
      if (typeof raw.runtimeVersion !== 'string' || parseRuntimeVersion(raw.runtimeVersion) === undefined) return undefined
      if (typeof raw.pythonVersion !== 'string' || raw.platform !== platform) return undefined
      if (raw.zipSha256 !== undefined && typeof raw.zipSha256 !== 'string') return undefined
      if (raw.manifestSha256 !== undefined && typeof raw.manifestSha256 !== 'string') return undefined
      const hasZipSha = typeof raw.zipSha256 === 'string' && raw.zipSha256 !== ''
      const hasManifestSha = typeof raw.manifestSha256 === 'string' && raw.manifestSha256 !== ''
      if (!hasZipSha && !hasManifestSha) return undefined
      return raw as InstalledRuntimeRecord
    } catch {
      return undefined
    }
  }

  function resolveVerifiedVersionDir(raw: InstalledRuntimeRecord): { verDir: string } | { invalidReason: string; stalePreinstalled?: boolean } {
    let verDir: string
    if (raw.hardened === true) {
      if (typeof raw.hardenedDir !== 'string' || raw.hardenedDir === '') {
        return { invalidReason: 'missing hardened directory in installed record' }
      }
      try {
        const mRootReal = realpathSync(managedAgentRoot())
        const hReal = realpathSync(raw.hardenedDir)
        if (!isPathInsideDir(hReal, mRootReal, process.platform)) {
          return { invalidReason: 'hardened directory outside managed root' }
        }
      } catch {
        return { invalidReason: 'hardened directory inaccessible' }
      }
      verDir = raw.hardenedDir
    } else if (raw.sourceKind === 'builtin-unpacked') {
      if (typeof raw.preinstalledDir !== 'string' || raw.preinstalledDir === '') {
        return { invalidReason: 'missing preinstalled directory in installed record', stalePreinstalled: true }
      }
      if (!existsSync(raw.preinstalledDir)) {
        return { invalidReason: 'preinstalled runtime directory missing', stalePreinstalled: true }
      }
      let insideBuiltin = false
      try {
        const pReal = realpathSync(raw.preinstalledDir)
        for (const baseDir of builtinResourceDirs()) {
          if (!existsSync(baseDir)) continue
          const bReal = realpathSync(baseDir)
          if (isPathInsideDir(pReal, bReal, process.platform)) {
            insideBuiltin = true
            break
          }
        }
      } catch {
        return { invalidReason: 'preinstalled directory inaccessible', stalePreinstalled: true }
      }
      if (!insideBuiltin) {
        return { invalidReason: 'preinstalled directory outside builtin resource root' }
      }
      verDir = raw.preinstalledDir
    } else {
      verDir = join(agentRoot(), raw.runtimeVersion)
    }
    if (!existsSync(verDir)) return { invalidReason: 'installed version directory missing' }
    try {
      const curStat = lstatSync(currentDir())
      if (!curStat.isSymbolicLink()) return { invalidReason: 'current link is not a symlink' }
      const curReal = realpathSync(currentDir())
      const verReal = realpathSync(verDir)
      if (!isSameDirectory(curReal, verReal, process.platform)) {
        return { invalidReason: 'current link points outside active version directory' }
      }
    } catch {
      return { invalidReason: 'current link missing or broken' }
    }
    return { verDir }
  }

  function readInstalled(): InstalledRuntimeRecord | undefined {
    const raw = readInstalledRecordRaw()
    if (raw === undefined) return undefined
    const checked = resolveVerifiedVersionDir(raw)
    if ('invalidReason' in checked) return undefined
    return raw
  }

  function effectiveMode(): AgentRuntimePythonMode {
    if (enterpriseActive()) return enterprisePythonMode()
    return personalPythonSource() === 'bundled' ? 'bundled' : 'local-first'
  }

  function getLocalPython(): LocalPythonProbe {
    if (localPythonMemo !== undefined) return localPythonMemo
    localPythonMemo = detectLocalPython({
      excludeDirs: [
        runtimeBinDir(currentDir()),
        missingDir(),
        join(clientHome(), 'bin'),
      ],
    })
    return localPythonMemo
  }

  function ensureMissingPythonShims(): void {
    const zh = chinese()
    const sentinel = join(missingDir(), process.platform === 'win32' ? 'python.cmd' : 'python3')
    if (missingShimsLocaleMemo === zh && existsSync(sentinel)) return
    try {
      writeMissingPythonShims(missingDir(), process.platform, zh)
      missingShimsLocaleMemo = zh
    } catch {
      // Best-effort
    }
  }

  function getToolEnv(): AgentToolEnv {
    const installed = readInstalled()
    const policy = enterpriseActive() ? enterpriseRuntimePolicy() : undefined
    const builtinZip = findBuiltinZip()
    const builtinUnpacked = findBuiltinUnpacked(policy?.packages?.[platform ?? 'win-x64']?.sha256)
    const hasOrgPackage = platform !== undefined && policy?.packages?.[platform] !== undefined
    const mode = effectiveMode()
    const usable = installed !== undefined && integrityState !== 'corrupted'

    const envResult = computeAgentToolEnv({
      platform: process.platform,
      arch: process.arch,
      currentDir: currentDir(),
      missingDir: missingDir(),
      mode,
      enterpriseActive: enterpriseActive(),
      enterpriseEnforced: enterpriseActive() && mode === 'bundled',
      hasBundledPack: builtinZip !== undefined || builtinUnpacked !== undefined,
      hasOrgPackage,
      installed: installed !== undefined
        ? { version: installed.runtimeVersion, pythonVersion: installed.pythonVersion, dir: currentDir(), usable }
        : undefined,
      installingProgress,
      installingDetail,
      localPython: getLocalPython(),
    })

    if (enterpriseActive() && mode === 'bundled') {
      ensureMissingPythonShims()
    }

    const logKey = envResult.python.kind === 'installing'
      ? `installing:${envResult.python.phase ?? ''}:${String(Math.floor(envResult.python.progress / 25) * 25)}`
      : JSON.stringify(envResult.python)
    if (logKey !== lastLoggedKey) {
      lastLoggedKey = logKey
      logStatus(envResult.python)
    }
    return envResult
  }

  function logStatus(status: PythonStatus): void {
    switch (status.kind) {
      case 'bundled':
        log(`[desktop] agent python: bundled ${status.version} (${status.dir})`)
        break
      case 'local':
        log(`[desktop] agent python: local ${status.version} (${status.path})`)
        break
      case 'placeholder':
        log('[desktop] agent python: placeholder only')
        break
      case 'installing':
        log(`[desktop] agent python: installing (${String(status.progress)}%)`)
        break
      case 'missing':
        log(`[desktop] agent python: missing${status.enforced ? ' (enforced)' : ''}`)
        break
      case 'unsupported':
        log('[desktop] agent python: unsupported on this platform')
        break
    }
  }

  function needsMacPythonFallback(): boolean {
    if (process.platform !== 'darwin') return false
    const env = getToolEnv()
    if (env.python.kind !== 'local') return false
    return !hasSystemPythonCommandOnPath(
      process.env['PATH'] ?? '',
      [join(clientHome(), 'bin'), runtimeBinDir(currentDir()), missingDir()],
      process.platform,
    )
  }

  async function runSerialized<T>(fn: () => Promise<T>): Promise<T> {
    const task = syncChain.then(fn, fn)
    syncChain = task.then(() => undefined, () => undefined)
    return task
  }

  async function executeImport(opts: {
    zipPath: string
    sourceKind: InstalledRuntimeRecord['sourceKind']
    sourceHint?: string
    expectedSha256?: string
    precomputedZipSha256?: string
    allowOrgPinnedUnsigned: boolean
    baseProgress?: number
    deferActivation?: boolean
  }): Promise<InstalledRuntimeRecord> {
    if (platform === undefined) throw new Error('unsupported platform for Agent runtime pack')
    const startPct = opts.baseProgress ?? 5
    installingProgress = startPct
    installingDetail = { percent: startPct, phase: 'verifying' }
    lastProgressNotifyAt = Date.now()
    onStatusChanged?.()
    try {
      log(`[desktop] agent python: importing ${opts.sourceKind} (${basename(opts.zipPath)})`)
      const record = await importRuntimeZip({
        zipPath: opts.zipPath,
        clientHome: clientHome(),
        platform,
        sourceKind: opts.sourceKind,
        sourceHint: opts.sourceHint,
        expectedSha256: opts.expectedSha256,
        precomputedZipSha256: opts.precomputedZipSha256,
        minAllowedVersion: pin?.minAllowedVersion,
        publicKeys,
        allowOrgPinnedUnsigned: opts.allowOrgPinnedUnsigned,
        secrets,
        workerPath: runtimeWorkerPath,
        baseProgress: startPct,
        onProgressDetail: (detail) => {
          const prevPhase = installingDetail?.phase
          installingProgress = detail.percent
          installingDetail = detail
          const now = Date.now()
          if (detail.phase !== prevPhase || detail.percent >= 100) {
            lastProgressNotifyAt = now
            onStatusChanged?.()
          } else if (now - lastProgressNotifyAt >= PROGRESS_THROTTLE_MS) {
            lastProgressNotifyAt = now
            ;(onProgressChanged ?? onStatusChanged)?.()
          }
        },
      })
      integrityState = 'ok'
      corruptReason = undefined
      lastError = undefined
      installingProgress = undefined
      installingDetail = undefined
      lastLoggedKey = ''
      log(`[desktop] agent python: imported ${record.runtimeVersion} (${record.trust})`)
      if (record.belowMinAllowed === true) {
        log(`[desktop] agent python: warning — installed ${record.runtimeVersion} is below minimum allowed ${pin?.minAllowedVersion ?? 'unknown'} (allowed by organisation pin)`)
      }
      // Consume pendingActivationRestart after persistence so a setPersonalSource('bundled') arriving mid-import is never dropped.
      const shouldRestartForActivation = opts.deferActivation !== true && (
        pendingActivationRestart
        || (opts.sourceKind === 'manual' && getLocalPython().kind === 'found')
      )
      if (opts.deferActivation !== true) {
        pendingActivationRestart = false
      }
      if (shouldRestartForActivation) {
        onRuntimeActivated?.()
      }
      onStatusChanged?.()
      return record
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err)
      lastError = msg
      installingProgress = undefined
      installingDetail = undefined
      log(`[desktop] agent python: import rejected (${msg})`)
      onStatusChanged?.()
      throw err
    }
  }

  async function activateBuiltinUnpacked(
    candidate: BuiltinUnpackedCandidate,
    opts?: { deferActivation?: boolean },
  ): Promise<InstalledRuntimeRecord> {
    if (platform === undefined) throw new Error('unsupported platform for Agent runtime pack')
    installingProgress = 15
    installingDetail = { percent: 15, phase: 'verifying' }
    lastProgressNotifyAt = Date.now()
    onStatusChanged?.()
    try {
      const treeCheck = await verifyExtractedTreeInSubprocess(candidate.dir, candidate.manifest.entries, runtimeWorkerPath)
      if (!treeCheck.ok) {
        throw new Error(`preinstalled runtime integrity check failed: ${treeCheck.reason}`)
      }
      installingProgress = 90
      installingDetail = { percent: 90, phase: 'finalizing' }
      lastProgressNotifyAt = Date.now()
      onStatusChanged?.()
      const record: InstalledRuntimeRecord = {
        runtimeVersion: candidate.manifest.runtimeVersion,
        pythonVersion: candidate.manifest.pythonVersion,
        platform,
        ...candidate.zipSha256 !== undefined && { zipSha256: candidate.zipSha256 },
        manifestSha256: candidate.manifestSha256,
        trust: 'official-signed',
        sourceKind: 'builtin-unpacked',
        sourceHint: candidate.dir,
        preinstalledDir: candidate.dir,
        installedAt: new Date().toISOString(),
        ...candidate.belowMinAllowed && { belowMinAllowed: true },
      }
      await mkdir(agentRoot(), { recursive: true })
      await switchCurrentLink(agentRoot(), candidate.dir, process.platform)
      const installedPath = installedJsonPath()
      const tmpInstalled = installedPath + '.' + String(process.pid) + '.tmp'
      await writeFile(tmpInstalled, JSON.stringify(record, null, 2) + '\n', { mode: 0o600 })
      await renameWithRetry(tmpInstalled, installedPath)
      integrityState = 'ok'
      corruptReason = undefined
      lastError = undefined
      installingProgress = undefined
      installingDetail = undefined
      lastLoggedKey = ''
      log(`[desktop] agent python: activated preinstalled runtime ${candidate.manifest.runtimeVersion} (${candidate.dir})`)
      if (candidate.belowMinAllowed) {
        log(`[desktop] agent python: warning — preinstalled ${candidate.manifest.runtimeVersion} is below minimum allowed ${pin?.minAllowedVersion ?? 'unknown'} (allowed by organisation pin)`)
      }
      const shouldRestartForActivation = opts?.deferActivation !== true && pendingActivationRestart
      if (opts?.deferActivation !== true) {
        pendingActivationRestart = false
      }
      if (shouldRestartForActivation) {
        onRuntimeActivated?.()
      }
      onStatusChanged?.()
      return record
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err)
      lastError = msg
      installingProgress = undefined
      installingDetail = undefined
      log(`[desktop] agent python: preinstalled runtime rejected (${msg})`)
      onStatusChanged?.()
      throw err
    }
  }

  async function inspectSystemZipPool(
    targetPlatform: AgentRuntimePlatform,
    expectedOrgSha: string | undefined,
  ): Promise<{
    orgMatched?: { path: string; sha256: string; manifestSha256?: string }
    bestSigned?: { path: string; sha256?: string; version: string; manifestSha256: string }
  }> {
    const candidates = findSystemZips()
    const normalizedOrg = expectedOrgSha?.toLowerCase()
    let orgMatched: { path: string; sha256: string; manifestSha256?: string } | undefined
    let bestSigned: { path: string; sha256?: string; version: string; manifestSha256: string } | undefined

    for (const candidatePath of candidates) {
      let zipSha: string | undefined
      if (normalizedOrg !== undefined) {
        zipSha = await sha256File(candidatePath).catch(() => undefined)
        if (zipSha?.toLowerCase() === normalizedOrg && orgMatched === undefined) {
          const hdr = await inspectZipManifestHeader(candidatePath, targetPlatform, publicKeys)
          orgMatched = {
            path: candidatePath,
            sha256: zipSha,
            ...hdr.ok && { manifestSha256: hdr.manifestSha256 },
          }
        }
      }
      const hdr = await inspectZipManifestHeader(candidatePath, targetPlatform, publicKeys)
      if (hdr.ok && hdr.signed) {
        if (bestSigned === undefined || compareRuntimeVersion(hdr.manifest.runtimeVersion, bestSigned.version) > 0) {
          bestSigned = {
            path: candidatePath,
            ...zipSha !== undefined && { sha256: zipSha },
            version: hdr.manifest.runtimeVersion,
            manifestSha256: hdr.manifestSha256,
          }
        }
      }
    }
    return { orgMatched, bestSigned }
  }

  async function syncAndVerify(): Promise<void> {
    try {
      if (platform === undefined) return
      await cleanupStaleRuntimeArtifacts(clientHome())

      const builtinZip = findBuiltinZip()
      const builtinSha = builtinZip !== undefined ? await sha256File(builtinZip).catch(() => undefined) : undefined
      const policy = enterpriseActive() ? enterpriseRuntimePolicy() : undefined
      const expectedOrgSha = enterpriseActive() ? policy?.packages?.[platform]?.sha256 : undefined
      const builtinUnpacked = findBuiltinUnpacked(expectedOrgSha)
      const systemPool = await inspectSystemZipPool(platform, expectedOrgSha)

      let orgZipManifestSha256: string | undefined
      if (expectedOrgSha !== undefined) {
        if (builtinSha?.toLowerCase() === expectedOrgSha.toLowerCase() && builtinZip !== undefined) {
          const sourceHeader = await inspectZipManifestHeader(builtinZip, platform, publicKeys)
          if (sourceHeader.ok) orgZipManifestSha256 = sourceHeader.manifestSha256
        } else if (systemPool.orgMatched?.manifestSha256 !== undefined) {
          orgZipManifestSha256 = systemPool.orgMatched.manifestSha256
        }
      }

      // 1. Startup integrity verification if something is already installed.
      const rawInstalled = readInstalledRecordRaw()
      let installed = readInstalled()
      let corruptedRecord: InstalledRuntimeRecord | undefined

      if (rawInstalled !== undefined && installed === undefined) {
        const checked = resolveVerifiedVersionDir(rawInstalled)
        const reason = 'invalidReason' in checked ? checked.invalidReason : 'current link verification failed'
        const stalePreinstalled = 'stalePreinstalled' in checked && checked.stalePreinstalled === true
          && rawInstalled.sourceKind === 'builtin-unpacked'
          && (builtinUnpacked !== undefined || builtinZip !== undefined)
        await clearCurrentLink(agentRoot())
        lastLoggedKey = ''
        if (rawInstalled.hardened === true) {
          repairing = false
          integrityState = 'corrupted'
          corruptReason = reason
          log(`[desktop] agent python: hardened runtime integrity check failed (${reason}), disabled without auto-repair`)
          onStatusChanged?.()
          return
        }
        if (stalePreinstalled) {
          integrityState = 'none'
          corruptReason = undefined
          log(`[desktop] agent python: preinstalled runtime relocated or upgraded (${reason}), refreshing`)
        } else {
          corruptedRecord = rawInstalled
          repairing = true
          integrityState = 'corrupted'
          corruptReason = reason
          log(`[desktop] agent python: integrity check failed (${reason}), repairing`)
          onStatusChanged?.()
        }
      } else if (installed !== undefined) {
        integrityState = 'checking'
        onStatusChanged?.()
        const versionDir = installed.hardened === true && typeof installed.hardenedDir === 'string'
          ? installed.hardenedDir
          : installed.sourceKind === 'builtin-unpacked' && typeof installed.preinstalledDir === 'string'
            ? installed.preinstalledDir
            : join(agentRoot(), installed.runtimeVersion)
        let result: { ok: true } | { ok: false; reason: string }
        if (installed.hardened === true && !isHardenedTreeReadOnly(versionDir, managedAgentRoot(), isDirReadOnly)) {
          result = { ok: false, reason: 'hardened runtime directory became writable by current user' }
        } else {
          result = await verifyInstalledRuntime({
            versionDir,
            record: installed,
            platform,
            publicKeys,
            expectedOrgSha256: expectedOrgSha,
            orgZipManifestSha256,
            secrets,
            workerPath: runtimeWorkerPath,
          })
        }
        if (!result.ok) {
          await clearCurrentLink(agentRoot())
          lastLoggedKey = ''
          if (installed.hardened === true) {
            repairing = false
            integrityState = 'corrupted'
            corruptReason = result.reason
            log(`[desktop] agent python: hardened runtime integrity check failed (${result.reason}), disabled without auto-repair`)
            onStatusChanged?.()
            return
          }
          corruptedRecord = installed
          repairing = true
          integrityState = 'corrupted'
          corruptReason = result.reason
          log(`[desktop] agent python: integrity check failed (${result.reason}), repairing`)
          onStatusChanged?.()
          installed = undefined
        } else {
          integrityState = 'ok'
          corruptReason = undefined
          onStatusChanged?.()
        }
      }

      // 2. Check Section 5.7 Hardened Deployment (administrator-only writable dir under managedDir/runtimes/agent/<ver>).
      const canActivateHardened = enterpriseActive() || effectiveMode() === 'bundled' || !autoImportDisabled()
      const hardened = canActivateHardened
        ? findHardenedSystemRuntime({
            managedDir: managedDir(),
            platform,
            publicKeys,
            expectedOrgSha256: expectedOrgSha,
            orgZipManifestSha256,
            minAllowedVersion: pin?.minAllowedVersion,
            isDirReadOnly,
            log,
          })
        : undefined
      if (hardened !== undefined) {
        const shouldActivateHardened = installed === undefined
          || (installed.hardened === true && (
            installed.hardenedDir !== hardened.dir
            || (expectedOrgSha !== undefined && installed.zipSha256?.toLowerCase() !== expectedOrgSha.toLowerCase())
            || compareRuntimeVersion(hardened.manifest.runtimeVersion, installed.runtimeVersion) > 0
          ))
          || (installed.hardened !== true && (
            expectedOrgSha !== undefined
            || compareRuntimeVersion(hardened.manifest.runtimeVersion, installed.runtimeVersion) >= 0
          ))
        if (shouldActivateHardened) {
          integrityState = 'checking'
          onStatusChanged?.()
          const treeCheck = await verifyExtractedTreeInSubprocess(hardened.dir, hardened.manifest.entries, runtimeWorkerPath)
          const anchorSecrets = treeCheck.ok && hardened.trust === 'org-pinned' && hardened.manifestSha256 !== expectedOrgSha?.toLowerCase()
            ? await secrets?.()
            : undefined
          const sealedAnchor = anchorSecrets?.encrypted === true && hardened.zipSha256 !== undefined
            ? anchorSecrets.seal(JSON.stringify({ zipSha256: hardened.zipSha256, manifestSha256: hardened.manifestSha256 }))
            : undefined
          const hardenedRecord: InstalledRuntimeRecord = {
            runtimeVersion: hardened.manifest.runtimeVersion,
            pythonVersion: hardened.manifest.pythonVersion,
            platform,
            ...hardened.zipSha256 !== undefined && { zipSha256: hardened.zipSha256 },
            manifestSha256: hardened.manifestSha256,
            ...sealedAnchor !== undefined && { manifestSha256Sealed: sealedAnchor },
            trust: hardened.trust,
            sourceKind: 'system',
            sourceHint: hardened.dir,
            installedAt: new Date().toISOString(),
            ...hardened.belowMinAllowed && { belowMinAllowed: true },
            hardened: true,
            hardenedDir: hardened.dir,
          }
          await mkdir(agentRoot(), { recursive: true })
          const installedPath = installedJsonPath()
          const tmpInstalled = installedPath + '.' + String(process.pid) + '.tmp'
          await writeFile(tmpInstalled, JSON.stringify(hardenedRecord, null, 2) + '\n', { mode: 0o600 })
          await renameWithRetry(tmpInstalled, installedPath)

          if (!treeCheck.ok) {
            await clearCurrentLink(agentRoot())
            lastLoggedKey = ''
            repairing = false
            integrityState = 'corrupted'
            corruptReason = treeCheck.reason
            log(`[desktop] agent python: hardened runtime integrity check failed (${treeCheck.reason}), disabled without auto-repair`)
            onStatusChanged?.()
            return
          }

          const hadLocalPython = getLocalPython().kind === 'found'
          const notifyActivated = pendingActivationRestart || hadLocalPython
          pendingActivationRestart = false
          await switchCurrentLink(agentRoot(), hardened.dir, process.platform)
          integrityState = 'ok'
          corruptReason = undefined
          lastError = undefined
          lastLoggedKey = ''
          repairing = false
          log(`[desktop] agent python: activated hardened runtime ${hardened.manifest.runtimeVersion} (${hardened.dir})`)
          if (hardened.belowMinAllowed) {
            log(`[desktop] agent python: warning — hardened ${hardened.manifest.runtimeVersion} is below minimum allowed ${pin?.minAllowedVersion ?? 'unknown'} (allowed by organisation pin)`)
          }
          if (notifyActivated) {
            onRuntimeActivated?.()
          }
          onStatusChanged?.()
          return
        }
      }

      // 3. Plan sync / upgrade / repair.
      const chosenSystem = expectedOrgSha !== undefined ? systemPool.orgMatched : systemPool.bestSigned
      const systemZip = chosenSystem?.path
      const systemSha = chosenSystem?.sha256
      const builtinUnpackedCorrupted = integrityState === 'corrupted'
        && corruptedRecord?.sourceKind === 'builtin-unpacked'
        && builtinUnpacked !== undefined
        && corruptedRecord.preinstalledDir === builtinUnpacked.dir
      const plan = planRuntimeSync({
        platform,
        mode: effectiveMode(),
        enterpriseActive: enterpriseActive(),
        policy: enterpriseActive() ? enterpriseRuntimePolicy() : undefined,
        pin,
        builtinZipExists: builtinZip !== undefined,
        builtinZipSha256: builtinSha,
        builtinUnpackedExists: builtinUnpacked !== undefined,
        builtinUnpackedVersion: builtinUnpacked?.manifest.runtimeVersion,
        builtinUnpackedZipSha256: builtinUnpacked?.zipSha256,
        builtinUnpackedCorrupted,
        systemZipPath: systemZip,
        systemZipSha256: systemSha,
        systemManifestVersion: systemPool.bestSigned?.version,
        systemManifestSigned: systemPool.bestSigned !== undefined,
        installed,
        installedCorrupted: integrityState === 'corrupted',
        localPython: getLocalPython(),
        autoImportDisabled: autoImportDisabled(),
      })

      if (
        integrityState === 'corrupted'
        && expectedOrgSha === undefined
        && corruptedRecord?.sourceKind === 'manual'
        && corruptedRecord.sourceHint !== undefined
        && existsSync(corruptedRecord.sourceHint)
      ) {
        try {
          await executeImport({
            zipPath: corruptedRecord.sourceHint,
            sourceKind: 'manual',
            sourceHint: corruptedRecord.sourceHint,
            allowOrgPinnedUnsigned: false,
          })
          return
        } catch {
          // Fall back to plan action below if original manual zip is no longer valid
        }
      }

      if (plan.action === 'none') {
        repairing = false
        if (pendingActivationRestart && readInstalled() !== undefined) {
          pendingActivationRestart = false
          onRuntimeActivated?.()
        }
        onStatusChanged?.()
        return
      }
      if (plan.action === 'error') {
        repairing = false
        lastError = plan.reason
        log(`[desktop] agent python: ${plan.reason ?? 'sync failed'}`)
        onStatusChanged?.()
        return
      }

      if (plan.action === 'activate-builtin-unpacked' && builtinUnpacked !== undefined) {
        await activateBuiltinUnpacked(builtinUnpacked)
      } else if (plan.action === 'import-builtin' && builtinZip !== undefined) {
        await executeImport({
          zipPath: builtinZip,
          sourceKind: 'builtin',
          expectedSha256: plan.expectedSha256,
          precomputedZipSha256: builtinSha,
          allowOrgPinnedUnsigned: !plan.requireSigned,
        })
      } else if (plan.action === 'import-system' && systemZip !== undefined) {
        await executeImport({
          zipPath: systemZip,
          sourceKind: 'system',
          sourceHint: systemZip,
          expectedSha256: plan.expectedSha256,
          precomputedZipSha256: systemSha,
          allowOrgPinnedUnsigned: !plan.requireSigned,
        })
      } else if (plan.action === 'download' && plan.url !== undefined && plan.expectedSha256 !== undefined) {
        installingProgress = 1
        installingDetail = { percent: 1, phase: 'downloading' }
        lastProgressNotifyAt = Date.now()
        onStatusChanged?.()
        const dl = await downloadRuntimeZip({
          url: plan.url,
          downloadDir: downloadDir(),
          expectedSha256: plan.expectedSha256,
          fetchImpl,
          onProgress: (pct) => {
            installingProgress = pct
            installingDetail = { percent: pct, phase: 'downloading' }
            const now = Date.now()
            if (now - lastProgressNotifyAt >= PROGRESS_THROTTLE_MS) {
              lastProgressNotifyAt = now
              ;(onProgressChanged ?? onStatusChanged)?.()
            }
          },
        })
        try {
          await executeImport({
            zipPath: dl.filePath,
            sourceKind: 'download',
            sourceHint: plan.url,
            expectedSha256: plan.expectedSha256,
            precomputedZipSha256: dl.sha256,
            allowOrgPinnedUnsigned: true,
            baseProgress: 45,
          })
        } finally {
          await rm(dl.filePath, { force: true }).catch(() => undefined)
        }
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err)
      lastError = msg
      if (integrityState === 'checking') {
        integrityState = 'corrupted'
        corruptReason = msg
      }
      log(`[desktop] agent python: sync error (${msg})`)
    } finally {
      repairing = false
      installingProgress = undefined
      installingDetail = undefined
      onStatusChanged?.()
    }
  }

  function startBackgroundMaintenance(): void {
    void runSerialized(syncAndVerify)
  }

  function onEnterprisePolicyChanged(): void {
    void runSerialized(syncAndVerify)
  }

  async function manualImport(zipPath: string): Promise<{ ok: boolean; error?: string; version?: string; activated?: boolean }> {
    return runSerialized(async () => {
      if (platform === undefined) {
        return { ok: false, error: chinese() ? '本平台暂不支持离线运行时包' : 'Offline runtime packs are not supported on this platform' }
      }
      try {
        const hadLocalPython = getLocalPython().kind === 'found'
        const shouldSwitchSource = !enterpriseActive() && hadLocalPython && personalPythonSource() === 'auto'
        if (!enterpriseActive()) {
          setAutoImportDisabled(false)
        }
        const record = await executeImport({
          zipPath,
          sourceKind: 'manual',
          sourceHint: zipPath,
          allowOrgPinnedUnsigned: false,
          deferActivation: shouldSwitchSource,
        })
        if (shouldSwitchSource) {
          pendingActivationRestart = false
          setPersonalPythonSource('bundled')
          lastLoggedKey = ''
          onStatusChanged?.()
          onRuntimeActivated?.()
        }
        return { ok: true, version: record.runtimeVersion, activated: shouldSwitchSource || !hadLocalPython }
      } catch (err) {
        return { ok: false, error: err instanceof Error ? err.message : String(err) }
      }
    })
  }

  async function installBuiltin(): Promise<{ ok: boolean; version?: string; error?: string }> {
    return runSerialized(async () => {
      if (platform === undefined) {
        return { ok: false, error: chinese() ? '本平台暂不支持内置离线运行时' : 'Built-in runtime is not supported on this platform' }
      }
      if (enterpriseActive()) {
        return { ok: false, error: chinese() ? '企业模式下由组织管理运行时' : 'Runtime is managed by your organisation' }
      }
      const rawRecord = readInstalledRecordRaw()
      if (rawRecord?.hardened === true) {
        const msg = chinese()
          ? '加固部署的运行时位于管理员只读系统目录，客户端无权限修复，请联系 IT'
          : 'Hardened runtime lives in an administrator read-only system directory and cannot be repaired by the client; contact IT'
        lastError = msg
        onStatusChanged?.()
        return { ok: false, error: msg }
      }
      const builtinUnpacked = findBuiltinUnpacked()
      const builtinZip = findBuiltinZip()
      if (builtinUnpacked === undefined && builtinZip === undefined) {
        const msg = 'No valid runtime archive is available to install'
        lastError = msg
        onStatusChanged?.()
        return { ok: false, error: msg }
      }

      const prevSource = personalPythonSource()
      const prevAutoDisabled = autoImportDisabled()
      const wasInstalled = readInstalled() !== undefined
      installingProgress = 3
      installingDetail = { percent: 3, phase: 'verifying' }
      lastProgressNotifyAt = Date.now()
      setAutoImportDisabled(false)
      setPersonalPythonSource('bundled')
      lastLoggedKey = ''
      onStatusChanged?.()

      try {
        let record: InstalledRuntimeRecord
        if (builtinUnpacked !== undefined && (
          builtinZip === undefined
          || pin === undefined
          || compareRuntimeVersion(builtinUnpacked.manifest.runtimeVersion, pin.runtimeVersion) >= 0
        )) {
          record = await activateBuiltinUnpacked(builtinUnpacked, { deferActivation: true })
        } else if (builtinZip !== undefined) {
          const expectedSha256 = normalizePinnedSha256(pin?.packages[platform]?.sha256)
          const builtinSha = expectedSha256 !== undefined ? await sha256File(builtinZip).catch(() => undefined) : undefined
          record = await executeImport({
            zipPath: builtinZip,
            sourceKind: 'builtin',
            expectedSha256,
            precomputedZipSha256: builtinSha,
            allowOrgPinnedUnsigned: false,
            deferActivation: true,
          })
        } else {
          throw new Error('No valid runtime archive is available to install')
        }
        pendingActivationRestart = false
        if (personalPythonSource() === 'bundled' || getLocalPython().kind !== 'found') {
          onRuntimeActivated?.()
        }
        return { ok: true, version: record.runtimeVersion }
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err)
        installingProgress = undefined
        installingDetail = undefined
        lastError = msg
        if (!wasInstalled) {
          pendingActivationRestart = false
          setPersonalPythonSource(prevSource)
          setAutoImportDisabled(prevAutoDisabled)
          lastLoggedKey = ''
        }
        onStatusChanged?.()
        return { ok: false, error: msg }
      }
    })
  }

  function recheck(): { ok: boolean; diagnostics: AgentRuntimeDiagnostics } {
    localPythonMemo = undefined
    localOfficeMemo = undefined
    const diagnostics = getDiagnostics(true)
    if (diagnostics.integrity !== 'corrupted' && (diagnostics.python.kind === 'bundled' || diagnostics.python.kind === 'local')) {
      lastError = undefined
      delete diagnostics.lastError
    }
    lastLoggedKey = ''
    onStatusChanged?.()
    return { ok: true, diagnostics }
  }

  async function repair(): Promise<{ ok: boolean; error?: string }> {
    return runSerialized(async () => {
      if (platform === undefined) return { ok: false, error: 'unsupported platform' }
      const rawRecord = readInstalledRecordRaw()
      if (rawRecord?.hardened === true) {
        const msg = chinese()
          ? '加固部署的运行时位于管理员只读系统目录，客户端无权限修复，请联系 IT'
          : 'Hardened runtime lives in an administrator read-only system directory and cannot be repaired by the client; contact IT'
        lastError = msg
        onStatusChanged?.()
        return { ok: false, error: msg }
      }
      repairing = true
      onStatusChanged?.()
      const installed = readInstalled()
      const policy = enterpriseActive() ? enterpriseRuntimePolicy() : undefined
      const orgPkg = enterpriseActive() ? policy?.packages?.[platform] : undefined

      // Try re-importing or re-activating from the matching source
      try {
        const builtinZip = findBuiltinZip()
        const builtinUnpacked = findBuiltinUnpacked(orgPkg?.sha256)
        const builtinSha = builtinZip !== undefined ? await sha256File(builtinZip).catch(() => undefined) : undefined
        const systemPool = await inspectSystemZipPool(platform, orgPkg?.sha256)
        let preinstalledIntegrityErr: unknown

        if (orgPkg !== undefined) {
          if (builtinUnpacked !== undefined && builtinUnpacked.zipSha256?.toLowerCase() === orgPkg.sha256.toLowerCase()) {
            try {
              await activateBuiltinUnpacked(builtinUnpacked)
              return { ok: true }
            } catch (err) {
              preinstalledIntegrityErr = err
            }
          }
          if (builtinZip !== undefined && builtinSha === orgPkg.sha256.toLowerCase()) {
            await executeImport({ zipPath: builtinZip, sourceKind: 'builtin', expectedSha256: orgPkg.sha256, precomputedZipSha256: builtinSha, allowOrgPinnedUnsigned: true })
            return { ok: true }
          }
          if (systemPool.orgMatched !== undefined) {
            await executeImport({ zipPath: systemPool.orgMatched.path, sourceKind: 'system', sourceHint: systemPool.orgMatched.path, expectedSha256: orgPkg.sha256, precomputedZipSha256: systemPool.orgMatched.sha256, allowOrgPinnedUnsigned: true })
            return { ok: true }
          }
          if (orgPkg.url !== undefined) {
            const dl = await downloadRuntimeZip({ url: orgPkg.url, downloadDir: downloadDir(), expectedSha256: orgPkg.sha256, fetchImpl })
            try {
              await executeImport({ zipPath: dl.filePath, sourceKind: 'download', sourceHint: orgPkg.url, expectedSha256: orgPkg.sha256, precomputedZipSha256: dl.sha256, allowOrgPinnedUnsigned: true, baseProgress: 45 })
              return { ok: true }
            } finally {
              await rm(dl.filePath, { force: true }).catch(() => undefined)
            }
          }
          if (preinstalledIntegrityErr !== undefined) {
            throw new Error(chinese()
              ? '安装目录内的内置运行时文件已损坏，请重新安装客户端或手动导入离线运行时包'
              : 'Preinstalled runtime files in the application directory are corrupted; reinstall the client or import an offline pack manually')
          }
          throw new Error('organisation-pinned package source unavailable')
        }

        const sourceRef = installed ?? rawRecord
        if (sourceRef?.sourceKind === 'manual' && sourceRef.sourceHint !== undefined && existsSync(sourceRef.sourceHint)) {
          await executeImport({ zipPath: sourceRef.sourceHint, sourceKind: 'manual', sourceHint: sourceRef.sourceHint, allowOrgPinnedUnsigned: false })
          return { ok: true }
        }
        if (systemPool.bestSigned !== undefined && (
          builtinUnpacked === undefined
          || compareRuntimeVersion(systemPool.bestSigned.version, builtinUnpacked.manifest.runtimeVersion) > 0
        )) {
          await executeImport({ zipPath: systemPool.bestSigned.path, sourceKind: 'system', sourceHint: systemPool.bestSigned.path, precomputedZipSha256: systemPool.bestSigned.sha256, allowOrgPinnedUnsigned: false })
          return { ok: true }
        }
        if (builtinUnpacked !== undefined) {
          try {
            await activateBuiltinUnpacked(builtinUnpacked)
            return { ok: true }
          } catch (err) {
            preinstalledIntegrityErr = err
          }
        }
        if (builtinZip !== undefined) {
          await executeImport({ zipPath: builtinZip, sourceKind: 'builtin', expectedSha256: normalizePinnedSha256(pin?.packages[platform]?.sha256), precomputedZipSha256: builtinSha, allowOrgPinnedUnsigned: false })
          return { ok: true }
        }
        if (preinstalledIntegrityErr !== undefined) {
          throw new Error(chinese()
            ? '安装目录内的内置运行时文件已损坏，请重新安装客户端或手动导入离线运行时包'
            : 'Preinstalled runtime files in the application directory are corrupted; reinstall the client or import an offline pack manually')
        }
        throw new Error(chinese() ? '找不到可用的运行时安装包进行修复' : 'No valid runtime archive is available to repair from')
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err)
        lastError = msg
        return { ok: false, error: msg }
      } finally {
        repairing = false
        onStatusChanged?.()
      }
    })
  }

  async function remove(): Promise<{ ok: boolean; error?: string }> {
    return runSerialized(async () => {
      if (enterpriseActive()) {
        return { ok: false, error: chinese() ? '企业模式下不可移除内置运行时' : 'Cannot remove runtime in enterprise mode' }
      }
      pendingActivationRestart = false
      setAutoImportDisabled(true)
      setPersonalPythonSource('auto')
      await clearCurrentLink(agentRoot())
      await rm(installedJsonPath(), { force: true }).catch(() => undefined)
      await setWritableTree(agentRoot(), process.platform)
      await rm(agentRoot(), { recursive: true, force: true }).catch(() => undefined)
      integrityState = 'none'
      corruptReason = undefined
      lastError = undefined
      lastLoggedKey = ''
      log('[desktop] agent python: removed installed runtime and disabled auto-import')
      onStatusChanged?.()
      onRuntimeActivated?.()
      return { ok: true }
    })
  }

  function setPersonalSource(source: 'auto' | 'bundled'): { ok: boolean; needsInstall: boolean; error?: string } {
    if (enterpriseActive()) {
      return { ok: false, needsInstall: false, error: chinese() ? 'Python 来源由组织管理' : 'Managed by your organisation' }
    }
    setPersonalPythonSource(source)
    if (source === 'bundled') setAutoImportDisabled(false)
    lastLoggedKey = ''
    if (source === 'bundled' && readInstalled() === undefined && platform !== undefined) {
      pendingActivationRestart = true
      if (installingProgress === undefined) {
        installingProgress = 1
        installingDetail = { percent: 1, phase: 'verifying' }
        lastProgressNotifyAt = Date.now()
      }
      onStatusChanged?.()
      startBackgroundMaintenance()
      return { ok: true, needsInstall: true }
    }
    pendingActivationRestart = false
    onStatusChanged?.()
    if (installingProgress === undefined && !repairing) {
      onRuntimeActivated?.()
    }
    return { ok: true, needsInstall: false }
  }

  function getDiagnostics(includeLocalDetail = true): AgentRuntimeDiagnostics {
    const env = getToolEnv()
    const installed = readInstalled()
    const rawInstalled = installed ?? readInstalledRecordRaw()
    const mode = effectiveMode()
    const policy = enterpriseActive() ? enterpriseRuntimePolicy() : undefined
    const orgPkg = platform !== undefined ? policy?.packages?.[platform] : undefined

    const builtinZip = findBuiltinZip()
    const builtinUnpacked = findBuiltinUnpacked(orgPkg?.sha256)
    const hasBuiltinPack = builtinZip !== undefined || builtinUnpacked !== undefined
    let officeLibraries: AgentRuntimeDiagnostics['officeLibraries'] = 'unknown'
    let capabilities: AgentRuntimeCapabilities | undefined
    if (env.python.kind === 'bundled') {
      officeLibraries = 'ready'
      capabilities = { word: true, excel: true, ppt: true, pdf: true, data: true }
    } else if (env.python.kind === 'local') {
      if (localOfficeMemo === undefined || localOfficeMemo.path !== env.python.path) {
        localOfficeMemo = { path: env.python.path, capabilities: probeLocalOfficeCapabilities(env.python.path) }
      }
      capabilities = localOfficeMemo.capabilities
      officeLibraries = capabilities.word && capabilities.excel && capabilities.ppt ? 'ready' : 'unavailable'
    } else if (env.python.kind === 'placeholder' || env.python.kind === 'missing' || env.python.kind === 'unsupported') {
      officeLibraries = 'unavailable'
      capabilities = { word: false, excel: false, ppt: false, pdf: false, data: false }
    }

    const python = includeLocalDetail || env.python.kind !== 'local'
      ? env.python
      : { kind: 'local' as const, version: env.python.version, path: basename(env.python.path) }

    const reportRecord = installed ?? (integrityState === 'corrupted' ? rawInstalled : undefined)

    return {
      ...platform !== undefined && { platform },
      supportedPlatform: platform !== undefined && (hasBuiltinPack || orgPkg !== undefined || pin?.packages[platform] !== undefined),
      hasBuiltinPack,
      mode,
      enterpriseActive: enterpriseActive(),
      enterpriseEnforced: enterpriseActive() && mode === 'bundled',
      personalPythonSource: personalPythonSource(),
      autoImportDisabled: autoImportDisabled(),
      python,
      officeLibraries,
      ...capabilities !== undefined && { capabilities },
      ...pin !== undefined && { bundledVersion: pin.runtimeVersion, minAllowedVersion: pin.minAllowedVersion },
      ...reportRecord !== undefined && {
        installedVersion: reportRecord.runtimeVersion,
        installedPythonVersion: reportRecord.pythonVersion,
        trust: reportRecord.trust,
        ...reportRecord.belowMinAllowed === true && { belowMinAllowed: true },
        ...reportRecord.hardened === true && { hardened: true },
      },
      ...orgPkg !== undefined && { pinnedSha256: orgPkg.sha256 },
      integrity: integrityState,
      ...corruptReason !== undefined && { corruptReason },
      repairing,
      ...lastError !== undefined && { lastError },
      ...includeLocalDetail && existsSync(currentDir()) && { currentDir: currentDir() },
      ...includeLocalDetail && env.env['NODE_PATH'] !== undefined && { nodePath: env.env['NODE_PATH'] },
    }
  }

  function toStatusReport(): DeviceAgentRuntimeReport {
    const d = getDiagnostics(false)
    const pythonVersion = d.python.kind === 'bundled' || d.python.kind === 'local'
      ? d.python.version
      : d.installedPythonVersion
    return {
      pythonKind: d.python.kind,
      ...pythonVersion !== undefined && { pythonVersion },
      ...d.installedVersion !== undefined && { installedVersion: d.installedVersion },
      ...d.bundledVersion !== undefined && { bundledVersion: d.bundledVersion },
      mode: d.mode,
      ...d.trust !== undefined && { trust: d.trust },
      integrity: d.integrity,
      ...d.corruptReason !== undefined && { corruptReason: d.corruptReason },
      officeLibraries: d.officeLibraries,
      ...d.belowMinAllowed === true && { belowMinAllowed: true },
      ...d.hardened === true && { hardened: true },
    }
  }

  function formatEnvironmentInfo(): string {
    const d = getDiagnostics(true)
    const rawInstalled = readInstalled() ?? readInstalledRecordRaw()
    const deployment = d.hardened === true
      ? 'hardened (read-only system dir)'
      : rawInstalled?.sourceKind === 'builtin-unpacked'
        ? 'preinstalled (app install dir)'
        : 'user data dir'
    const lines = [
      `Platform: ${process.platform}/${process.arch} (${d.platform ?? 'unsupported'})`,
      `Mode: ${d.mode}${d.enterpriseEnforced ? ' (enterprise enforced)' : ''}${d.hardened === true ? ' (hardened)' : ''}`,
      `Python: ${d.python.kind}${d.python.kind === 'bundled' ? ` ${d.python.version} (${d.python.dir})` : d.python.kind === 'local' ? ` ${d.python.version} (${d.python.path})` : ''}`,
      `Office libraries: ${d.officeLibraries}`,
      `Bundled pack version: ${d.bundledVersion ?? 'none'}`,
      `Installed pack version: ${d.installedVersion ?? 'none'}`,
      `Deployment: ${deployment}`,
      `Trust: ${d.trust ?? 'none'}`,
      `Integrity: ${d.integrity}${d.corruptReason !== undefined ? ` (${d.corruptReason})` : ''}`,
      ...d.pinnedSha256 !== undefined ? [`Enterprise pinned SHA-256: ${d.pinnedSha256}`] : [],
      ...d.nodePath !== undefined ? [`NODE_PATH: ${d.nodePath}`] : [],
      ...d.lastError !== undefined ? [`Last error: ${d.lastError}`] : [],
    ]
    return lines.join('\n')
  }

  return {
    getToolEnv,
    needsMacPythonFallback,
    startBackgroundMaintenance,
    onEnterprisePolicyChanged,
    manualImport,
    installBuiltin,
    recheck,
    repair,
    remove,
    setPersonalSource,
    getDiagnostics,
    toStatusReport,
    formatEnvironmentInfo,
    resetLocalProbeForTest: () => { localPythonMemo = undefined; localOfficeMemo = undefined },
  }
}

export type AgentRuntimeController = ReturnType<typeof createAgentRuntimeController>
