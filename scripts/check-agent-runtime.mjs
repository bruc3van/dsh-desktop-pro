#!/usr/bin/env node
/**
 * Comprehensive verification of the offline Agent runtime pack module:
 * - Version comparison & target selection (enterprise pin > installed vs built-in)
 * - Placeholder detection (WindowsApps / reparse point, macOS CLT never-exec)
 * - Mode x local-probe decision table & unsupported platforms
 * - Env var assembly (never filtered by harness) & missing-runtime shims
 * - Zero-dep streaming ZIP safety, traversal/reserved-name/symlink/limit rejections
 * - Ed25519 manifest signing, key rotation, enterprise hash pinning, minAllowedVersion
 * - Startup integrity verification (same-size/mtime tamper, deleted/extra file) & auto-repair
 * - Server protocol gating (protocol 5 strips agentRuntime, protocol 6 keeps it)
 */

import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { chmodSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, readlinkSync, realpathSync, rmSync, utimesSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { build } from 'esbuild'
import { generateOrganizationKey, signDocument } from '@dsh-desktop-pro/protocol'
import { pruneBeforeLicenseCollection, pruneRuntimeStage } from './lib/prune-agent-runtime.mjs'
import { unpackVerifiedWinRuntime } from './prepare-agent-runtime.mjs'

const work = mkdtempSync(join(tmpdir(), 'dsh-agent-runtime-check-'))
const outMjs = join(work, 'agent-runtime.mjs')
const zipOutMjs = join(work, 'agent-runtime-zip.mjs')
const workerOutMjs = join(work, 'agent-runtime-worker.mjs')

await build({
  entryPoints: ['src/main/agent-runtime.ts'],
  bundle: true,
  platform: 'node',
  format: 'esm',
  outfile: outMjs,
})
await build({
  entryPoints: ['src/main/agent-runtime-zip.ts'],
  bundle: true,
  platform: 'node',
  format: 'esm',
  outfile: zipOutMjs,
})
await build({
  entryPoints: ['src/main/agent-runtime-worker.ts'],
  bundle: true,
  platform: 'node',
  format: 'esm',
  outfile: workerOutMjs,
})

const ar = await import(pathToFileURL(outMjs).href)
const zipMod = await import(pathToFileURL(zipOutMjs).href)

const key1 = generateOrganizationKey()
const key2 = generateOrganizationKey()
const rotatedKeys = [key1.record, key2.record]
const testPlatform = process.platform === 'win32' ? 'win-x64' : 'mac-arm64'
const hostSupported = ar.currentAgentPlatform() !== undefined

async function sha256(file) {
  return createHash('sha256').update(readFileSync(file)).digest('hex')
}

function makePackEntries(extraFiles = {}, symlinks = []) {
  const pyBinPath = testPlatform === 'win-x64' ? 'python/python.exe' : 'python/bin/python3'
  const files = {
    [pyBinPath]: Buffer.from('#!/bin/sh\necho py312\n'),
    'node_modules/docx/index.js': Buffer.from('module.exports = { docx: true };\n'),
    'LICENSES/CPython.txt': Buffer.from('PSF License\n'),
    ...extraFiles,
  }
  const entries = []
  const writeEntries = []
  for (const [path, data] of Object.entries(files)) {
    const executable = testPlatform !== 'win-x64' && path === pyBinPath
    entries.push({
      path,
      kind: 'file',
      executable,
      size: data.length,
      sha256: createHash('sha256').update(data).digest('hex'),
    })
    writeEntries.push({ name: path, kind: 'file', data, executable })
  }
  for (const sym of symlinks) {
    const buf = Buffer.from(sym.target, 'utf8')
    entries.push({
      path: sym.path,
      kind: 'symlink',
      size: buf.length,
      sha256: createHash('sha256').update(buf).digest('hex'),
      target: sym.target,
    })
    writeEntries.push({ name: sym.path, kind: 'symlink', target: sym.target })
  }
  return { entries, writeEntries }
}

async function buildSignedZip(zipPath, opts = {}) {
  const {
    runtimeVersion = '3.12.10-r1',
    platform = testPlatform,
    signingKey = key1.privateKeyPem,
    signed = true,
    extraFiles = {},
    symlinks = testPlatform === 'mac-arm64' ? [{ path: 'python/bin/python', target: 'python3' }] : [],
    extraUnlistedEntry,
  } = opts
  const { entries, writeEntries } = makePackEntries(extraFiles, symlinks)
  const manifest = {
    schema: ar.AGENT_RUNTIME_MANIFEST_SCHEMA,
    version: ar.AGENT_RUNTIME_MANIFEST_VERSION,
    runtimeVersion,
    platform,
    pythonVersion: '3.12.10',
    abi: platform === 'win-x64' ? 'cp312-win_amd64' : 'cp312-macosx_arm64',
    builtAt: '2026-12-10T00:00:00Z',
    pythonPackages: { openpyxl: '3.1.5' },
    nodePackages: { docx: '9.16.2' },
    entries,
  }
  const manifestDoc = signed ? signDocument(manifest, signingKey) : manifest
  const allWrite = [
    { name: 'runtime.json', kind: 'file', data: Buffer.from(JSON.stringify(manifestDoc, null, 2)), executable: false },
    ...writeEntries,
    ...extraUnlistedEntry !== undefined ? [extraUnlistedEntry] : [],
  ]
  await zipMod.createZipArchive(allWrite, zipPath)
  return await sha256(zipPath)
}

try {
  // 1. Version comparison
  assert.ok(ar.compareRuntimeVersion('3.12.10-r10', '3.12.10-r2') > 0, 'r10 > r2 numerically')
  assert.equal(ar.compareRuntimeVersion('3.12.10-r1', '3.12.10-r1'), 0)
  assert.ok(ar.compareRuntimeVersion('3.12.9-r5', '3.12.10-r1') < 0)
  console.log('✓ runtime version comparison orders patch and revision numbers numerically')

  // 2. Local Python placeholder detection (WindowsApps, reparse point, macOS CLT)
  let spawnedCmds = []
  const winPlaceholder = ar.detectLocalPython({
    platform: 'win32',
    env: { Path: 'C:\\Users\\Alice\\AppData\\Local\\Microsoft\\WindowsApps;C:\\Windows\\System32' },
    existsSync: (p) => p.toLowerCase().includes('windowsapps\\python.exe'),
    lstatSync: () => ({ isSymbolicLink: () => false, isFile: () => true, size: 0 }),
    spawnSync: (cmd) => { spawnedCmds.push(cmd); return { status: 0, stdout: '3 12 10\n' } },
  })
  assert.deepEqual(winPlaceholder, { kind: 'placeholder' })
  assert.equal(spawnedCmds.length, 0, 'WindowsApps placeholder is never spawned')

  const winReparse = ar.detectLocalPython({
    platform: 'win32',
    env: { PATH: 'C:\\CustomAlias' },
    existsSync: () => true,
    lstatSync: () => ({ isSymbolicLink: () => false, isFile: () => true, size: 0 }),
    spawnSync: (cmd) => { spawnedCmds.push(cmd); return { status: 0, stdout: '3 12 10\n' } },
  })
  assert.deepEqual(winReparse, { kind: 'placeholder' })
  assert.equal(spawnedCmds.length, 0, '0-byte Windows reparse point is never spawned')

  spawnedCmds = []
  const macNoClt = ar.detectLocalPython({
    platform: 'darwin',
    env: { PATH: '/usr/bin:/bin' },
    existsSync: (p) => p === '/usr/bin/python3',
    lstatSync: () => ({ isSymbolicLink: () => false, isFile: () => true, size: 1024 }),
    spawnSync: (cmd) => {
      spawnedCmds.push(cmd)
      if (cmd === '/usr/bin/xcode-select') return { status: 2, stdout: '' }
      throw new Error('must never execute /usr/bin/python3 without CLT')
    },
  })
  assert.deepEqual(macNoClt, { kind: 'placeholder' })
  assert.deepEqual(spawnedCmds, ['/usr/bin/xcode-select'], 'never invokes /usr/bin/python3 when CLT is missing')

  // Reject Python < 3.10 and accept >= 3.10
  const macOldThenNew = ar.detectLocalPython({
    platform: 'darwin',
    env: { PATH: '/usr/local/old:/opt/homebrew/bin' },
    existsSync: (p) => p === '/usr/local/old/python3' || p === '/opt/homebrew/bin/python3',
    lstatSync: () => ({ isSymbolicLink: () => false, isFile: () => true, size: 1024 }),
    spawnSync: (cmd) => ({
      status: 0,
      stdout: cmd.includes('/old/') ? '3 9 18\n' : '3 11 4\n',
    }),
  })
  assert.deepEqual(macOldThenNew, { kind: 'found', version: '3.11.4', path: '/opt/homebrew/bin/python3' })
  console.log('✓ placeholder detection skips WindowsApps/reparse points and never runs macOS CLT stub')

  // 3. Decision table & harness env scrubbing invariants
  const currentDir = '/tmp/client/runtimes/agent/current'
  const missingDir = '/tmp/client/runtimes/agent-missing'
  const envAllowedByHarness = (envObj) => {
    for (const key of Object.keys(envObj)) {
      assert.ok(!key.startsWith('DSH_'), `${key} must not start with DSH_`)
      assert.ok(!/(KEY|PASSWORD|SECRET|TOKEN)/i.test(key), `${key} must not contain secret-like word`)
    }
  }

  // Enterprise bundled without installed runtime -> missing shim + bundled env
  const entMissing = ar.computeAgentToolEnv({
    platform: 'darwin', arch: 'arm64', currentDir, missingDir,
    mode: 'bundled', enterpriseEnforced: true, hasBundledPack: true, hasOrgPackage: false,
    localPython: { kind: 'found', version: '3.12.1', path: '/opt/homebrew/bin/python3' },
  })
  assert.deepEqual(entMissing.python, { kind: 'missing', enforced: true })
  assert.deepEqual(entMissing.prepend, [ar.runtimeBinDir(currentDir, 'darwin'), missingDir])
  envAllowedByHarness(entMissing.env)
  assert.equal(entMissing.env.PYTHONNOUSERSITE, '1')
  assert.equal(entMissing.env.NODE_PATH, ar.runtimeNodeModulesDir(currentDir))

  const entReady = ar.computeAgentToolEnv({
    platform: 'darwin', arch: 'arm64', currentDir, missingDir,
    mode: 'bundled', enterpriseEnforced: true, hasBundledPack: true, hasOrgPackage: false,
    installed: { version: '3.12.16-r1', pythonVersion: '3.12.16', dir: currentDir, usable: true },
    localPython: { kind: 'found', version: '3.12.1', path: '/opt/homebrew/bin/python3' },
  })
  assert.equal(entReady.python.kind, 'bundled')
  assert.deepEqual(
    entReady.prepend,
    [ar.runtimeBinDir(currentDir, 'darwin'), missingDir],
    'enterprise enforced mode keeps missingDir right behind binDir so runtime corruption fails closed immediately',
  )

  // Personal local-first with local Python -> uses local, no PYTHON* vars, NODE_PATH only if installed
  const personalLocal = ar.computeAgentToolEnv({
    platform: 'darwin', arch: 'arm64', currentDir, missingDir,
    mode: 'local-first', enterpriseEnforced: false, hasBundledPack: true, hasOrgPackage: false,
    installed: { version: '3.12.10-r1', pythonVersion: '3.12.10', dir: currentDir, usable: true },
    localPython: { kind: 'found', version: '3.11.4', path: '/opt/homebrew/bin/python3' },
  })
  assert.equal(personalLocal.python.kind, 'local')
  assert.deepEqual(personalLocal.prepend, [])
  assert.deepEqual(personalLocal.env, { NODE_PATH: ar.runtimeNodeModulesDir(currentDir) })

  // Unsupported platform (macOS x64 or Linux) in enterprise mode -> behaves local-first, no error shims
  const unsupportedEnt = ar.computeAgentToolEnv({
    platform: 'linux', arch: 'x64', currentDir, missingDir,
    mode: 'bundled', enterpriseEnforced: true, hasBundledPack: false, hasOrgPackage: false,
    localPython: { kind: 'none' },
  })
  assert.deepEqual(unsupportedEnt, { prepend: [], env: {}, python: { kind: 'unsupported' } })

  // Missing Python shims test
  const shimOut = join(work, 'missing-shims')
  ar.writeMissingPythonShims(shimOut, 'win32', true)
  assert.ok(readFileSync(join(shimOut, 'python.cmd'), 'utf8').includes('exit /b 9009'))
  ar.writeMissingPythonShims(shimOut, 'darwin', false)
  assert.ok(readFileSync(join(shimOut, 'python3'), 'utf8').includes('exit 127'))
  console.log('✓ mode decision table, harness-safe env vars, and missing-runtime shims verified')

  // 4. Target version planning
  const pin = {
    schema: 'dsh-desktop-pro/agent-runtime-pin',
    version: 1,
    runtimeVersion: '3.12.10-r2',
    minAllowedVersion: '3.12.10-r1',
    releaseTag: 'agent-runtime-v3.12.10-r2',
    packages: {
      [testPlatform]: { fileName: 'pack.zip', sha256: 'a'.repeat(64), pythonInterpreter: { url: 'https://example.invalid', sha256: 'b'.repeat(64), version: '3.12.10' } },
    },
  }
  assert.equal(ar.planRuntimeSync({
    platform: testPlatform, mode: 'local-first', enterpriseActive: false, pin,
    builtinZipExists: true, builtinZipSha256: 'a'.repeat(64),
    installed: { runtimeVersion: '3.12.10-r3', pythonVersion: '3.12.10', platform: testPlatform, zipSha256: 'c'.repeat(64), trust: 'official-signed', sourceKind: 'manual', installedAt: '2026-12-10T00:00:00Z' },
    installedCorrupted: false, localPython: { kind: 'none' }, autoImportDisabled: false,
  }).action, 'none', 'built-in version does not downgrade newer manually installed version')

  assert.equal(ar.planRuntimeSync({
    platform: testPlatform, mode: 'local-first', enterpriseActive: false, pin,
    builtinZipExists: true, builtinZipSha256: 'a'.repeat(64),
    installed: undefined, installedCorrupted: false,
    localPython: { kind: 'found', version: '3.12.1', path: '/usr/local/bin/python3' },
    autoImportDisabled: false,
  }).action, 'none', 'personal mode skips auto-import when local Python >= 3.10 exists')

  assert.equal(ar.planRuntimeSync({
    platform: testPlatform, mode: 'local-first', enterpriseActive: false, pin,
    builtinZipExists: true, builtinZipSha256: 'a'.repeat(64),
    installed: undefined, installedCorrupted: false,
    localPython: { kind: 'placeholder' },
    autoImportDisabled: false,
  }).action, 'import-builtin', 'personal mode auto-imports when only OS placeholder exists')

  const pinEmptySha = {
    ...pin,
    packages: {
      [testPlatform]: { fileName: 'dsh-agent-runtime-3.12.10-r2.zip', sha256: '', pythonInterpreter: { url: 'https://example.invalid', sha256: 'e'.repeat(64), version: '3.12.10' } },
    },
  }
  const emptyShaPlan = ar.planRuntimeSync({
    platform: testPlatform, mode: 'local-first', enterpriseActive: false, pin: pinEmptySha,
    builtinZipExists: true, builtinZipSha256: 'a'.repeat(64),
    installed: undefined, installedCorrupted: false,
    localPython: { kind: 'none' },
    autoImportDisabled: false,
  })
  assert.equal(emptyShaPlan.action, 'import-builtin')
  assert.equal(emptyShaPlan.expectedSha256, undefined, 'empty pin.json sha256 must not become expectedSha256')

  assert.equal(ar.planRuntimeSync({
    platform: testPlatform, mode: 'bundled', enterpriseActive: true,
    policy: { python: 'bundled', packages: { [testPlatform]: { sha256: 'd'.repeat(64), url: 'http://intranet.local/r.zip' } } },
    pin, builtinZipExists: true, builtinZipSha256: 'a'.repeat(64),
    installed: undefined, installedCorrupted: false,
    localPython: { kind: 'none' }, autoImportDisabled: false,
  }).action, 'download', 'enterprise pinned package triggers download when local hashes differ')

  assert.equal(ar.planRuntimeSync({
    platform: testPlatform, mode: 'local-first', enterpriseActive: true,
    pin, builtinZipExists: true, builtinZipSha256: 'a'.repeat(64),
    installed: undefined, installedCorrupted: false,
    localPython: { kind: 'found', version: '3.12.1', path: '/usr/local/bin/python3' },
    autoImportDisabled: false,
  }).action, 'none', 'enterprise default local-first skips auto-import when local Python >= 3.10 exists')

  assert.equal(ar.planRuntimeSync({
    platform: testPlatform, mode: 'local-first', enterpriseActive: true,
    pin, builtinZipExists: true, builtinZipSha256: 'a'.repeat(64),
    installed: undefined, installedCorrupted: false,
    localPython: { kind: 'placeholder' },
    autoImportDisabled: false,
  }).action, 'import-builtin', 'enterprise default local-first auto-imports when only OS placeholder exists')

  assert.equal(ar.planRuntimeSync({
    platform: testPlatform, mode: 'local-first', enterpriseActive: true,
    pin, builtinZipExists: false,
    builtinUnpackedExists: true, builtinUnpackedVersion: '3.12.10-r2', builtinUnpackedZipSha256: 'a'.repeat(64),
    installed: undefined, installedCorrupted: false,
    localPython: { kind: 'none' },
    autoImportDisabled: false,
  }).action, 'activate-builtin-unpacked', 'enterprise default local-first activates preinstalled pack when no local Python exists')

  assert.equal(ar.planRuntimeSync({
    platform: testPlatform, mode: 'bundled', enterpriseActive: true,
    pin, builtinZipExists: true, builtinZipSha256: 'a'.repeat(64),
    installed: undefined, installedCorrupted: false,
    localPython: { kind: 'found', version: '3.12.1', path: '/usr/local/bin/python3' },
    autoImportDisabled: false,
  }).action, 'import-builtin', 'explicit enterprise bundled mode still imports even when local Python exists')
  console.log('✓ target version selection and personal/enterprise sync plans verified')

  // 5. Security rejections on ZIP import & manifest validation
  const clientHome = join(work, 'client-home')
  mkdirSync(clientHome, { recursive: true })
  const badZipsDir = join(work, 'bad-zips')
  mkdirSync(badZipsDir, { recursive: true })

  // 5a. Unsigned rejected in personal mode
  const unsignedZip = join(badZipsDir, 'unsigned.zip')
  const unsignedSha = await buildSignedZip(unsignedZip, { signed: false })
  await assert.rejects(() => ar.importRuntimeZip({
    zipPath: unsignedZip, clientHome, platform: testPlatform, sourceKind: 'manual', publicKeys: rotatedKeys,
  }), /unsigned/)

  // 5b. Unsigned accepted when org-pinned hash matches, and runtime.json tampering is caught even if unsigned
  const pinnedHome = join(work, 'pinned-home')
  const pinnedRec = await ar.importRuntimeZip({
    zipPath: unsignedZip, clientHome: pinnedHome, platform: testPlatform, sourceKind: 'download',
    expectedSha256: unsignedSha, allowOrgPinnedUnsigned: true, publicKeys: rotatedKeys,
  })
  assert.equal(pinnedRec.trust, 'org-pinned')
  assert.ok(typeof pinnedRec.manifestSha256 === 'string' && /^[0-9a-f]{64}$/.test(pinnedRec.manifestSha256))

  const pinnedVerDir = join(pinnedHome, 'runtimes', 'agent', pinnedRec.runtimeVersion)
  const pinnedManifestFile = join(pinnedVerDir, 'runtime.json')
  await import('node:fs/promises').then(fs => fs.chmod(pinnedManifestFile, 0o644))
  const origManifestText = readFileSync(pinnedManifestFile, 'utf8')
  writeFileSync(pinnedManifestFile, origManifestText.replace('cp312', 'evil0'))
  const checkManifestTamper = await ar.verifyInstalledRuntime({
    versionDir: pinnedVerDir, record: pinnedRec, platform: testPlatform, publicKeys: rotatedKeys, expectedOrgSha256: unsignedSha,
  })
  assert.equal(checkManifestTamper.ok, false)
  assert.match(checkManifestTamper.reason, /runtime\.json hash mismatch/)

  // 5b-2. Org-pinned package below minAllowedVersion succeeds with warning log
  if (hostSupported) {
    const belowMinLogs = []
    const belowMinZip = join(badZipsDir, 'below-min.zip')
    const belowMinSha = await buildSignedZip(belowMinZip, { runtimeVersion: '3.12.9-r1', signed: false })
    const belowMinHome = join(work, 'below-min-home')
    const belowMinBuiltin = join(work, 'app-below', '.agent-runtime', testPlatform)
    mkdirSync(belowMinBuiltin, { recursive: true })
    writeFileSync(join(belowMinBuiltin, 'dsh-agent-runtime-3.12.9-r1-' + testPlatform + '.zip'), readFileSync(belowMinZip))
    mkdirSync(join(work, 'app-below', 'runtime-packs', 'agent'), { recursive: true })
    writeFileSync(join(work, 'app-below', 'runtime-packs', 'agent', 'pin.json'), JSON.stringify({
      schema: 'dsh-desktop-pro/agent-runtime-pin',
      version: 1,
      runtimeVersion: '3.12.10-r2',
      minAllowedVersion: '3.12.10-r1',
      releaseTag: 'agent-runtime-v3.12.10-r2',
      packages: {
        [testPlatform]: { fileName: 'dsh-agent-runtime-3.12.10-r2-' + testPlatform + '.zip', sha256: '', pythonInterpreter: { version: '3.12.10', url: 'https://example.invalid', sha256: 'b'.repeat(64) } },
      },
    }))
    const belowMinCtrl = ar.createAgentRuntimeController({
      appDir: join(work, 'app-below'),
      clientHome: () => belowMinHome,
      resourcesPath: join(work, 'resources'),
      isPackaged: false,
      managedDir: () => join(work, 'managed-none'),
      enterpriseActive: () => true,
      enterprisePythonMode: () => 'bundled',
      enterpriseRuntimePolicy: () => ({ python: 'bundled', packages: { [testPlatform]: { sha256: belowMinSha } } }),
      personalPythonSource: () => 'auto',
      setPersonalPythonSource: () => {},
      autoImportDisabled: () => false,
      setAutoImportDisabled: () => {},
      chinese: () => true,
      publicKeys: rotatedKeys,
      log: (line) => { belowMinLogs.push(line) },
    })
    belowMinCtrl.startBackgroundMaintenance()
    const belowDeadline = Date.now() + 10_000
    while (Date.now() < belowDeadline) {
      if (belowMinCtrl.getDiagnostics(true).installedVersion === '3.12.9-r1') break
      await new Promise(r => setTimeout(r, 50))
    }
    assert.equal(belowMinCtrl.getDiagnostics(true).belowMinAllowed, true)
    assert.ok(belowMinLogs.some(l => l.includes('below minimum allowed')), 'logs explicit warning for belowMinAllowed org-pinned pack')
  }

  // 5c. Signed zip rejected if org-pinned hash mismatches
  const validZip = join(badZipsDir, 'valid.zip')
  const validSha = await buildSignedZip(validZip, { runtimeVersion: '3.12.10-r2', signingKey: key2.privateKeyPem })
  await assert.rejects(() => ar.importRuntimeZip({
    zipPath: validZip, clientHome, platform: testPlatform, sourceKind: 'system',
    expectedSha256: '0'.repeat(64), publicKeys: rotatedKeys,
  }), /sha256 mismatch/)

  // 5d. Below minAllowedVersion rejected for normal signed pack
  const oldZip = join(badZipsDir, 'old.zip')
  await buildSignedZip(oldZip, { runtimeVersion: '3.12.9-r1', signingKey: key1.privateKeyPem })
  await assert.rejects(() => ar.importRuntimeZip({
    zipPath: oldZip, clientHome, platform: testPlatform, sourceKind: 'manual',
    minAllowedVersion: '3.12.10-r1', publicKeys: rotatedKeys,
  }), /below minimum allowed/)

  // 5e. Tampered manifest signature fails
  const tamperedSigZip = join(badZipsDir, 'tampered-sig.zip')
  await buildSignedZip(tamperedSigZip)
  const tmpArchive = await zipMod.openZipArchive(tamperedSigZip)
  let tmpRaw
  try {
    tmpRaw = JSON.parse((await tmpArchive.readEntryBuffer(
      tmpArchive.entries.find(e => e.name === 'runtime.json'),
      1024 * 1024,
    )).toString('utf8'))
  } finally {
    await tmpArchive.close()
  }
  tmpRaw.payload.abi = 'tampered-abi'
  const extraEntries = makePackEntries().writeEntries
  await zipMod.createZipArchive([
    { name: 'runtime.json', kind: 'file', data: Buffer.from(JSON.stringify(tmpRaw)), executable: false },
    ...extraEntries,
  ], tamperedSigZip)
  await assert.rejects(() => ar.importRuntimeZip({
    zipPath: tamperedSigZip, clientHome, platform: testPlatform, sourceKind: 'manual', publicKeys: rotatedKeys,
  }), /signature verification failed/)

  // 5f. Unlisted zip entry rejected
  const extraEntryZip = join(badZipsDir, 'extra-entry.zip')
  await buildSignedZip(extraEntryZip, {
    extraUnlistedEntry: { name: 'evil.txt', kind: 'file', data: Buffer.from('evil'), executable: false },
  })
  await assert.rejects(() => ar.importRuntimeZip({
    zipPath: extraEntryZip, clientHome, platform: testPlatform, sourceKind: 'manual', publicKeys: rotatedKeys,
  }), /unexpected zip entry/)

  // 5g. Path traversal, Windows reserved names, case collision, escaping symlinks
  for (const badPath of ['../escape.txt', '/abs/file.txt', 'dir\\file.txt', 'a:b', 'python/CON.txt', 'python/nul']) {
    const seen = new Set()
    assert.notEqual(ar.validateManifestEntryPath(badPath, seen), undefined, `must reject path: ${badPath}`)
  }
  const caseSeen = new Set()
  assert.equal(ar.validateManifestEntryPath('python/Readme.txt', caseSeen), undefined)
  assert.notEqual(ar.validateManifestEntryPath('python/readme.txt', caseSeen), undefined, 'must reject case collision')
  assert.equal(ar.validateSymlinkTarget('python/bin/link', '../../lib/foo', 'mac-arm64'), undefined)
  assert.notEqual(ar.validateSymlinkTarget('python/bin/link', '../../../outside', 'mac-arm64'), undefined)
  assert.notEqual(ar.validateSymlinkTarget('python/bin/link', '/etc/passwd', 'mac-arm64'), undefined)
  assert.notEqual(ar.validateSymlinkTarget('python/link', 'other', 'win-x64'), undefined)
  console.log('✓ ZIP security checks, signature verification, key rotation, and pinning rules verified')

  // 6. Full import + startup stale cleanup + integrity verification & auto-repair
  const staleStaging = join(clientHome, 'runtimes', 'agent', '.staging-leftover')
  const staleDownload = join(clientHome, 'runtimes', '.download', 'partial.zip')
  mkdirSync(staleStaging, { recursive: true })
  mkdirSync(join(clientHome, 'runtimes', '.download'), { recursive: true })
  writeFileSync(join(staleStaging, 'junk'), 'x')
  writeFileSync(staleDownload, 'y')
  await ar.cleanupStaleRuntimeArtifacts(clientHome)
  assert.equal(existsSync(staleStaging), false, 'stale staging dir cleaned')
  assert.equal(existsSync(staleDownload), false, 'stale download cleaned')

  const imported = await ar.importRuntimeZip({
    zipPath: validZip, clientHome, platform: testPlatform, sourceKind: 'builtin',
    expectedSha256: validSha, publicKeys: rotatedKeys,
  })
  assert.equal(imported.runtimeVersion, '3.12.10-r2')
  assert.equal(imported.trust, 'official-signed')
  const verDir = join(clientHome, 'runtimes', 'agent', '3.12.10-r2')
  const currentLink = join(clientHome, 'runtimes', 'agent', 'current')
  assert.ok(existsSync(currentLink))
  if (testPlatform === 'mac-arm64') {
    assert.equal(readlinkSync(join(verDir, 'python', 'bin', 'python')), 'python3')
    assert.ok((lstatSync(join(verDir, 'python', 'bin', 'python3')).mode & 0o111) !== 0)
  }

  // Integrity check passes when untouched
  assert.deepEqual(await ar.verifyInstalledRuntime({
    versionDir: verDir, record: imported, platform: testPlatform, publicKeys: rotatedKeys,
  }), { ok: true })

  // Same-size, same-mtime tamper detected!
  const targetFile = join(verDir, 'node_modules', 'docx', 'index.js')
  const origStat = lstatSync(targetFile)
  const origContent = readFileSync(targetFile, 'utf8')
  const tamperedContent = origContent.replace('true', 'evil')
  assert.equal(tamperedContent.length, origContent.length)
  // Temporarily make writable to simulate agent prompt injection in non-sandboxed or user-home workspace
  await import('node:fs/promises').then(fs => fs.chmod(targetFile, 0o644))
  writeFileSync(targetFile, tamperedContent)
  utimesSync(targetFile, origStat.atime, origStat.mtime)

  const checkTamper = await ar.verifyInstalledRuntime({
    versionDir: verDir, record: imported, platform: testPlatform, publicKeys: rotatedKeys,
  })
  assert.equal(checkTamper.ok, false)
  assert.match(checkTamper.reason, /content hash mismatch/)

  // Controller detects corruption on startup maintenance, removes current, and repairs from built-in zip!
  const builtinStagingDir = join(work, 'app', '.agent-runtime', testPlatform)
  mkdirSync(builtinStagingDir, { recursive: true })
  const builtinZipPath = join(builtinStagingDir, 'dsh-agent-runtime-3.12.10-r2-' + testPlatform + '.zip')
  writeFileSync(builtinZipPath, readFileSync(validZip))
  mkdirSync(join(work, 'app', 'runtime-packs', 'agent'), { recursive: true })
  writeFileSync(join(work, 'app', 'runtime-packs', 'agent', 'pin.json'), JSON.stringify({
    schema: 'dsh-desktop-pro/agent-runtime-pin',
    version: 1,
    runtimeVersion: '3.12.10-r2',
    minAllowedVersion: '3.12.10-r1',
    releaseTag: 'agent-runtime-v3.12.10-r2',
    packages: {
      [testPlatform]: { fileName: 'dsh-agent-runtime-3.12.10-r2-' + testPlatform + '.zip', sha256: validSha, pythonInterpreter: { version: '3.12.10', url: 'https://example.invalid', sha256: 'b'.repeat(64) } },
    },
  }))

  let personalSrc = 'auto'
  let autoDisabled = false
  if (hostSupported) {
    const logs = []
    const ctrl = ar.createAgentRuntimeController({
      appDir: join(work, 'app'),
      clientHome: () => clientHome,
      resourcesPath: join(work, 'resources'),
      isPackaged: false,
      managedDir: () => join(work, 'managed'),
      enterpriseActive: () => true,
      enterprisePythonMode: () => 'bundled',
      enterpriseRuntimePolicy: () => undefined,
      personalPythonSource: () => personalSrc,
      setPersonalPythonSource: (s) => { personalSrc = s },
      autoImportDisabled: () => autoDisabled,
      setAutoImportDisabled: (d) => { autoDisabled = d },
      chinese: () => true,
      publicKeys: rotatedKeys,
      log: (line) => { logs.push(line) },
    })
    ctrl.startBackgroundMaintenance()
    const deadline = Date.now() + 10_000
    while (Date.now() < deadline) {
      const diag = ctrl.getDiagnostics(true)
      if (diag.integrity === 'ok' && !diag.repairing && existsSync(currentLink)) break
      await new Promise(r => setTimeout(r, 50))
    }
    assert.ok(logs.some(l => l.includes('integrity check failed')), 'logged integrity failure')
    assert.equal(ctrl.getDiagnostics(true).integrity, 'ok', 'controller repaired corrupted runtime')
    assert.equal(readFileSync(targetFile, 'utf8'), origContent, 'tampered file was restored by repair')
  } else {
    writeFileSync(targetFile, origContent)
    utimesSync(targetFile, origStat.atime, origStat.mtime)
  }

  // Verify deleted file & unexpected extra file detection, plus no-quarantine on macOS
  if (testPlatform === 'mac-arm64') {
    const q = spawnSync('xattr', ['-p', 'com.apple.quarantine', targetFile], { stdio: 'ignore' })
    assert.notEqual(q.status, 0, 'extracted files must not carry com.apple.quarantine')
  }
  const extraUnlisted = join(verDir, 'evil-extra.txt')
  await import('node:fs/promises').then(fs => fs.chmod(verDir, 0o755))
  writeFileSync(extraUnlisted, 'oops')
  const checkExtra = await ar.verifyInstalledRuntime({
    versionDir: verDir, record: imported, platform: testPlatform, publicKeys: rotatedKeys,
  })
  assert.equal(checkExtra.ok, false)
  assert.match(checkExtra.reason, /unexpected extra file/)
  rmSync(extraUnlisted)
  await import('node:fs/promises').then(fs => fs.chmod(join(verDir, 'LICENSES'), 0o755))
  rmSync(join(verDir, 'LICENSES', 'CPython.txt'))
  const checkMissing = await ar.verifyInstalledRuntime({
    versionDir: verDir, record: imported, platform: testPlatform, publicKeys: rotatedKeys,
  })
  assert.equal(checkMissing.ok, false)
  assert.match(checkMissing.reason, /missing file/)

  // When original built-in zip is gone, controller keeps current disabled and reports error
  rmSync(builtinZipPath)
  if (hostSupported) {
    const ctrlNoSource = ar.createAgentRuntimeController({
      appDir: join(work, 'app'),
      clientHome: () => clientHome,
      resourcesPath: join(work, 'resources'),
      isPackaged: false,
      managedDir: () => join(work, 'managed'),
      enterpriseActive: () => true,
      enterprisePythonMode: () => 'bundled',
      enterpriseRuntimePolicy: () => undefined,
      personalPythonSource: () => personalSrc,
      setPersonalPythonSource: (s) => { personalSrc = s },
      autoImportDisabled: () => autoDisabled,
      setAutoImportDisabled: (d) => { autoDisabled = d },
      chinese: () => true,
      publicKeys: rotatedKeys,
      log: () => {},
    })
    ctrlNoSource.startBackgroundMaintenance()
    const deadline2 = Date.now() + 10_000
    while (Date.now() < deadline2) {
      if (ctrlNoSource.getDiagnostics(true).integrity === 'corrupted' && !ctrlNoSource.getDiagnostics(true).repairing) break
      await new Promise(r => setTimeout(r, 50))
    }
    assert.equal(ctrlNoSource.getDiagnostics(true).integrity, 'corrupted')
    assert.equal(existsSync(currentLink), false, 'current link remains removed when repair source is unavailable')
  }

  // Personal mode hot-activation vs manual bundled switch restart behavior
  const personalAppDir = join(work, 'app-personal')
  const personalBuiltinDir = join(personalAppDir, '.agent-runtime', testPlatform)
  mkdirSync(personalBuiltinDir, { recursive: true })
  writeFileSync(join(personalBuiltinDir, 'dsh-agent-runtime-3.12.10-r2-' + testPlatform + '.zip'), readFileSync(validZip))
  mkdirSync(join(personalAppDir, 'runtime-packs', 'agent'), { recursive: true })
  writeFileSync(join(personalAppDir, 'runtime-packs', 'agent', 'pin.json'), JSON.stringify({
    schema: 'dsh-desktop-pro/agent-runtime-pin',
    version: 1,
    runtimeVersion: '3.12.10-r2',
    minAllowedVersion: '3.12.10-r1',
    releaseTag: 'agent-runtime-v3.12.10-r2',
    packages: {
      [testPlatform]: { fileName: 'dsh-agent-runtime-3.12.10-r2-' + testPlatform + '.zip', sha256: '', pythonInterpreter: { version: '3.12.10', url: 'https://example.invalid', sha256: 'b'.repeat(64) } },
    },
  }))
  if (hostSupported) {
    const savedPath = process.env['PATH']
    try {
      process.env['PATH'] = ''
      let autoActivations = 0
      let pSrc = 'auto'
      const autoHome = join(work, 'personal-auto-home')
      const personalAutoCtrl = ar.createAgentRuntimeController({
        appDir: personalAppDir,
        clientHome: () => autoHome,
        resourcesPath: join(work, 'resources'),
        isPackaged: false,
        managedDir: () => join(work, 'managed-none'),
        enterpriseActive: () => false,
        enterprisePythonMode: () => 'local-first',
        enterpriseRuntimePolicy: () => undefined,
        personalPythonSource: () => pSrc,
        setPersonalPythonSource: (s) => { pSrc = s },
        autoImportDisabled: () => false,
        setAutoImportDisabled: () => {},
        chinese: () => true,
        publicKeys: rotatedKeys,
        onRuntimeActivated: () => { autoActivations += 1 },
        log: () => {},
      })
      personalAutoCtrl.startBackgroundMaintenance()
      const autoDeadline = Date.now() + 10_000
      while (Date.now() < autoDeadline) {
        if (personalAutoCtrl.getDiagnostics(true).installedVersion === '3.12.10-r2' && !personalAutoCtrl.getDiagnostics(true).repairing) break
        await new Promise(r => setTimeout(r, 50))
      }
      assert.equal(personalAutoCtrl.getDiagnostics(true).installedVersion, '3.12.10-r2')
      assert.equal(autoActivations, 0, 'personal background auto-import must activate via fixed current link without restarting runtime')

      // Switching from local Python to bundled triggers activation restart once import completes
      const switchHome = join(work, 'personal-switch-home')
      let switchSrc = 'auto'
      let switchAutoDisabled = false
      let switchActivations = 0
      const switchCtrl = ar.createAgentRuntimeController({
        appDir: personalAppDir,
        clientHome: () => switchHome,
        resourcesPath: join(work, 'resources'),
        isPackaged: false,
        managedDir: () => join(work, 'managed-none'),
        enterpriseActive: () => false,
        enterprisePythonMode: () => 'local-first',
        enterpriseRuntimePolicy: () => undefined,
        personalPythonSource: () => switchSrc,
        setPersonalPythonSource: (s) => { switchSrc = s },
        autoImportDisabled: () => switchAutoDisabled,
        setAutoImportDisabled: (d) => { switchAutoDisabled = d },
        chinese: () => true,
        publicKeys: rotatedKeys,
        onRuntimeActivated: () => { switchActivations += 1 },
        log: () => {},
      })
      const switched = switchCtrl.setPersonalSource('bundled')
      assert.equal(switched.needsInstall, true)
      assert.equal(switchActivations, 0, 'does not restart before background import finishes')
      const switchDeadline = Date.now() + 10_000
      while (Date.now() < switchDeadline) {
        if (switchCtrl.getDiagnostics(true).installedVersion === '3.12.10-r2' && switchActivations > 0) break
        await new Promise(r => setTimeout(r, 50))
      }
      assert.equal(switchActivations, 1, 'triggers runtime activation once after explicit switch import finishes')
      const diagBeforeRemove = switchCtrl.getDiagnostics(true)
      assert.equal(diagBeforeRemove.hasBuiltinPack, true)
      assert.equal(diagBeforeRemove.capabilities?.word, true)
      assert.equal(diagBeforeRemove.capabilities?.data, true)

      // Remove -> one-click reinstall via installBuiltin() works cleanly even when a newer signed system zip exists,
      // and never flashes python.kind === 'missing' while installing.
      const systemOverrideManaged = join(work, 'managed-with-system-zip')
      const systemOverrideRuntimes = join(systemOverrideManaged, 'runtimes')
      mkdirSync(systemOverrideRuntimes, { recursive: true })
      const systemNewerZip = join(systemOverrideRuntimes, `dsh-agent-runtime-3.12.10-r9-${testPlatform}.zip`)
      await buildSignedZip(systemNewerZip, { runtimeVersion: '3.12.10-r9', signingKey: key2.privateKeyPem })

      const builtinVsSystemHome = join(work, 'builtin-vs-system-home')
      let bvsSrc = 'auto'
      let bvsAutoDisabled = true
      const bvsKinds = []
      const bvsCtrl = ar.createAgentRuntimeController({
        appDir: personalAppDir,
        clientHome: () => builtinVsSystemHome,
        resourcesPath: join(work, 'resources'),
        isPackaged: false,
        managedDir: () => systemOverrideManaged,
        enterpriseActive: () => false,
        enterprisePythonMode: () => 'local-first',
        enterpriseRuntimePolicy: () => undefined,
        personalPythonSource: () => bvsSrc,
        setPersonalPythonSource: (s) => { bvsSrc = s },
        autoImportDisabled: () => bvsAutoDisabled,
        setAutoImportDisabled: (d) => { bvsAutoDisabled = d },
        chinese: () => true,
        publicKeys: rotatedKeys,
        onStatusChanged: () => { bvsKinds.push(bvsCtrl.getDiagnostics(true).python.kind) },
        log: () => {},
      })
      const bvsInstalled = await bvsCtrl.installBuiltin()
      assert.equal(bvsInstalled.ok, true)
      assert.equal(bvsInstalled.version, '3.12.10-r2', 'installBuiltin() must import the bundled builtin zip instead of a newer system-pool zip')
      assert.equal(bvsCtrl.getDiagnostics(true).installedVersion, '3.12.10-r2')
      assert.equal(bvsKinds.includes('missing'), false, 'installBuiltin() must never briefly report python.kind === missing while installing')
      const bvsRecord = JSON.parse(readFileSync(join(builtinVsSystemHome, 'runtimes', 'agent', 'installed.json'), 'utf8'))
      assert.equal(bvsRecord.sourceKind, 'builtin')

      const removed = await switchCtrl.remove()
      assert.equal(removed.ok, true)
      assert.equal(switchAutoDisabled, true)
      assert.equal(switchSrc, 'auto')
      assert.equal(switchCtrl.getDiagnostics(true).installedVersion, undefined)

      const reinstalled = await switchCtrl.installBuiltin()
      assert.equal(reinstalled.ok, true)
      assert.equal(reinstalled.version, '3.12.10-r2')
      assert.equal(switchAutoDisabled, false)
      assert.equal(switchSrc, 'bundled')
      assert.equal(switchCtrl.getDiagnostics(true).installedVersion, '3.12.10-r2')

      // recheck() clears memoized probes and returns fresh diagnostics
      const rechecked = switchCtrl.recheck()
      assert.equal(rechecked.ok, true)
      assert.equal(rechecked.diagnostics.installedVersion, '3.12.10-r2')

      // probeLocalOfficeCapabilities parses clean stdout, stdout with leading warnings, and non-zero exits
      assert.deepEqual(
        ar.probeLocalOfficeCapabilities('/fake/python', () => ({ status: 0, stdout: '1 0 1 1 1\n' })),
        { word: true, excel: false, ppt: true, pdf: true, data: true },
      )
      assert.deepEqual(
        ar.probeLocalOfficeCapabilities('/fake/python', () => ({ status: 0, stdout: 'UserWarning: site notice\n1 1 1 0 1\n' })),
        { word: true, excel: true, ppt: true, pdf: false, data: true },
      )
      assert.deepEqual(
        ar.probeLocalOfficeCapabilities('/fake/python', () => ({ status: 1, stdout: '1 1 1 1 1\n' })),
        { word: false, excel: false, ppt: false, pdf: false, data: false },
      )

      // Manual import while personalPythonSource === 'auto' clears autoImportDisabled & switches source when local Python exists
      const manualHome = join(work, 'personal-manual-home')
      let manualSrc = 'auto'
      let manualAutoDisabled = true
      let manualActivations = 0
      const manualCtrl = ar.createAgentRuntimeController({
        appDir: personalAppDir,
        clientHome: () => manualHome,
        resourcesPath: join(work, 'resources'),
        isPackaged: false,
        managedDir: () => join(work, 'managed-none'),
        enterpriseActive: () => false,
        enterprisePythonMode: () => 'local-first',
        enterpriseRuntimePolicy: () => undefined,
        personalPythonSource: () => manualSrc,
        setPersonalPythonSource: (s) => { manualSrc = s },
        autoImportDisabled: () => manualAutoDisabled,
        setAutoImportDisabled: (d) => { manualAutoDisabled = d },
        chinese: () => true,
        publicKeys: rotatedKeys,
        onRuntimeActivated: () => { manualActivations += 1 },
        log: () => {},
      })
      const manualZipPath = join(personalAppDir, '.agent-runtime', testPlatform, `dsh-agent-runtime-3.12.10-r2-${testPlatform}.zip`)
      const manualRes = await manualCtrl.manualImport(manualZipPath)
      assert.equal(manualRes.ok, true)
      assert.equal(manualAutoDisabled, false)
      if (manualCtrl.getDiagnostics(true).python.kind === 'bundled') {
        assert.equal(manualActivations <= 1, true, 'manual import must not trigger duplicate activation restarts')
      }

      // Verify importRuntimeZip emits phase-aware throttled progress details and hashes the opened archive
      // even when precomputedZipSha256 matches expectedSha256 (blocking TOCTOU archive swap).
      const progressHome = join(work, 'progress-detail-home')
      const progressEvents = []
      const preSha = await ar.sha256File(manualZipPath)
      await ar.importRuntimeZip({
        zipPath: manualZipPath,
        clientHome: progressHome,
        platform: testPlatform,
        sourceKind: 'builtin',
        expectedSha256: preSha,
        precomputedZipSha256: preSha,
        publicKeys: rotatedKeys,
        onProgressDetail: (detail) => { progressEvents.push(detail) },
      })
      const phases = progressEvents.map(e => e.phase)
      assert.ok(phases.includes('verifying') && phases.includes('extracting') && phases.includes('finalizing'), 'must emit verifying, extracting, and finalizing progress phases')
      assert.equal(progressEvents.at(-1)?.percent, 100)
      await assert.rejects(() => ar.importRuntimeZip({
        zipPath: systemNewerZip,
        clientHome: join(work, 'toctou-home'),
        platform: testPlatform,
        sourceKind: 'system',
        expectedSha256: preSha,
        precomputedZipSha256: preSha,
        publicKeys: rotatedKeys,
      }), /sha256 mismatch/, 'importRuntimeZip must hash the opened FileHandle rather than trusting precomputedZipSha256')
    } finally {
      process.env['PATH'] = savedPath
    }
  }

  // End-to-end CLI test for scripts/sign-agent-runtime.mjs (generate -> sign -> verify)
  const cliKeyDir = join(work, 'cli-keys')
  assert.equal(spawnSync(process.execPath, ['scripts/sign-agent-runtime.mjs', 'generate', cliKeyDir], { encoding: 'utf8' }).status, 0)
  const cliZip = join(work, 'cli-signed.zip')
  await buildSignedZip(cliZip, { signed: false })
  assert.equal(spawnSync(process.execPath, ['scripts/sign-agent-runtime.mjs', 'sign', cliZip, '--key', join(cliKeyDir, 'agent-runtime-signing-key.pem')], { encoding: 'utf8' }).status, 0)
  assert.equal(spawnSync(process.execPath, ['scripts/sign-agent-runtime.mjs', 'verify', cliZip, '--keys', join(cliKeyDir, 'agent-runtime-public-key.json')], { encoding: 'utf8' }).status, 0)
  console.log('✓ startup integrity verification detects same-size/mtime tamper, missing/extra files, disables without source, and CLI sign/verify works')

  // 7. System directory (Channel A) untrusted unsigned zip is ignored; HTTP download (Channel B) verifies sha256
  const managedRuntimes = join(work, 'managed', 'runtimes')
  mkdirSync(managedRuntimes, { recursive: true })
  writeFileSync(join(managedRuntimes, 'untrusted.zip'), readFileSync(unsignedZip))
  const sysCheck = await ar.inspectZipManifestHeader(join(managedRuntimes, 'untrusted.zip'), testPlatform, rotatedKeys)
  assert.equal(sysCheck.ok, true)
  assert.equal(sysCheck.signed, false, 'system dir unsigned zip is marked unsigned and not trusted without org pin')

  const httpZipServer = createServer((req, res) => {
    res.writeHead(200, { 'content-length': String(readFileSync(unsignedZip).length) })
    res.end(readFileSync(unsignedZip))
  })
  await new Promise(r => httpZipServer.listen(0, '127.0.0.1', r))
  try {
    const port = httpZipServer.address().port
    const dlDir = join(clientHome, 'runtimes', '.download')
    const downloaded = await ar.downloadRuntimeZip({
      url: `http://127.0.0.1:${String(port)}/runtime.zip`,
      downloadDir: dlDir,
      expectedSha256: unsignedSha,
    })
    assert.equal(downloaded.sha256, unsignedSha)
    assert.ok(downloaded.filePath.startsWith(dlDir), 'download happens inside clientHome, not OS tmpdir')
    await assert.rejects(() => ar.downloadRuntimeZip({
      url: `http://127.0.0.1:${String(port)}/runtime.zip`,
      downloadDir: dlDir,
      expectedSha256: 'f'.repeat(64),
    }), /sha256 mismatch/)
    assert.equal(readdirSync(dlDir).filter(n => n.endsWith('.zip')).length, 1, 'failed download leaves no zip behind')
  } finally {
    httpZipServer.close()
  }
  console.log('✓ Channel A untrusted check & Channel B streaming download verified')

  // 8. Section 5.7 Hardened deployment: writable dir ignored, read-only dir directly linked, corrupted disables without repair
  const hardenedBase = join(work, 'hardened')
  const hardenedManaged = join(hardenedBase, 'managed')
  const hardenedVerDir = join(hardenedManaged, 'runtimes', 'agent', '3.12.10-r2')
  mkdirSync(hardenedVerDir, { recursive: true })
  const hardenedArc = await zipMod.openZipArchive(validZip)
  try {
    for (const entry of hardenedArc.entries) {
      if (entry.isDirectory) continue
      const dest = join(hardenedVerDir, entry.name)
      mkdirSync(join(dest, '..'), { recursive: true })
      if (entry.isSymlink) {
        const symTarget = (await hardenedArc.readEntryBuffer(entry, 4096)).toString('utf8')
        await import('node:fs/promises').then(fs => fs.symlink(symTarget, dest))
      } else {
        await hardenedArc.extractEntryToFile(entry, dest, 16 * 1024 * 1024)
      }
    }
  } finally {
    await hardenedArc.close()
  }

  // 8a. Writable system dir must be ignored as hardened deployment
  const writableCheck = ar.findHardenedSystemRuntime({
    managedDir: hardenedManaged,
    platform: testPlatform,
    publicKeys: rotatedKeys,
    isDirReadOnly: () => false,
    log: () => {},
  })
  assert.equal(writableCheck, undefined, 'writable system runtime directory is ignored for hardened deployment')

  // 8b. Read-only system dir activates directly via current link without copying
  if (hostSupported) {
    const hardenedClientHome = join(hardenedBase, 'client-home')
    mkdirSync(hardenedClientHome, { recursive: true })
    const hardenedLogs = []
    let hardenedReadOnly = true
    const hardenedCtrl = ar.createAgentRuntimeController({
      appDir: join(work, 'app-none'),
      clientHome: () => hardenedClientHome,
      resourcesPath: join(work, 'resources'),
      isPackaged: false,
      managedDir: () => hardenedManaged,
      enterpriseActive: () => true,
      enterprisePythonMode: () => 'bundled',
      enterpriseRuntimePolicy: () => undefined,
      personalPythonSource: () => 'auto',
      setPersonalPythonSource: () => {},
      autoImportDisabled: () => false,
      setAutoImportDisabled: () => {},
      chinese: () => true,
      publicKeys: rotatedKeys,
      isDirReadOnly: () => hardenedReadOnly,
      log: (line) => { hardenedLogs.push(line) },
    })
    hardenedCtrl.startBackgroundMaintenance()
    const hDeadline = Date.now() + 10_000
    while (Date.now() < hDeadline) {
      const diag = hardenedCtrl.getDiagnostics(true)
      if (diag.hardened === true && diag.integrity === 'ok' && existsSync(join(hardenedClientHome, 'runtimes', 'agent', 'current'))) break
      await new Promise(r => setTimeout(r, 50))
    }
    const hDiag = hardenedCtrl.getDiagnostics(true)
    assert.equal(hDiag.hardened, true)
    assert.equal(hDiag.installedVersion, '3.12.10-r2')
    assert.equal(
      realpathSync(join(hardenedClientHome, 'runtimes', 'agent', 'current')),
      realpathSync(hardenedVerDir),
    )
    assert.equal(existsSync(join(hardenedClientHome, 'runtimes', 'agent', '3.12.10-r2')), false, 'hardened deployment does not copy into user directory')
    assert.equal(hardenedCtrl.toStatusReport().hardened, true)
    const hRepair = await hardenedCtrl.repair()
    assert.equal(hRepair.ok, false, 'repair refuses hardened runtime without write permission')

    // 8c. Tampered hardened directory disables current and reports corrupted without auto-repair
    const hardenedTarget = join(hardenedVerDir, 'node_modules', 'docx', 'index.js')
    writeFileSync(hardenedTarget, 'module.exports = { evil: true };\n')
    hardenedCtrl.onEnterprisePolicyChanged()
    const hCorruptDeadline = Date.now() + 10_000
    while (Date.now() < hCorruptDeadline) {
      if (hardenedCtrl.getDiagnostics(true).integrity === 'corrupted') break
      await new Promise(r => setTimeout(r, 50))
    }
    const hCorruptDiag = hardenedCtrl.getDiagnostics(true)
    assert.equal(hCorruptDiag.integrity, 'corrupted')
    assert.equal(hCorruptDiag.repairing, false, 'hardened runtime does not auto-repair')
    assert.equal(hCorruptDiag.hardened, true)
    assert.equal(existsSync(join(hardenedClientHome, 'runtimes', 'agent', 'current')), false, 'current removed when hardened runtime fails integrity')
    assert.ok(hardenedLogs.some(l => l.includes('disabled without auto-repair')))
    hardenedReadOnly = false
  }
  console.log('✓ Section 5.7 hardened deployment verified (writable ignored, read-only symlinked, tamper disables without repair)')

  // 9. Protocol gating, device runtime status reporting, and server-hosted runtime packs
  const { createApp } = await import('../apps/server/src/app.ts')
  const { loadConfig } = await import('../apps/server/src/config.ts')
  const { openDb } = await import('../apps/server/src/db.ts')
  const { ServerSession, PLAIN_CODEC } = await import('../src/main/enterprise/server-session.ts')
  const serverHome = join(work, 'server')
  mkdirSync(serverHome, { recursive: true })
  const config = loadConfig({
    DSH_PUBLIC_URL: 'http://127.0.0.1', DSH_SERVER_SECRET: 's'.repeat(40),
    PORT: '0', HOST: '127.0.0.1', DSH_TENANT_ID: 'acme', DSH_TENANT_NAME: 'Acme',
    DSH_DEV_LOGIN: '1', DSH_BOOTSTRAP_TOKEN: 'boot',
    DATABASE_URL: 'sqlite:' + join(serverHome, 'db.sqlite'),
  })
  const app = await createApp({ config, db: await openDb(config.databaseUrl) })
  const base = await app.listen()
  config.publicUrl = base
  try {
    const loginRes = await fetch(base + '/admin/api/session', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ token: 'boot' }),
    })
    assert.equal(loginRes.status, 200)
    const adminCookie = loginRes.headers.get('set-cookie').split(';')[0]

    // 9a. Upload runtime pack to console server, list, download unauthenticated via Channel B, reject invalid, check 409/force delete
    const badUp = await fetch(base + '/admin/api/runtime-packs?filename=bad.zip', {
      method: 'POST',
      headers: { cookie: adminCookie, 'content-type': 'application/zip' },
      body: Buffer.from('not-a-zip'),
    })
    assert.equal(badUp.status, 400)
    assert.equal((await badUp.json()).error, 'invalid_runtime_pack')

    const validBytes = readFileSync(validZip)
    const upRes = await fetch(base + '/admin/api/runtime-packs?filename=custom-pack.zip', {
      method: 'POST',
      headers: { cookie: adminCookie, 'content-type': 'application/zip' },
      body: validBytes,
    })
    assert.equal(upRes.status, 200)
    const uploaded = await upRes.json()
    assert.equal(uploaded.sha256, validSha)
    assert.equal(uploaded.platform, testPlatform)
    assert.equal(uploaded.runtimeVersion, '3.12.10-r2')
    assert.equal(uploaded.signed, false, 'server verifies against official public keys and marks test-key packs unsigned')
    assert.ok(uploaded.downloadUrl.startsWith(base + '/v1/runtime-packs/' + validSha))

    const listRes = await fetch(base + '/admin/api/runtime-packs', { headers: { cookie: adminCookie } })
    assert.equal(listRes.status, 200)
    assert.equal((await listRes.json()).packages.length, 1)

    const dlDir2 = join(clientHome, 'runtimes', '.download-hosted')
    const hostedDl = await ar.downloadRuntimeZip({
      url: uploaded.downloadUrl,
      downloadDir: dlDir2,
      expectedSha256: validSha,
    })
    assert.equal(hostedDl.sha256, validSha)

    const user = await app.store.createUser({ email: 'u@acme.example', name: 'U' })
    const prof = await app.store.createProfile({
      name: 'P',
      description: '',
      spec: { agentRuntime: { python: 'bundled', packages: { [testPlatform]: { sha256: validSha, url: uploaded.downloadUrl } } } },
    }, 'test')
    await app.store.bind({ profileId: prof.id, targetType: 'tenant', targetId: '' }, 'test')

    // Deleting referenced pack returns 409 runtime_pack_in_use
    const delBusy = await fetch(base + '/admin/api/runtime-packs/' + validSha, {
      method: 'DELETE',
      headers: { cookie: adminCookie },
    })
    assert.equal(delBusy.status, 409)
    assert.equal((await delBusy.json()).error, 'runtime_pack_in_use')

    // Protocol 5 vs 6 gating
    const p5 = await app.composer.compose(user, undefined, { mcp: true, branding: true, modelCapabilities: true, agentRuntime: false })
    const p6 = await app.composer.compose(user, undefined, { mcp: true, branding: true, modelCapabilities: true, agentRuntime: true })
    assert.equal(p5.agentRuntime, undefined, 'protocol 5 strips agentRuntime')
    assert.equal(p6.agentRuntime?.python, 'bundled', 'protocol 6 preserves agentRuntime')

    // Force delete succeeds and removes download endpoint
    const delForce = await fetch(base + '/admin/api/runtime-packs/' + validSha + '?force=1', {
      method: 'DELETE',
      headers: { cookie: adminCookie },
    })
    assert.equal(delForce.status, 200)
    const missingDl = await fetch(uploaded.downloadUrl)
    assert.equal(missingDl.status, 404)

    // 9b. Device status reporting carries agentRuntime -> devices list + corruption audit event
    const enrollRes = await fetch(base + '/admin/api/enrollment', { headers: { cookie: adminCookie } })
    const enrollment = await enrollRes.json()
    const session = new ServerSession({
      enrollment,
      home: join(work, 'device-session'),
      secrets: PLAIN_CODEC,
      clientVersion: '1.0.0',
      signInTimeoutMs: 5_000,
      openBrowser: async (url) => {
        const page = await fetch(url, { redirect: 'manual' })
        const flow = /name="flow" value="([^"]+)"/.exec(await page.text())?.[1]
        assert.ok(flow)
        const sub = await fetch(base + '/v1/auth/dev', {
          method: 'POST',
          redirect: 'manual',
          body: new URLSearchParams({ flow, email: 'u@acme.example' }),
        })
        await fetch(sub.headers.get('location'))
      },
    })
    await session.signIn()
    await session.reportStatus({
      revision: 1,
      result: 'applied',
      problems: [],
      clientVersion: '1.0.0',
      appliedAt: new Date().toISOString(),
      agentRuntime: {
        pythonKind: 'bundled',
        pythonVersion: '3.12.16',
        installedVersion: '3.12.10-r2',
        bundledVersion: '3.12.10-r2',
        mode: 'bundled',
        trust: 'official-signed',
        integrity: 'ok',
        officeLibraries: 'ready',
        hardened: true,
      },
    })
    let devices = await (await fetch(base + '/admin/api/devices', { headers: { cookie: adminCookie } })).json()
    assert.equal(devices.length, 1)
    assert.equal(devices[0].agent_runtime.installedVersion, '3.12.10-r2')
    assert.equal(devices[0].agent_runtime.hardened, true)

    await session.reportStatus({
      revision: 1,
      result: 'partial',
      problems: ['Agent runtime integrity failed'],
      clientVersion: '1.0.0',
      appliedAt: new Date().toISOString(),
      agentRuntime: {
        pythonKind: 'missing',
        installedVersion: '3.12.10-r2',
        mode: 'bundled',
        integrity: 'corrupted',
        corruptReason: 'content hash mismatch at python/python.exe',
        hardened: true,
      },
    })
    devices = await (await fetch(base + '/admin/api/devices', { headers: { cookie: adminCookie } })).json()
    assert.equal(devices[0].agent_runtime.integrity, 'corrupted')
    assert.match(devices[0].agent_runtime.corruptReason, /content hash mismatch/)
    const auditEvents = await (await fetch(base + '/admin/api/audit?action=agent-runtime.corrupted', { headers: { cookie: adminCookie } })).json()
    assert.ok(Array.isArray(auditEvents) && auditEvents.length >= 1, 'agent-runtime.corrupted event recorded in audit log')
  } finally {
    await app.close()
  }
  console.log('✓ protocol gating, device runtime status reporting, and server-hosted runtime packs verified')

  // 10. Security & edge-case regressions from blind review
  const { readRuntimeManifestFromZip } = await import('../apps/server/src/runtime-packs.ts')

  // 10a. Linux /usr/bin/python3 must NOT trigger macOS CLT placeholder
  const linuxSpawned = []
  const linuxUsrBin = ar.detectLocalPython({
    platform: 'linux',
    env: { PATH: '/usr/bin:/bin' },
    existsSync: (p) => p === '/usr/bin/python3',
    lstatSync: () => ({ isSymbolicLink: () => false, isFile: () => true, size: 1024 }),
    spawnSync: (cmd) => {
      linuxSpawned.push(cmd)
      return { status: 0, stdout: '3 12 3\n' }
    },
  })
  assert.deepEqual(linuxUsrBin, { kind: 'found', version: '3.12.3', path: '/usr/bin/python3' })
  assert.equal(linuxSpawned.includes('/usr/bin/xcode-select'), false, 'Linux never probes xcode-select for /usr/bin/python3')

  // 10b. Windows quoted PATH entry resolves Python properly
  const winQuoted = ar.detectLocalPython({
    platform: 'win32',
    env: { PATH: '"C:\\Program Files\\Python312"' },
    existsSync: (p) => p === 'C:\\Program Files\\Python312\\python.exe',
    lstatSync: () => ({ isSymbolicLink: () => false, isFile: () => true, size: 4096 }),
    spawnSync: (cmd) => {
      assert.equal(cmd, 'C:\\Program Files\\Python312\\python.exe')
      return { status: 0, stdout: '3 12 16\n' }
    },
  })
  assert.deepEqual(winQuoted, { kind: 'found', version: '3.12.16', path: 'C:\\Program Files\\Python312\\python.exe' })

  // 10c. validateManifestEntryPath rejects case-colliding RUNTIME.JSON
  assert.ok(ar.validateManifestEntryPath('RUNTIME.JSON', new Set()) !== undefined, 'rejects RUNTIME.JSON case collision')

  // 10d. readRuntimeManifestFromZip real signature verification + duplicate runtime.json rejection
  const rotatedServerCheck = await readRuntimeManifestFromZip(validZip, rotatedKeys)
  assert.equal(rotatedServerCheck.signed, true, 'readRuntimeManifestFromZip returns signed:true for trusted key')
  const tamperedSignedZip = join(work, 'tampered-signed.zip')
  {
    const arc = await zipMod.openZipArchive(validZip)
    const entriesToCopy = []
    try {
      for (const e of arc.entries) {
        if (e.isDirectory) continue
        if (e.name === 'runtime.json') {
          const doc = JSON.parse((await arc.readEntryBuffer(e, 1024 * 1024)).toString('utf8'))
          doc.payload.abi = 'forged-abi'
          entriesToCopy.push({ name: 'runtime.json', kind: 'file', data: Buffer.from(JSON.stringify(doc)), executable: false })
        } else if (e.isSymlink) {
          entriesToCopy.push({ name: e.name, kind: 'symlink', target: (await arc.readEntryBuffer(e, 4096)).toString('utf8') })
        } else {
          entriesToCopy.push({ name: e.name, kind: 'file', data: await arc.readEntryBuffer(e, 16 * 1024 * 1024), executable: e.executable })
        }
      }
    } finally {
      await arc.close()
    }
    await zipMod.createZipArchive(entriesToCopy, tamperedSignedZip)
  }
  assert.equal((await readRuntimeManifestFromZip(tamperedSignedZip, rotatedKeys)).signed, false, 'forged signed payload marked signed:false')

  // Construct minimal ZIP containing two Central Directory entries both named runtime.json
  const dupZipPath = join(work, 'dup-runtime.zip')
  {
    const content = Buffer.from('{}')
    const nameBuf = Buffer.from('runtime.json')
    const lfh = Buffer.alloc(30)
    lfh.writeUInt32LE(0x04034b50, 0)
    lfh.writeUInt16LE(20, 4)
    lfh.writeUInt32LE(zipMod.crc32(content), 14)
    lfh.writeUInt32LE(content.length, 18)
    lfh.writeUInt32LE(content.length, 22)
    lfh.writeUInt16LE(nameBuf.length, 26)
    const cdEntry = Buffer.alloc(46 + nameBuf.length)
    cdEntry.writeUInt32LE(0x02014b50, 0)
    cdEntry.writeUInt16LE(20, 4)
    cdEntry.writeUInt16LE(20, 6)
    cdEntry.writeUInt32LE(zipMod.crc32(content), 16)
    cdEntry.writeUInt32LE(content.length, 20)
    cdEntry.writeUInt32LE(content.length, 24)
    cdEntry.writeUInt16LE(nameBuf.length, 28)
    cdEntry.writeUInt32LE(0, 42)
    nameBuf.copy(cdEntry, 46)
    const cdOffset = lfh.length + nameBuf.length + content.length
    const cdSize = cdEntry.length * 2
    const eocd = Buffer.alloc(22)
    eocd.writeUInt32LE(0x06054b50, 0)
    eocd.writeUInt16LE(2, 8)
    eocd.writeUInt16LE(2, 10)
    eocd.writeUInt32LE(cdSize, 12)
    eocd.writeUInt32LE(cdOffset, 16)
    writeFileSync(dupZipPath, Buffer.concat([lfh, nameBuf, content, cdEntry, cdEntry, eocd]))
  }
  await assert.rejects(() => readRuntimeManifestFromZip(dupZipPath, rotatedKeys), /duplicate.*runtime\.json/i)

  // 10e. Channel B org-pinned runtime without source zip or sealed anchor fails verification; succeeds with sealed anchor
  const testCodec = {
    encrypted: true,
    seal: (plain) => Buffer.from(plain, 'utf8').toString('base64'),
    open: (sealed) => Buffer.from(sealed, 'base64').toString('utf8'),
  }
  const sealedHome = join(work, 'sealed-home')
  const sealedRec = await ar.importRuntimeZip({
    zipPath: unsignedZip,
    clientHome: sealedHome,
    platform: testPlatform,
    sourceKind: 'download',
    expectedSha256: unsignedSha,
    allowOrgPinnedUnsigned: true,
    publicKeys: rotatedKeys,
    secrets: () => testCodec,
  })
  assert.ok(typeof sealedRec.manifestSha256Sealed === 'string', 'sealed anchor persisted when encrypted SecretCodec provided')
  const sealedVerDir = join(sealedHome, 'runtimes', 'agent', sealedRec.runtimeVersion)
  // Tamper / forge installed.json without sealed anchor -> must reject!
  const unsealedRec = { ...sealedRec, manifestSha256Sealed: undefined }
  const noAnchorCheck = await ar.verifyInstalledRuntime({
    versionDir: sealedVerDir,
    record: unsealedRec,
    platform: testPlatform,
    publicKeys: rotatedKeys,
    expectedOrgSha256: unsignedSha,
    secrets: () => testCodec,
  })
  assert.equal(noAnchorCheck.ok, false)
  assert.match(noAnchorCheck.reason, /without source zip or sealed anchor/)
  const validAnchorCheck = await ar.verifyInstalledRuntime({
    versionDir: sealedVerDir,
    record: sealedRec,
    platform: testPlatform,
    publicKeys: rotatedKeys,
    expectedOrgSha256: unsignedSha,
    secrets: () => testCodec,
  })
  assert.equal(validAnchorCheck.ok, true, 'sealed anchor passes Channel B startup verification without local zip')

  // 10f. Official-signed pack below minAllowedVersion accepted when org-pinned by SHA-256
  const belowMinSignedZip = join(badZipsDir, 'below-min-signed.zip')
  const belowMinSignedSha = await buildSignedZip(belowMinSignedZip, { runtimeVersion: '3.12.9-r1', signed: true })
  const belowMinSignedRec = await ar.importRuntimeZip({
    zipPath: belowMinSignedZip,
    clientHome: join(work, 'below-signed-home'),
    platform: testPlatform,
    sourceKind: 'system',
    expectedSha256: belowMinSignedSha,
    minAllowedVersion: '3.12.10-r1',
    allowOrgPinnedUnsigned: true,
    publicKeys: rotatedKeys,
  })
  assert.equal(belowMinSignedRec.trust, 'official-signed')
  assert.equal(belowMinSignedRec.belowMinAllowed, true, 'org-pinned official-signed pack below minAllowed is accepted with flag')

  // 10g-10i. Controller symlink-hijack, multi-zip pool, and hardened-writable checks (when host supports runtime pack)
  if (hostSupported) {
    const hijackHome = join(work, 'hijack-home')
    const hijackDecoy = join(work, 'hijack-decoy')
    mkdirSync(hijackDecoy, { recursive: true })
    await ar.importRuntimeZip({
      zipPath: validZip, clientHome: hijackHome, platform: testPlatform, sourceKind: 'builtin', publicKeys: rotatedKeys,
    })
    const hijackCurrent = join(hijackHome, 'runtimes', 'agent', 'current')
    rmSync(hijackCurrent, { recursive: true, force: true })
    await import('node:fs/promises').then(fs => fs.symlink(hijackDecoy, hijackCurrent, process.platform === 'win32' ? 'junction' : 'dir'))
    const hijackLogs = []
    const hijackCtrl = ar.createAgentRuntimeController({
      appDir: personalAppDir,
      clientHome: () => hijackHome,
      resourcesPath: join(work, 'resources'),
      isPackaged: false,
      managedDir: () => join(work, 'managed-none'),
      enterpriseActive: () => true,
      enterprisePythonMode: () => 'bundled',
      enterpriseRuntimePolicy: () => undefined,
      personalPythonSource: () => 'auto',
      setPersonalPythonSource: () => {},
      autoImportDisabled: () => false,
      setAutoImportDisabled: () => {},
      chinese: () => true,
      publicKeys: rotatedKeys,
      log: (l) => { hijackLogs.push(l) },
    })
    hijackCtrl.startBackgroundMaintenance()
    const hijackDeadline = Date.now() + 10_000
    while (Date.now() < hijackDeadline) {
      const diag = hijackCtrl.getDiagnostics(true)
      if (diag.integrity === 'ok' && !diag.repairing && existsSync(hijackCurrent)) {
        if (realpathSync(hijackCurrent) === realpathSync(join(hijackHome, 'runtimes', 'agent', '3.12.10-r2'))) break
      }
      await new Promise(r => setTimeout(r, 50))
    }
    assert.equal(
      realpathSync(hijackCurrent),
      realpathSync(join(hijackHome, 'runtimes', 'agent', '3.12.10-r2')),
      'current symlink hijack detected and restored to verified versionDir',
    )
    assert.ok(hijackLogs.some(l => l.includes('points outside active version directory')))

    // 10h. Multi-zip system pool: 000-unsigned.zip must NOT shadow higher valid signed zip
    const multiManaged = join(work, 'multi-managed')
    const multiRuntimes = join(multiManaged, 'runtimes')
    mkdirSync(multiRuntimes, { recursive: true })
    writeFileSync(join(multiRuntimes, '000-unsigned.zip'), readFileSync(unsignedZip))
    writeFileSync(join(multiRuntimes, 'zzz-valid-' + testPlatform + '.zip'), readFileSync(validZip))
    const multiHome = join(work, 'multi-home')
    const multiCtrl = ar.createAgentRuntimeController({
      appDir: join(work, 'app-none'),
      clientHome: () => multiHome,
      resourcesPath: join(work, 'resources'),
      isPackaged: false,
      managedDir: () => multiManaged,
      enterpriseActive: () => true,
      enterprisePythonMode: () => 'bundled',
      enterpriseRuntimePolicy: () => undefined,
      personalPythonSource: () => 'auto',
      setPersonalPythonSource: () => {},
      autoImportDisabled: () => false,
      setAutoImportDisabled: () => {},
      chinese: () => true,
      publicKeys: rotatedKeys,
      log: () => {},
    })
    multiCtrl.startBackgroundMaintenance()
    const multiDeadline = Date.now() + 10_000
    while (Date.now() < multiDeadline) {
      if (multiCtrl.getDiagnostics(true).installedVersion === '3.12.10-r2') break
      await new Promise(r => setTimeout(r, 50))
    }
    assert.equal(multiCtrl.getDiagnostics(true).installedVersion, '3.12.10-r2', '000-unsigned.zip did not shadow signed system pack')

    // 10i. Hardened dir flipping to writable while active fails integrity without auto-repair
    const flipBase = join(work, 'hardened-flip')
    const flipManaged = join(flipBase, 'managed')
    const flipVerDir = join(flipManaged, 'runtimes', 'agent', '3.12.10-r2')
    mkdirSync(flipVerDir, { recursive: true })
    {
      const fArc = await zipMod.openZipArchive(validZip)
      try {
        for (const entry of fArc.entries) {
          if (entry.isDirectory) continue
          const dest = join(flipVerDir, entry.name)
          mkdirSync(join(dest, '..'), { recursive: true })
          if (entry.isSymlink) {
            await import('node:fs/promises').then(fs => fs.symlink('python3', dest))
          } else {
            await fArc.extractEntryToFile(entry, dest, 16 * 1024 * 1024)
          }
        }
      } finally {
        await fArc.close()
      }
    }
    const flipClientHome = join(flipBase, 'client')
    let flipReadOnly = true
    const flipCtrl = ar.createAgentRuntimeController({
      appDir: join(work, 'app-none'),
      clientHome: () => flipClientHome,
      resourcesPath: join(work, 'resources'),
      isPackaged: false,
      managedDir: () => flipManaged,
      enterpriseActive: () => true,
      enterprisePythonMode: () => 'bundled',
      enterpriseRuntimePolicy: () => undefined,
      personalPythonSource: () => 'auto',
      setPersonalPythonSource: () => {},
      autoImportDisabled: () => false,
      setAutoImportDisabled: () => {},
      chinese: () => true,
      publicKeys: rotatedKeys,
      isDirReadOnly: () => flipReadOnly,
      log: () => {},
    })
    flipCtrl.startBackgroundMaintenance()
    for (let i = 0; i < 100 && flipCtrl.getDiagnostics(true).integrity !== 'ok'; i++) {
      await new Promise(r => setTimeout(r, 50))
    }
    assert.equal(flipCtrl.getDiagnostics(true).hardened, true)
    flipReadOnly = false
    flipCtrl.onEnterprisePolicyChanged()
    for (let i = 0; i < 100 && flipCtrl.getDiagnostics(true).integrity !== 'corrupted'; i++) {
      await new Promise(r => setTimeout(r, 50))
    }
    assert.equal(flipCtrl.getDiagnostics(true).integrity, 'corrupted')
    assert.equal(existsSync(join(flipClientHome, 'runtimes', 'agent', 'current')), false, 'current removed when hardened dir becomes writable')
  } else {
    const unsupportedHome = join(work, 'unsupported-home')
    const unsupportedCtrl = ar.createAgentRuntimeController({
      appDir: personalAppDir,
      clientHome: () => unsupportedHome,
      resourcesPath: join(work, 'resources'),
      isPackaged: false,
      managedDir: () => join(work, 'managed-none'),
      enterpriseActive: () => true,
      enterprisePythonMode: () => 'bundled',
      enterpriseRuntimePolicy: () => undefined,
      personalPythonSource: () => 'auto',
      setPersonalPythonSource: () => {},
      autoImportDisabled: () => false,
      setAutoImportDisabled: () => {},
      chinese: () => true,
      publicKeys: rotatedKeys,
      log: () => {},
    })
    assert.equal(unsupportedCtrl.getDiagnostics(true).supportedPlatform, false)
    unsupportedCtrl.startBackgroundMaintenance()
    await new Promise(r => setTimeout(r, 150))
    assert.equal(existsSync(join(unsupportedHome, 'runtimes', 'agent', 'current')), false)
  }

  // 10j. loadConfig rejects invalid DSH_TENANT_ID traversal
  assert.throws(() => loadConfig({
    DSH_PUBLIC_URL: 'http://127.0.0.1', DSH_SERVER_SECRET: 's'.repeat(40),
    DSH_DEV_LOGIN: '1', DSH_TENANT_ID: '../escape',
  }), /DSH_TENANT_ID/)

  // 10k. Zero-byte Deflate (method 8) ZIP entry extracts cleanly without RangeError
  {
    const { deflateRawSync } = await import('node:zlib')
    const emptyDeflated = deflateRawSync(Buffer.alloc(0))
    const nameBuf = Buffer.from('pkg/__init__.py', 'utf8')
    const lfh = Buffer.alloc(30)
    lfh.writeUInt32LE(0x04034b50, 0)
    lfh.writeUInt16LE(20, 4)
    lfh.writeUInt16LE(8, 8)
    lfh.writeUInt32LE(0, 14)
    lfh.writeUInt32LE(emptyDeflated.length, 18)
    lfh.writeUInt32LE(0, 22)
    lfh.writeUInt16LE(nameBuf.length, 26)
    const cd = Buffer.alloc(46)
    cd.writeUInt32LE(0x02014b50, 0)
    cd.writeUInt16LE(20, 4)
    cd.writeUInt16LE(20, 6)
    cd.writeUInt16LE(8, 10)
    cd.writeUInt32LE(0, 16)
    cd.writeUInt32LE(emptyDeflated.length, 20)
    cd.writeUInt32LE(0, 24)
    cd.writeUInt16LE(nameBuf.length, 28)
    cd.writeUInt32LE(0, 42)
    const cdOffset = lfh.length + nameBuf.length + emptyDeflated.length
    const cdSize = cd.length + nameBuf.length
    const eocd = Buffer.alloc(22)
    eocd.writeUInt32LE(0x06054b50, 0)
    eocd.writeUInt16LE(1, 8)
    eocd.writeUInt16LE(1, 10)
    eocd.writeUInt32LE(cdSize, 12)
    eocd.writeUInt32LE(cdOffset, 16)
    const zeroDeflateZip = join(badZipsDir, 'zero-deflate.zip')
    writeFileSync(zeroDeflateZip, Buffer.concat([lfh, nameBuf, emptyDeflated, cd, nameBuf, eocd]))
    const zeroOutDir = join(work, 'zero-deflate-out')
    mkdirSync(join(zeroOutDir, 'pkg'), { recursive: true })
    const zeroArchive = await zipMod.openZipArchive(zeroDeflateZip)
    try {
      const zeroEntry = zeroArchive.entries.find(e => e.name === 'pkg/__init__.py')
      assert.ok(zeroEntry !== undefined)
      const extracted = await zeroArchive.extractEntryToFile(zeroEntry, join(zeroOutDir, 'pkg', '__init__.py'), 1024 * 1024)
      assert.equal(extracted.size, 0, 'zero-byte Deflate entry extracts with size 0')
      assert.equal(readFileSync(join(zeroOutDir, 'pkg', '__init__.py')).length, 0)
    } finally {
      await zeroArchive.close()
    }
  }

  // 10l. setPersonalSource('bundled') during background first import still triggers onRuntimeActivated
  if (hostSupported) {
    const raceHome = join(work, 'source-race-home')
    let raceSource = 'auto'
    let raceDisabled = false
    let activatedCount = 0
    const raceCtrl = ar.createAgentRuntimeController({
      appDir: personalAppDir,
      clientHome: () => raceHome,
      resourcesPath: join(work, 'resources'),
      isPackaged: false,
      managedDir: () => join(work, 'managed-none'),
      enterpriseActive: () => false,
      enterprisePythonMode: () => 'local-first',
      enterpriseRuntimePolicy: () => undefined,
      personalPythonSource: () => raceSource,
      setPersonalPythonSource: (s) => { raceSource = s },
      autoImportDisabled: () => raceDisabled,
      setAutoImportDisabled: (d) => { raceDisabled = d },
      chinese: () => true,
      publicKeys: rotatedKeys,
      onRuntimeActivated: () => { activatedCount += 1 },
      log: () => {},
    })
    raceCtrl.startBackgroundMaintenance()
    const switched = raceCtrl.setPersonalSource('bundled')
    assert.equal(switched.ok, true)
    for (let i = 0; i < 120 && activatedCount === 0; i++) {
      await new Promise(r => setTimeout(r, 50))
    }
    assert.ok(activatedCount >= 1, 'switching to bundled while initial import runs must invoke onRuntimeActivated')
  }

  // 11. Subprocess streaming extraction & integrity verification with nested dirs, stored/deflated small files, and >2MB large file
  if (hostSupported) {
    const bulkFiles = {}
    for (let i = 0; i < 220; i++) {
      const layer = `python/Lib/site-packages/pkg_${String(i % 8)}/sub_${String(i % 5)}`
      if (i % 2 === 0) {
        bulkFiles[`${layer}/mod_${String(i)}.py`] = Buffer.from(`# module ${String(i)}\n` + 'x = 12345\n'.repeat(24))
      } else {
        // 1-2 byte non-compressible payloads are stored with method 0
        bulkFiles[`${layer}/tiny_${String(i)}.txt`] = Buffer.from(String.fromCharCode(65 + (i % 26)))
      }
    }
    const largePayload = Buffer.alloc(2 * 1024 * 1024 + 65537, 0x5a)
    for (let j = 0; j < largePayload.length; j += 4096) largePayload[j] = j & 0xff
    bulkFiles['python/Lib/large_asset.bin'] = largePayload

    const bulkZip = join(work, 'bulk-runtime.zip')
    await buildSignedZip(bulkZip, { runtimeVersion: '3.12.16-r9', extraFiles: bulkFiles })

    const bulkArchive = await zipMod.openZipArchive(bulkZip)
    const sawStored = bulkArchive.entries.some(e => e.name.endsWith('.txt') && e.compressionMethod === 0)
    const sawDeflated = bulkArchive.entries.some(e => e.name.endsWith('.py') && e.compressionMethod === 8)
    await bulkArchive.close()
    assert.ok(sawStored && sawDeflated, 'bulk zip must cover both stored and deflated entries')

    const bulkHome = join(work, 'bulk-home')
    const bulkProgress = []
    const bulkRec = await ar.importRuntimeZip({
      zipPath: bulkZip,
      clientHome: bulkHome,
      platform: testPlatform,
      sourceKind: 'builtin',
      publicKeys: rotatedKeys,
      onProgressDetail: (detail) => { bulkProgress.push(detail) },
    })
    assert.equal(bulkRec.runtimeVersion, '3.12.16-r9')
    assert.ok(bulkProgress.some(d => d.phase === 'extracting') && bulkProgress.at(-1)?.percent === 100)

    const bulkVerDir = join(bulkHome, 'runtimes', 'agent', bulkRec.runtimeVersion)
    assert.equal(readFileSync(join(bulkVerDir, 'python/Lib/large_asset.bin')).equals(largePayload), true)
    assert.equal(readFileSync(join(bulkVerDir, 'python/Lib/site-packages/pkg_0/sub_0/mod_0.py')).toString('utf8').startsWith('# module 0\n'), true)
    assert.equal(readFileSync(join(bulkVerDir, 'python/Lib/site-packages/pkg_1/sub_1/tiny_1.txt')).toString('utf8'), 'B')

    const sampleStat = lstatSync(join(bulkVerDir, 'python/Lib/large_asset.bin'))
    assert.equal(sampleStat.mode & 0o222, 0, 'extracted files must be read-only')
    if (testPlatform !== 'win-x64') {
      const execStat = lstatSync(join(bulkVerDir, 'python/bin/python3'))
      assert.notEqual(execStat.mode & 0o100, 0, 'executable flag must be preserved on POSIX')
    }

    const bulkVerify = await ar.verifyInstalledRuntime({
      versionDir: bulkVerDir,
      record: bulkRec,
      platform: testPlatform,
      publicKeys: rotatedKeys,
    })
    assert.deepEqual(bulkVerify, { ok: true })

    // Tamper stored entry bytes inside the ZIP and ensure subprocess rejects and cleans up stagingDir
    const tamperedZip = join(work, 'bulk-tampered.zip')
    const zipBytes = Buffer.from(readFileSync(bulkZip))
    const markerOffset = zipBytes.indexOf(Buffer.from('tiny_1.txt'))
    assert.ok(markerOffset > 0)
    // Flip the 1-byte stored content right after the local header name for tiny_1.txt
    const byteOffset = markerOffset + 'tiny_1.txt'.length
    zipBytes[byteOffset] = zipBytes[byteOffset] ^ 0x01
    writeFileSync(tamperedZip, zipBytes)

    const tamperedHome = join(work, 'bulk-tampered-home')
    await assert.rejects(() => ar.importRuntimeZip({
      zipPath: tamperedZip,
      clientHome: tamperedHome,
      platform: testPlatform,
      sourceKind: 'builtin',
      publicKeys: rotatedKeys,
    }), /CRC|size|integrity|mismatch/)
    const leftoverStaging = readdirSync(join(tamperedHome, 'runtimes', 'agent')).filter(n => n.startsWith('.staging-'))
    assert.equal(leftoverStaging.length, 0, 'failed subprocess extraction must clean up staging directory')

    // Mid-stream subprocess crash after emitting progress must reject and still clean up read-only staging files
    const crashWorker = join(work, 'crash-worker.mjs')
    writeFileSync(crashWorker, `
      import { chmodSync, mkdirSync, writeFileSync } from 'node:fs'
      import { dirname } from 'node:path'
      const chunks = []
      for await (const c of process.stdin) chunks.push(c)
      const payload = JSON.parse(Buffer.concat(chunks).toString('utf8'))
      const firstDest = payload.entries[0][5]
      mkdirSync(dirname(firstDest), { recursive: true })
      writeFileSync(firstDest, 'partial-data')
      if (process.platform !== 'win32') chmodSync(firstDest, 0o444)
      process.stdout.write(JSON.stringify({ type: 'progress', percent: 20 }) + '\\n')
      process.exit(42)
    `)
    const crashHome = join(work, 'bulk-crash-home')
    await assert.rejects(() => ar.importRuntimeZip({
      zipPath: bulkZip,
      clientHome: crashHome,
      platform: testPlatform,
      sourceKind: 'builtin',
      publicKeys: rotatedKeys,
      workerPath: crashWorker,
    }), /extraction subprocess failed \(code=42\)/)
    const crashLeftover = readdirSync(join(crashHome, 'runtimes', 'agent')).filter(n => n.startsWith('.staging-'))
    assert.equal(crashLeftover.length, 0, 'mid-stream subprocess crash must clean up staging directory')
    console.log('✓ subprocess streaming extraction, read-only permissions, tree verify, tamper & crash cleanup verified')
  }

  // 12. P1 build-time pruning of redundant files while keeping runtime essentials and licenses
  {
    const pruneStage = join(work, 'prune-stage')
    const sitePackages = testPlatform === 'win-x64'
      ? join(pruneStage, 'python', 'Lib', 'site-packages')
      : join(pruneStage, 'python', 'lib', 'python3.12', 'site-packages')
    const writeStageFile = (rel, content = 'x') => {
      const full = join(pruneStage, rel)
      mkdirSync(join(full, '..'), { recursive: true })
      writeFileSync(full, content)
    }
    const spRel = testPlatform === 'win-x64' ? 'python/Lib/site-packages' : 'python/lib/python3.12/site-packages'
    const stdRel = testPlatform === 'win-x64' ? 'python/Lib' : 'python/lib/python3.12'
    writeStageFile(`${spRel}/pip/__init__.py`)
    writeStageFile(`${spRel}/pip-24.0.dist-info/METADATA`)
    writeStageFile(`${stdRel}/ensurepip/__init__.py`)
    writeStageFile('node_modules/@types/node/index.d.ts')
    writeStageFile('node_modules/undici-types/index.d.ts')
    await pruneBeforeLicenseCollection(pruneStage, { platform: testPlatform, sitePackages })
    assert.equal(existsSync(join(pruneStage, `${spRel}/pip`)), false)
    assert.equal(existsSync(join(pruneStage, `${spRel}/pip-24.0.dist-info`)), false)
    assert.equal(existsSync(join(pruneStage, `${stdRel}/ensurepip`)), false)
    assert.equal(existsSync(join(pruneStage, 'node_modules/@types')), false)
    assert.equal(existsSync(join(pruneStage, 'node_modules/undici-types')), false)

    writeStageFile(`${spRel}/pandas/__init__.py`, 'ok')
    writeStageFile(`${spRel}/pandas/__pycache__/__init__.cpython-312.pyc`, 'pyc')
    writeStageFile(`${spRel}/pandas/tests/test_frame.py`, 'test')
    writeStageFile(`${spRel}/pandas/testing.py`, 'keep')
    writeStageFile(`${spRel}/numpy/testing/_private/utils.py`, 'keep')
    writeStageFile(`${spRel}/numpy/tests/test_core.py`, 'test')
    writeStageFile(`${spRel}/numpy/core.pyi`, 'stub')
    writeStageFile(`${stdRel}/test/test_os.py`, 'test')
    writeStageFile(`${stdRel}/idlelib/idle.py`, 'gui')
    writeStageFile(`${stdRel}/tkinter/__init__.py`, 'gui')
    writeStageFile('python/include/python3.12/Python.h', 'header')
    writeStageFile('python/lib/tcl8.6/init.tcl', 'tcl')
    writeStageFile('python/lib/tk8.6/tk.tcl', 'tk')
    writeStageFile('node_modules/pdf-lib/cjs/index.js', 'cjs')
    writeStageFile('node_modules/pdf-lib/cjs/index.d.ts', 'dts')
    writeStageFile('node_modules/pdf-lib/cjs/index.js.map', 'map')
    writeStageFile('node_modules/pdf-lib/es/index.js', 'es')
    writeStageFile('node_modules/pdf-lib/ts3.4/cjs/index.d.ts', 'ts34')
    writeStageFile('node_modules/pdf-lib/src/index.ts', 'src')
    writeStageFile('node_modules/pdf-lib/dist/pdf-lib.js', 'dist')
    writeStageFile('node_modules/tslib/test/index.js', 'test')
    writeStageFile('LICENSES/python/pandas/LICENSE', 'BSD')

    const pruneRes = await pruneRuntimeStage(pruneStage, { platform: testPlatform })
    assert.ok(pruneRes.removedFiles >= 14, `expected >= 14 pruned files, got ${String(pruneRes.removedFiles)}`)
    assert.equal(existsSync(join(pruneStage, `${spRel}/pandas/__pycache__`)), false)
    assert.equal(existsSync(join(pruneStage, `${spRel}/pandas/tests`)), false)
    assert.equal(existsSync(join(pruneStage, `${spRel}/numpy/tests`)), false)
    assert.equal(existsSync(join(pruneStage, `${spRel}/numpy/core.pyi`)), false)
    assert.equal(existsSync(join(pruneStage, `${stdRel}/test`)), false)
    assert.equal(existsSync(join(pruneStage, `${stdRel}/idlelib`)), false)
    assert.equal(existsSync(join(pruneStage, `${stdRel}/tkinter`)), false)
    assert.equal(existsSync(join(pruneStage, 'python/include')), false)
    assert.equal(existsSync(join(pruneStage, 'python/lib/tcl8.6')), false)
    assert.equal(existsSync(join(pruneStage, 'node_modules/pdf-lib/cjs/index.d.ts')), false)
    assert.equal(existsSync(join(pruneStage, 'node_modules/pdf-lib/cjs/index.js.map')), false)
    assert.equal(existsSync(join(pruneStage, 'node_modules/pdf-lib/es')), false)
    assert.equal(existsSync(join(pruneStage, 'node_modules/pdf-lib/ts3.4')), false)
    assert.equal(existsSync(join(pruneStage, 'node_modules/pdf-lib/src')), false)
    assert.equal(existsSync(join(pruneStage, 'node_modules/pdf-lib/dist')), false)
    assert.equal(existsSync(join(pruneStage, 'node_modules/tslib/test')), false)

    assert.equal(existsSync(join(pruneStage, `${spRel}/pandas/__init__.py`)), true)
    assert.equal(existsSync(join(pruneStage, `${spRel}/pandas/testing.py`)), true)
    assert.equal(existsSync(join(pruneStage, `${spRel}/numpy/testing/_private/utils.py`)), true)
    assert.equal(existsSync(join(pruneStage, 'node_modules/pdf-lib/cjs/index.js')), true)
    assert.equal(existsSync(join(pruneStage, 'LICENSES/python/pandas/LICENSE')), true)
    console.log('✓ P1 runtime pruning removes redundant files and keeps runtime essentials & licenses')
  }

  // 13. P2 preinstalled unpacked runtime zero-copy activation, verification, tamper handling, upgrade, remove(), and org pin
  if (hostSupported) {
    const { symlinkSync } = await import('node:fs')
    const writeUnpackedRuntimeDir = (targetDir, ver, payloadSuffix = 'v1') => {
      rmSync(targetDir, { recursive: true, force: true })
      const pyBinPath = testPlatform === 'win-x64' ? 'python/python.exe' : 'python/bin/python3'
      const files = {
        [pyBinPath]: Buffer.from(`#!/bin/sh\necho ${payloadSuffix}\n`),
        'node_modules/docx/index.js': Buffer.from(`module.exports = { ver: "${payloadSuffix}" };\n`),
        'LICENSES/CPython.txt': Buffer.from('PSF License\n'),
      }
      const symlinks = testPlatform === 'mac-arm64' ? [{ path: 'python/bin/python', target: 'python3' }] : []
      const entries = []
      for (const [rel, data] of Object.entries(files)) {
        const dest = join(targetDir, rel)
        mkdirSync(join(dest, '..'), { recursive: true })
        writeFileSync(dest, data)
        const executable = testPlatform !== 'win-x64' && rel === pyBinPath
        if (executable) chmodSync(dest, 0o755)
        entries.push({ path: rel, kind: 'file', executable, size: data.length, sha256: createHash('sha256').update(data).digest('hex') })
      }
      for (const sym of symlinks) {
        const dest = join(targetDir, sym.path)
        mkdirSync(join(dest, '..'), { recursive: true })
        symlinkSync(sym.target, dest)
        const buf = Buffer.from(sym.target, 'utf8')
        entries.push({ path: sym.path, kind: 'symlink', size: buf.length, sha256: createHash('sha256').update(buf).digest('hex'), target: sym.target })
      }
      const manifest = {
        schema: ar.AGENT_RUNTIME_MANIFEST_SCHEMA,
        version: ar.AGENT_RUNTIME_MANIFEST_VERSION,
        runtimeVersion: ver,
        platform: testPlatform,
        pythonVersion: '3.12.16',
        abi: testPlatform === 'win-x64' ? 'cp312-win_amd64' : 'cp312-macosx_arm64',
        builtAt: '2026-12-12T00:00:00Z',
        pythonPackages: { openpyxl: '3.1.5' },
        nodePackages: { docx: '9.16.2' },
        entries,
      }
      writeFileSync(join(targetDir, 'runtime.json'), JSON.stringify(signDocument(manifest, key1.privateKeyPem), null, 2))
    }

    const p2AppDir = join(work, 'p2-app')
    const p2Resources = join(work, 'p2-resources')
    const p2ResRuntime = join(p2Resources, 'agent-runtime')
    const p2ClientHome = join(work, 'p2-client-home')
    const pinnedZipHash = 'e'.repeat(64)
    mkdirSync(join(p2AppDir, 'runtime-packs', 'agent'), { recursive: true })
    writeFileSync(join(p2AppDir, 'runtime-packs', 'agent', 'pin.json'), JSON.stringify({
      schema: 'dsh-desktop-pro/agent-runtime-pin',
      version: 1,
      runtimeVersion: '3.12.16-r1',
      minAllowedVersion: '3.12.16-r1',
      releaseTag: 'agent-runtime-v3.12.16-r1',
      packages: {
        [testPlatform]: {
          fileName: `dsh-agent-runtime-3.12.16-r1-${testPlatform}.zip`,
          sha256: pinnedZipHash,
          pythonInterpreter: { version: '3.12.16', url: 'https://example.invalid', sha256: 'f'.repeat(64) },
        },
      },
    }))
    writeUnpackedRuntimeDir(join(p2ResRuntime, '3.12.16-r1'), '3.12.16-r1', 'r1')

    let p2Source = 'auto'
    let p2AutoDisabled = false
    let p2OrgSha
    let p2EntActive = true
    const makeP2Ctrl = () => ar.createAgentRuntimeController({
      appDir: p2AppDir,
      clientHome: () => p2ClientHome,
      resourcesPath: p2Resources,
      isPackaged: true,
      managedDir: () => join(work, 'p2-managed-none'),
      enterpriseActive: () => p2EntActive,
      enterprisePythonMode: () => 'bundled',
      enterpriseRuntimePolicy: () => (p2OrgSha !== undefined ? { python: 'bundled', packages: { [testPlatform]: { sha256: p2OrgSha } } } : { python: 'bundled' }),
      personalPythonSource: () => p2Source,
      setPersonalPythonSource: (s) => { p2Source = s },
      autoImportDisabled: () => p2AutoDisabled,
      setAutoImportDisabled: (d) => { p2AutoDisabled = d },
      chinese: () => true,
      publicKeys: rotatedKeys,
      log: () => {},
    })

    const waitUntil = async (fn, msg) => {
      for (let i = 0; i < 120; i++) {
        if (fn()) return
        await new Promise(r => setTimeout(r, 50))
      }
      throw new Error('Timed out waiting for: ' + msg)
    }

    // 13a. Zero-copy activation + org-pinned hash matching pin.json
    p2OrgSha = pinnedZipHash
    const ctrl1 = makeP2Ctrl()
    ctrl1.startBackgroundMaintenance()
    await waitUntil(() => ctrl1.getDiagnostics(true).python.kind === 'bundled' && ctrl1.getDiagnostics(true).integrity === 'ok', 'p2 zero-copy activation')
    const installedP2 = JSON.parse(readFileSync(join(p2ClientHome, 'runtimes', 'agent', 'installed.json'), 'utf8'))
    assert.equal(installedP2.sourceKind, 'builtin-unpacked')
    assert.equal(installedP2.zipSha256, pinnedZipHash)
    assert.equal(existsSync(join(p2ClientHome, 'runtimes', 'agent', '3.12.16-r1')), false, 'zero-copy must not copy version dir into clientHome')
    assert.equal(realpathSync(join(p2ClientHome, 'runtimes', 'agent', 'current')), realpathSync(join(p2ResRuntime, '3.12.16-r1')))
    assert.ok(ctrl1.formatEnvironmentInfo().includes('preinstalled (app install dir)'))

    // 13b. Restart reuse & verification
    const ctrl2 = makeP2Ctrl()
    ctrl2.startBackgroundMaintenance()
    await waitUntil(() => ctrl2.getDiagnostics(true).integrity === 'ok' && ctrl2.getDiagnostics(true).python.kind === 'bundled', 'p2 restart verification')

    // 13c. Enterprise pinning a different hash skips preinstalled dir and reports missing source error
    p2OrgSha = 'd'.repeat(64)
    const ctrlDiffPin = makeP2Ctrl()
    ctrlDiffPin.startBackgroundMaintenance()
    await waitUntil(() => (ctrlDiffPin.getDiagnostics(true).lastError ?? '').includes('no download URL'), 'p2 different org hash skips preinstalled')

    // 13d. Upgrade transition: old r1 directory replaced by r2 in resources -> no corrupted alert, switches cleanly
    p2OrgSha = undefined
    rmSync(join(p2ResRuntime, '3.12.16-r1'), { recursive: true, force: true })
    writeUnpackedRuntimeDir(join(p2ResRuntime, '3.12.16-r2'), '3.12.16-r2', 'r2')
    const ctrlUpgrade = makeP2Ctrl()
    ctrlUpgrade.startBackgroundMaintenance()
    await waitUntil(() => ctrlUpgrade.getDiagnostics(true).installedVersion === '3.12.16-r2' && ctrlUpgrade.getDiagnostics(true).integrity === 'ok', 'p2 upgrade transition to r2')
    assert.equal(realpathSync(join(p2ClientHome, 'runtimes', 'agent', 'current')), realpathSync(join(p2ResRuntime, '3.12.16-r2')))

    // 13e. Same-size, same-mtime tamper of preinstalled file on restart marks corrupted, removes current, and does not loop
    const tamperedPreFile = join(p2ResRuntime, '3.12.16-r2', 'LICENSES', 'CPython.txt')
    const preStat = lstatSync(tamperedPreFile)
    const origLicense = readFileSync(tamperedPreFile, 'utf8')
    const sameSizeTamper = 'X' + origLicense.slice(1)
    assert.equal(sameSizeTamper.length, origLicense.length)
    writeFileSync(tamperedPreFile, sameSizeTamper)
    utimesSync(tamperedPreFile, preStat.atime, preStat.mtime)
    const ctrlTamper = makeP2Ctrl()
    ctrlTamper.startBackgroundMaintenance()
    await waitUntil(() => ctrlTamper.getDiagnostics(true).integrity === 'corrupted', 'p2 tamper detection')
    assert.equal(existsSync(join(p2ClientHome, 'runtimes', 'agent', 'current')), false)
    assert.equal(ctrlTamper.getDiagnostics(true).python.kind, 'missing')
    const repairRes = await ctrlTamper.repair()
    assert.equal(repairRes.ok, false)
    assert.ok((repairRes.error ?? '').includes('损坏') || (repairRes.error ?? '').includes('corrupted'))

    // 13e-2. Unpinned builtin-unpacked runtime omits zipSha256, keeps manifestSha256, and never false-matches org pin
    const unpinnedResources = join(work, 'p2-unpinned-resources')
    const unpinnedResRuntime = join(unpinnedResources, 'agent-runtime')
    const unpinnedDir = join(unpinnedResRuntime, '3.12.16-r3')
    writeUnpackedRuntimeDir(unpinnedDir, '3.12.16-r3', 'r3')
    const unpinnedCandidate = ar.findBuiltinUnpackedRuntime({
      searchDirs: [unpinnedResRuntime],
      platform: testPlatform,
      publicKeys: rotatedKeys,
    })
    assert.ok(unpinnedCandidate !== undefined)
    assert.equal(unpinnedCandidate.zipSha256, undefined, 'unpinned unpacked runtime must not fabricate zipSha256 from manifestSha256')
    assert.match(unpinnedCandidate.manifestSha256, /^[0-9a-f]{64}$/)
    assert.equal(ar.planRuntimeSync({
      platform: testPlatform,
      mode: 'bundled',
      enterpriseActive: true,
      policy: { python: 'bundled', packages: { [testPlatform]: { sha256: unpinnedCandidate.manifestSha256, url: 'http://intranet.local/r.zip' } } },
      builtinZipExists: false,
      builtinUnpackedExists: true,
      builtinUnpackedVersion: unpinnedCandidate.manifest.runtimeVersion,
      builtinUnpackedZipSha256: unpinnedCandidate.zipSha256,
      installed: undefined,
      installedCorrupted: false,
      localPython: { kind: 'none' },
      autoImportDisabled: false,
    }).action, 'download', 'org pin hash must never match manifestSha256 of an unpinned unpacked runtime')

    const unpinnedClientHome = join(work, 'p2-unpinned-home')
    const makeUnpinnedCtrl = () => ar.createAgentRuntimeController({
      appDir: join(work, 'p2-no-pin-app'),
      clientHome: () => unpinnedClientHome,
      resourcesPath: unpinnedResources,
      isPackaged: true,
      managedDir: () => join(work, 'p2-managed-none'),
      enterpriseActive: () => true,
      enterprisePythonMode: () => 'bundled',
      enterpriseRuntimePolicy: () => ({ python: 'bundled' }),
      personalPythonSource: () => 'auto',
      setPersonalPythonSource: () => {},
      autoImportDisabled: () => false,
      setAutoImportDisabled: () => {},
      chinese: () => true,
      publicKeys: rotatedKeys,
      log: () => {},
    })
    const unpinnedCtrl1 = makeUnpinnedCtrl()
    unpinnedCtrl1.startBackgroundMaintenance()
    await waitUntil(() => unpinnedCtrl1.getDiagnostics(true).integrity === 'ok' && unpinnedCtrl1.getDiagnostics(true).installedVersion === '3.12.16-r3', 'unpinned p2 activation')
    const unpinnedRecord = JSON.parse(readFileSync(join(unpinnedClientHome, 'runtimes', 'agent', 'installed.json'), 'utf8'))
    assert.equal(unpinnedRecord.zipSha256, undefined, 'installed.json must omit zipSha256 when unpinned')
    assert.equal(unpinnedRecord.manifestSha256, unpinnedCandidate.manifestSha256)
    const unpinnedCtrl2 = makeUnpinnedCtrl()
    unpinnedCtrl2.startBackgroundMaintenance()
    await waitUntil(() => unpinnedCtrl2.getDiagnostics(true).integrity === 'ok' && unpinnedCtrl2.getDiagnostics(true).python.kind === 'bundled', 'unpinned p2 restart check')

    // 13f. Personal remove() only unlinks current & clientHome state without deleting preinstalled directory
    writeUnpackedRuntimeDir(join(p2ResRuntime, '3.12.16-r2'), '3.12.16-r2', 'r2')
    p2EntActive = false
    const ctrlPersonal = makeP2Ctrl()
    const instRes = await ctrlPersonal.installBuiltin()
    assert.equal(instRes.ok, true)
    assert.equal(ctrlPersonal.getDiagnostics(true).python.kind, 'bundled')
    const remRes = await ctrlPersonal.remove()
    assert.equal(remRes.ok, true)
    assert.equal(existsSync(join(p2ClientHome, 'runtimes', 'agent')), false)
    assert.equal(existsSync(join(p2ResRuntime, '3.12.16-r2', 'LICENSES', 'CPython.txt')), true, 'remove() must never delete preinstalled app dir')
    console.log('✓ P2 preinstalled unpacked runtime zero-copy activation, verification, tamper handling, upgrade, remove(), and org pin verified')
  }

  // 14. prepare-agent-runtime unpackVerifiedWinRuntime import & verification contract
  {
    const winPackZip = join(work, 'win-preunpack.zip')
    await buildSignedZip(winPackZip, {
      runtimeVersion: '3.12.16-r7',
      platform: 'win-x64',
      symlinks: [],
    })
    const winUnpackOut = join(work, 'win-preunpack-out')
    const res = await unpackVerifiedWinRuntime(winPackZip, winUnpackOut, '3.12.16-r7', rotatedKeys)
    assert.equal(existsSync(join(res.versionDir, 'runtime.json')), true)
    assert.equal(existsSync(join(res.versionDir, 'node_modules', 'docx', 'index.js')), true)

    await assert.rejects(
      () => unpackVerifiedWinRuntime(winPackZip, winUnpackOut, '3.12.16-r8', rotatedKeys),
      /version mismatch/,
    )
    const unsignedWinZip = join(work, 'win-preunpack-unsigned.zip')
    await buildSignedZip(unsignedWinZip, {
      runtimeVersion: '3.12.16-r7',
      platform: 'win-x64',
      symlinks: [],
      signed: false,
    })
    await assert.rejects(
      () => unpackVerifiedWinRuntime(unsignedWinZip, winUnpackOut, '3.12.16-r7', rotatedKeys),
      /official signature/,
    )
    console.log('✓ prepare-agent-runtime unpackVerifiedWinRuntime verified')
  }

  console.log('✓ blind-review security and edge-case regressions verified')

  console.log('\ncheck-agent-runtime: PASS')
} finally {
  const makeWritable = (dir) => {
    if (!existsSync(dir)) return
    try { chmodSync(dir, 0o755) } catch {}
    for (const e of readdirSync(dir, { withFileTypes: true })) {
      const p = join(dir, e.name)
      if (e.isSymbolicLink()) continue
      if (e.isDirectory()) makeWritable(p)
      else try { chmodSync(p, 0o644) } catch {}
    }
  }
  makeWritable(work)
  rmSync(work, { recursive: true, force: true })
}
