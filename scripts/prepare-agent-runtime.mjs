#!/usr/bin/env node
/**
 * Download and hash-verify the pinned offline Agent runtime zip for the target
 * desktop build platform, placing it under `.agent-runtime/<platform>/`.
 *
 * For `win-x64`, extracts the verified runtime into `.agent-runtime/win-x64/<version>/`
 * so the NSIS installer lays it down directly without a first-launch unzip.
 * For `mac-arm64`, keeps the verified `.zip` intact so macOS app signing stays clean.
 *
 * When `pin.json` has no published sha256 for the platform yet (e.g. local dev
 * or before the first runtime release is cut), exits cleanly without failing
 * unless `--require` is passed.
 *
 * Usage:
 *   node scripts/prepare-agent-runtime.mjs --platform win-x64|mac-arm64 [--require]
 *
 * @module desktop/scripts/prepare-agent-runtime
 */

import { createHash } from 'node:crypto'
import { createReadStream, createWriteStream, existsSync } from 'node:fs'
import { copyFile, mkdir, readdir, rename, rm, writeFile } from 'node:fs/promises'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { isSignedDocument, verifyDocument } from '@dsh-desktop-pro/protocol'
import { AGENT_RUNTIME_PUBLIC_KEYS } from '../src/main/agent-runtime-keys.ts'
import {
  loadPinManifest,
  MAX_MANIFEST_JSON_BYTES,
  validateAgentRuntimeManifest,
} from '../src/main/agent-runtime.ts'
import { openZipArchive } from '../src/main/agent-runtime-zip.ts'

const APP_DIR = fileURLToPath(new URL('..', import.meta.url))
const PIN_PATH = join(APP_DIR, 'runtime-packs', 'agent', 'pin.json')
const OUT_ROOT = join(APP_DIR, '.agent-runtime')
const CACHE_ROOT = join(APP_DIR, '.agent-runtime-cache')

async function sha256(file) {
  const hash = createHash('sha256')
  for await (const chunk of createReadStream(file)) hash.update(chunk)
  return hash.digest('hex')
}

export async function unpackVerifiedWinRuntime(
  zipPath,
  outDir,
  expectedVersion,
  publicKeys = AGENT_RUNTIME_PUBLIC_KEYS,
) {
  const stagingDir = join(outDir, '.staging-' + String(process.pid))
  await rm(stagingDir, { recursive: true, force: true })
  const archive = await openZipArchive(zipPath)
  try {
    const manifestEntry = archive.entries.find(e => e.name === 'runtime.json')
    if (manifestEntry === undefined) throw new Error('runtime pack is missing runtime.json')

    const manifestBuf = await archive.readEntryBuffer(manifestEntry, MAX_MANIFEST_JSON_BYTES)
    const rawDoc = JSON.parse(manifestBuf.toString('utf8'))
    if (!isSignedDocument(rawDoc)) {
      throw new Error('Windows preinstalled runtime manifest must carry an official signature')
    }
    const verified = verifyDocument(rawDoc, publicKeys)
    if (!verified.ok) {
      throw new Error(`Windows preinstalled runtime signature verification failed: ${verified.path} ${verified.reason}`)
    }
    const checked = validateAgentRuntimeManifest(verified.value, 'win-x64')
    if (!checked.ok) {
      throw new Error(`Invalid win-x64 runtime manifest: ${checked.reason}`)
    }
    const manifest = checked.value
    if (manifest.runtimeVersion !== expectedVersion) {
      throw new Error(`Runtime version mismatch: expected ${expectedVersion}, got ${manifest.runtimeVersion}`)
    }

    const manifestMap = new Map(manifest.entries.map(e => [e.path, e]))
    const zipEntries = new Map()
    for (const zEntry of archive.entries) {
      if (zEntry.name === 'runtime.json' || zEntry.isDirectory) continue
      if (!manifestMap.has(zEntry.name)) {
        throw new Error(`Unexpected zip entry not listed in manifest: ${zEntry.name}`)
      }
      zipEntries.set(zEntry.name, zEntry)
    }
    for (const mEntry of manifest.entries) {
      if (!zipEntries.has(mEntry.path)) {
        throw new Error(`Zip is missing manifest entry: ${mEntry.path}`)
      }
      if (mEntry.kind === 'symlink') {
        throw new Error(`Symlinks are not allowed in win-x64 runtime pack: ${mEntry.path}`)
      }
    }

    await mkdir(stagingDir, { recursive: true })
    await writeFile(join(stagingDir, 'runtime.json'), manifestBuf, { mode: 0o644 })

    const tasks = []
    const parentDirs = new Set()
    for (const mEntry of manifest.entries) {
      const destPath = join(stagingDir, mEntry.path)
      const parent = dirname(destPath)
      if (parent !== stagingDir) parentDirs.add(parent)
      const zEntry = zipEntries.get(mEntry.path)
      tasks.push({ mEntry, zEntry, destPath })
    }

    const sortedDirs = [...parentDirs].sort((a, b) => a.length - b.length || a.localeCompare(b))
    for (const dir of sortedDirs) {
      await mkdir(dir, { recursive: true })
    }

    let nextIdx = 0
    let firstError
    const worker = async () => {
      while (firstError === undefined) {
        const idx = nextIdx++
        if (idx >= tasks.length) return
        const { mEntry, zEntry, destPath } = tasks[idx]
        try {
          const extracted = await archive.extractEntryToFile(zEntry, destPath, mEntry.size, 0o644)
          if (extracted.size !== mEntry.size || extracted.sha256 !== mEntry.sha256) {
            throw new Error(`Extracted file integrity mismatch for ${mEntry.path}`)
          }
        } catch (err) {
          if (firstError === undefined) firstError = err
          return
        }
      }
    }
    await Promise.all(Array.from({ length: Math.min(16, Math.max(1, tasks.length)) }, worker))
    if (firstError !== undefined) throw firstError

    const versionDir = join(outDir, manifest.runtimeVersion)
    await rm(versionDir, { recursive: true, force: true })
    await rename(stagingDir, versionDir)
    return { versionDir, fileCount: tasks.length }
  } finally {
    await archive.close().catch(() => undefined)
    await rm(stagingDir, { recursive: true, force: true }).catch(() => undefined)
  }
}

async function main() {
  const args = process.argv.slice(2)
  const platIdx = args.indexOf('--platform')
  const platform = platIdx !== -1 ? args[platIdx + 1] : undefined
  const required = args.includes('--require')

  if (platform !== 'win-x64' && platform !== 'mac-arm64') {
    console.error('Usage: node scripts/prepare-agent-runtime.mjs --platform win-x64|mac-arm64 [--require]')
    process.exit(1)
  }

  const pin = loadPinManifest(PIN_PATH)
  if (pin === undefined) {
    console.error(`Invalid or missing ${PIN_PATH}`)
    process.exit(1)
  }

  const outDir = join(OUT_ROOT, platform)
  await mkdir(outDir, { recursive: true })
  for (const existing of await readdir(outDir)) {
    if (existing.endsWith('.zip') || existing.startsWith('.staging-') || /^\d+\.\d+\.\d+-r\d+$/.test(existing)) {
      await rm(join(outDir, existing), { recursive: true, force: true })
    }
  }

  const pkg = pin.packages[platform]
  if (pkg === undefined || pkg.sha256 === '' || !/^[0-9a-f]{64}$/i.test(pkg.sha256)) {
    const msg = `[prepare-agent-runtime] ${platform}: no published zip SHA-256 pinned in runtime-packs/agent/pin.json; building without bundled Python runtime`
    if (required) {
      console.error(msg)
      process.exit(1)
    }
    console.log(msg)
    process.exit(0)
  }

  const expectedSha = pkg.sha256.toLowerCase()
  await mkdir(CACHE_ROOT, { recursive: true })
  const cachedZip = join(CACHE_ROOT, `${expectedSha}-${pkg.fileName}`)

  if (!(existsSync(cachedZip) && (await sha256(cachedZip)) === expectedSha)) {
    const repo = process.env.GH_REPO || process.env.GITHUB_REPOSITORY || 'bruc3van/dsh-desktop-pro'
    const url = process.env.DSH_AGENT_RUNTIME_BASE_URL
      ? `${process.env.DSH_AGENT_RUNTIME_BASE_URL.replace(/\/+$/, '')}/${pkg.fileName}`
      : `https://github.com/${repo}/releases/download/${encodeURIComponent(pin.releaseTag)}/${encodeURIComponent(pkg.fileName)}`

    console.log(`[prepare-agent-runtime] downloading ${url}`)
    const res = await fetch(url, { redirect: 'follow' })
    if (!res.ok || res.body === null) {
      throw new Error(`Failed to download ${url}: HTTP ${String(res.status)}`)
    }

    const tmpZip = resolve(cachedZip + '.' + String(process.pid) + '.tmp')
    const out = createWriteStream(tmpZip)
    const hash = createHash('sha256')
    try {
      for await (const chunk of res.body) {
        const buf = Buffer.from(chunk)
        hash.update(buf)
        if (!out.write(buf)) await new Promise(r => out.once('drain', r))
      }
      await new Promise((r, rej) => { out.once('error', rej); out.end(r) })
      const actualSha = hash.digest('hex')
      if (actualSha !== expectedSha) {
        throw new Error(`Downloaded ${pkg.fileName} SHA-256 mismatch: expected ${expectedSha}, got ${actualSha}`)
      }
      await copyFile(tmpZip, cachedZip)
    } finally {
      await rm(tmpZip, { force: true }).catch(() => undefined)
    }
  }

  if (platform === 'win-x64') {
    const { versionDir, fileCount } = await unpackVerifiedWinRuntime(cachedZip, outDir, pin.runtimeVersion)
    console.log(`✓ Unpacked verified Agent runtime pack for win-x64 (${String(fileCount)} files): ${versionDir}`)
    return
  }

  const destZip = join(outDir, pkg.fileName)
  await copyFile(cachedZip, destZip)
  console.log(`✓ Prepared Agent runtime pack for ${platform}: ${destZip}`)
}

if (process.argv[1] !== undefined && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  await main()
}
