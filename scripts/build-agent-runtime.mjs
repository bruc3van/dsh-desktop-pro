#!/usr/bin/env node
/**
 * Build and smoke-test an offline Agent runtime zip for Windows x64 or macOS arm64.
 *
 * Usage:
 *   node scripts/build-agent-runtime.mjs --platform win-x64|mac-arm64 --out <dir> [--pin runtime-packs/agent/pin.json] [--sign-key <pem|env:VAR>] [--skip-smoke]
 *
 * @module desktop/scripts/build-agent-runtime
 */

import { createHash } from 'node:crypto'
import { execFileSync, spawnSync } from 'node:child_process'
import { createReadStream, createWriteStream, existsSync, lstatSync, readFileSync, writeFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { chmod, copyFile, cp, lstat, mkdir, open, readdir, readFile, readlink, realpath, rm, symlink, writeFile } from 'node:fs/promises'
import { basename, dirname, join, relative, resolve, sep } from 'node:path'
import { fileURLToPath } from 'node:url'
import { signDocument } from '@dsh-desktop-pro/protocol'
import {
  AGENT_RUNTIME_MANIFEST_SCHEMA,
  AGENT_RUNTIME_MANIFEST_VERSION,
  loadPinManifest,
  validateManifestEntryPath,
  validateSymlinkTarget,
} from '../src/main/agent-runtime.ts'
import { createZipArchive, openZipArchive } from '../src/main/agent-runtime-zip.ts'
import { pruneBeforeLicenseCollection, pruneRuntimeStage } from './lib/prune-agent-runtime.mjs'

const APP_DIR = fileURLToPath(new URL('..', import.meta.url))
const PACK_DIR = join(APP_DIR, 'runtime-packs', 'agent')
const CACHE_DIR = join(APP_DIR, '.agent-runtime-cache')

function parseFlag(args, flag) {
  const idx = args.indexOf(flag)
  if (idx === -1) return undefined
  const val = args[idx + 1]
  if (val === undefined || val.startsWith('--')) {
    console.error(`Missing value for ${flag}`)
    process.exit(1)
  }
  return val
}

const args = process.argv.slice(2)
const platform = parseFlag(args, '--platform')
const outDirArg = parseFlag(args, '--out')
const pinPath = resolve(parseFlag(args, '--pin') ?? join(PACK_DIR, 'pin.json'))
const signKeySpec = parseFlag(args, '--sign-key')
const skipSmoke = args.includes('--skip-smoke')

if ((platform !== 'win-x64' && platform !== 'mac-arm64') || outDirArg === undefined) {
  console.error('Usage: node scripts/build-agent-runtime.mjs --platform win-x64|mac-arm64 --out <dir> [--pin <pin.json>] [--sign-key <pem|env:VAR>] [--skip-smoke]')
  process.exit(1)
}

const outDir = resolve(outDirArg)
const pin = loadPinManifest(pinPath)
if (pin === undefined) {
  console.error(`Invalid or missing pin.json at ${pinPath}`)
  process.exit(1)
}
const platPin = pin.packages[platform]
if (platPin === undefined) {
  console.error(`pin.json has no entry for ${platform}`)
  process.exit(1)
}

async function sha256File(filePath) {
  const hash = createHash('sha256')
  for await (const chunk of createReadStream(filePath)) hash.update(chunk)
  return hash.digest('hex')
}

async function downloadVerified(url, expectedSha, fileName) {
  await mkdir(CACHE_DIR, { recursive: true })
  const cached = join(CACHE_DIR, `${expectedSha.toLowerCase()}-${fileName}`)
  if (existsSync(cached) && (await sha256File(cached)) === expectedSha.toLowerCase()) {
    console.log(`✓ Reusing verified interpreter archive: ${fileName}`)
    return cached
  }
  console.log(`Downloading ${url}`)
  const res = await fetch(url, { redirect: 'follow' })
  if (!res.ok || res.body === null) {
    throw new Error(`HTTP ${String(res.status)} fetching ${url}`)
  }
  const tmp = cached + '.' + String(process.pid) + '.tmp'
  const out = createWriteStream(tmp)
  const hash = createHash('sha256')
  try {
    for await (const chunk of res.body) {
      const buf = Buffer.from(chunk)
      hash.update(buf)
      if (!out.write(buf)) await new Promise(r => out.once('drain', r))
    }
    await new Promise((r, rej) => { out.once('error', rej); out.end(r) })
    const actual = hash.digest('hex')
    if (actual !== expectedSha.toLowerCase()) {
      throw new Error(`Interpreter SHA-256 mismatch: expected ${expectedSha}, got ${actual}`)
    }
    await copyFile(tmp, cached)
    return cached
  } finally {
    await rm(tmp, { force: true }).catch(() => undefined)
  }
}

function runChecked(cmd, cmdArgs, opts = {}) {
  const res = spawnSync(cmd, cmdArgs, { stdio: 'inherit', ...opts })
  if (res.status !== 0) {
    const errDetail = res.error !== undefined ? `: ${res.error.message}` : ''
    throw new Error(`Command failed (${String(res.status)}${errDetail}): ${cmd} ${cmdArgs.join(' ')}`)
  }
}

async function prepareInterpreter(stageDir) {
  const interp = platPin.pythonInterpreter
  const archiveName = basename(new URL(interp.url).pathname)
  const archivePath = await downloadVerified(interp.url, interp.sha256, archiveName)
  const pyDir = join(stageDir, 'python')
  await mkdir(pyDir, { recursive: true })

  if (platform === 'win-x64') {
    if (interp.url.toLowerCase().endsWith('.nupkg')) {
      const zip = await openZipArchive(archivePath)
      try {
        for (const entry of zip.entries) {
          if (entry.isDirectory || !entry.name.startsWith('tools/')) continue
          const rel = entry.name.slice('tools/'.length)
          if (rel === '') continue
          const dest = join(pyDir, rel)
          await mkdir(dirname(dest), { recursive: true })
          await zip.extractEntryToFile(entry, dest, 512 * 1024 * 1024)
        }
      } finally {
        await zip.close()
      }
    } else {
      // python-build-standalone install_only tarball extracts into `python/`
      const extractTmp = join(stageDir, '.interp-tmp')
      await mkdir(extractTmp, { recursive: true })
      const tarBin = process.platform === 'win32'
        ? join(process.env.SystemRoot ?? 'C:\\Windows', 'System32', 'tar.exe')
        : 'tar'
      runChecked(tarBin, ['-xzf', archivePath, '-C', extractTmp])
      const extractedPy = join(extractTmp, 'python')
      if (!existsSync(extractedPy)) throw new Error('python-build-standalone archive missing python/ root')
      await rm(pyDir, { recursive: true, force: true })
      await cp(extractedPy, pyDir, { recursive: true, verbatimSymlinks: true })
      await rm(extractTmp, { recursive: true, force: true })
    }
    const pyExe = join(pyDir, 'python.exe')
    const py3Exe = join(pyDir, 'python3.exe')
    if (!existsSync(pyExe)) throw new Error('Windows Python archive missing python.exe')
    if (!existsSync(py3Exe)) await copyFile(pyExe, py3Exe)
    return {
      pythonExe: pyExe,
      sitePackages: join(pyDir, 'Lib', 'site-packages'),
      abi: 'cp312-win_amd64',
    }
  }

  // macOS arm64: python-build-standalone install_only tarball extracts into `python/`
  const extractTmp = join(stageDir, '.interp-tmp')
  await mkdir(extractTmp, { recursive: true })
  runChecked('tar', ['-xzf', archivePath, '-C', extractTmp])
  const extractedPy = join(extractTmp, 'python')
  if (!existsSync(extractedPy)) throw new Error('python-build-standalone archive missing python/ root')
  await rm(pyDir, { recursive: true, force: true })
  await cp(extractedPy, pyDir, { recursive: true, verbatimSymlinks: true })
  await rm(extractTmp, { recursive: true, force: true })

  const py3Bin = join(pyDir, 'bin', 'python3')
  const pyBin = join(pyDir, 'bin', 'python')
  if (!existsSync(py3Bin)) throw new Error('python-build-standalone missing python/bin/python3')
  if (!existsSync(pyBin)) await symlink('python3', pyBin)
  return {
    pythonExe: py3Bin,
    sitePackages: join(pyDir, 'lib', 'python3.12', 'site-packages'),
    abi: 'cp312-macosx_arm64',
  }
}

async function installPythonPackages(pythonExe, sitePackages) {
  await mkdir(sitePackages, { recursive: true })
  const reqLock = join(PACK_DIR, 'requirements.lock')
  // Prefer `python -m pip` when included (python-build-standalone), fall back to `uv pip install`
  // for Windows NuGet Python which intentionally omits pip.
  const hasPip = spawnSync(pythonExe, ['-m', 'pip', '--version'], { stdio: 'ignore' }).status === 0
  if (hasPip) {
    runChecked(pythonExe, [
      '-m', 'pip', 'install',
      '--no-input',
      '--disable-pip-version-check',
      '--target', sitePackages,
      '--require-hashes',
      '--only-binary=:all:',
      '-r', reqLock,
    ])
  } else {
    runChecked('uv', [
      'pip', 'install',
      '--python', pythonExe,
      '--target', sitePackages,
      '--require-hashes',
      '--only-binary=:all:',
      '-r', reqLock,
    ])
  }
}

async function copyTreeDereferenced(src, dst, isTopLevel = false) {
  await mkdir(dst, { recursive: true })
  const entries = await readdir(src, { withFileTypes: true })
  for (const entry of entries) {
    if (entry.name === '.bin') continue
    if (isTopLevel && (entry.name === '.pnpm' || entry.name === '.modules.yaml' || entry.name === '.pnpm-workspace-state-v1.json')) continue
    const from = join(src, entry.name)
    const to = join(dst, entry.name)
    const stat = await lstat(from)
    if (stat.isSymbolicLink()) {
      const real = await realpath(from)
      const realStat = await lstat(real)
      if (realStat.isDirectory()) {
        await copyTreeDereferenced(real, to)
      } else if (realStat.isFile()) {
        await copyFile(real, to)
        if ((realStat.mode & 0o111) !== 0) await chmod(to, 0o755)
      }
      continue
    }
    if (stat.isDirectory()) {
      await copyTreeDereferenced(from, to)
    } else if (stat.isFile()) {
      await copyFile(from, to)
      if ((stat.mode & 0o111) !== 0) await chmod(to, 0o755)
    }
  }
}

async function installNodePackages(stageDir, workDir) {
  const nodeWork = join(workDir, 'node-install')
  await mkdir(nodeWork, { recursive: true })
  await copyFile(join(PACK_DIR, 'package.json'), join(nodeWork, 'package.json'))
  await copyFile(join(PACK_DIR, 'pnpm-workspace.yaml'), join(nodeWork, 'pnpm-workspace.yaml'))
  if (existsSync(join(PACK_DIR, '.npmrc'))) {
    await copyFile(join(PACK_DIR, '.npmrc'), join(nodeWork, '.npmrc'))
  }
  await copyFile(join(PACK_DIR, 'pnpm-lock.yaml'), join(nodeWork, 'pnpm-lock.yaml'))
  runChecked('pnpm', [
    'install',
    '--frozen-lockfile',
    '--ignore-scripts',
    '--prod',
  ], { cwd: nodeWork, shell: process.platform === 'win32' })
  const srcModules = join(nodeWork, 'node_modules')
  const dstModules = join(stageDir, 'node_modules')
  await copyTreeDereferenced(srcModules, dstModules, true)
}

async function collectLicensesAndMetadata(stageDir, sitePackages) {
  const licensesDir = join(stageDir, 'LICENSES')
  await mkdir(licensesDir, { recursive: true })

  // CPython license (NuGet/Windows puts LICENSE.txt at python/ or python/Lib/, macOS puts it at python/lib/python3.12/)
  const pyLicenseCandidates = [
    join(stageDir, 'python', 'LICENSE.txt'),
    join(stageDir, 'python', 'LICENSE'),
    join(stageDir, 'python', 'Lib', 'LICENSE.txt'),
    join(stageDir, 'python', 'Lib', 'LICENSE'),
    join(stageDir, 'python', 'lib', 'python3.12', 'LICENSE.txt'),
    join(stageDir, 'python', 'lib', 'python3.12', 'LICENSE'),
  ]
  const pyLic = pyLicenseCandidates.find(p => existsSync(p))
  if (pyLic === undefined) throw new Error('CPython LICENSE file not found in interpreter tree')
  await copyFile(pyLic, join(licensesDir, 'CPython-LICENSE.txt'))

  const pythonPackages = {}
  const missingPythonLicenses = []
  for (const entry of await readdir(sitePackages, { withFileTypes: true })) {
    if (!entry.isDirectory() || !entry.name.endsWith('.dist-info')) continue
    const infoDir = join(sitePackages, entry.name)
    const metaPath = join(infoDir, 'METADATA')
    let pkgName = entry.name.replace(/\.dist-info$/, '')
    let pkgVer = 'unknown'
    if (existsSync(metaPath)) {
      const metaText = await readFile(metaPath, 'utf8')
      pkgName = /^Name:\s*(.+)$/m.exec(metaText)?.[1]?.trim() ?? pkgName
      pkgVer = /^Version:\s*(.+)$/m.exec(metaText)?.[1]?.trim() ?? pkgVer
    }
    pythonPackages[pkgName] = pkgVer

    const licFiles = []
    const walkInfo = async (dir, insideLicenses = false) => {
      for (const f of await readdir(dir, { withFileTypes: true })) {
        const full = join(dir, f.name)
        if (f.isDirectory()) {
          if (insideLicenses || f.name.toLowerCase() === 'licenses') {
            await walkInfo(full, true)
          }
        } else if (f.isFile() && (insideLicenses || /^(LICENSE|LICENCE|COPYING|NOTICE)/i.test(f.name))) {
          licFiles.push(full)
        }
      }
    }
    await walkInfo(infoDir)
    if (licFiles.length === 0) {
      missingPythonLicenses.push(pkgName)
      continue
    }
    const pkgLicDir = join(licensesDir, 'python', pkgName)
    for (const file of licFiles) {
      const dest = join(pkgLicDir, relative(infoDir, file))
      await mkdir(dirname(dest), { recursive: true })
      await copyFile(file, dest)
    }
  }
  if (missingPythonLicenses.length > 0) {
    throw new Error(`Python packages missing LICENSE files in dist-info: ${missingPythonLicenses.join(', ')}`)
  }

  const nodePackages = {}
  const missingNodeLicenses = []
  const seenNodePkgVersions = new Set()
  const nodeModules = join(stageDir, 'node_modules')
  const collectNodePkg = async (pkgDir, pkgName) => {
    const pkgJsonPath = join(pkgDir, 'package.json')
    if (existsSync(pkgJsonPath)) {
      const pkgJson = JSON.parse(await readFile(pkgJsonPath, 'utf8'))
      const name = pkgJson.name ?? pkgName
      const version = pkgJson.version ?? 'unknown'
      const key = `${name}@${version}`
      if (!seenNodePkgVersions.has(key)) {
        seenNodePkgVersions.add(key)
        if (nodePackages[name] === undefined) {
          nodePackages[name] = version
        } else if (nodePackages[name] !== version) {
          nodePackages[key] = version
        }
        const licFiles = (await readdir(pkgDir, { withFileTypes: true }))
          .filter(e => e.isFile() && /^(LICENSE|LICENCE|COPYING|NOTICE)/i.test(e.name))
          .map(e => join(pkgDir, e.name))
        if (licFiles.length === 0 && typeof pkgJson.license !== 'string') {
          missingNodeLicenses.push(key)
        } else {
          const dstDir = join(licensesDir, 'node', `${name.replace(/\//g, '__')}@${version}`)
          await mkdir(dstDir, { recursive: true })
          if (licFiles.length > 0) {
            for (const file of licFiles) await copyFile(file, join(dstDir, basename(file)))
          } else {
            await writeFile(join(dstDir, 'LICENSE-META.txt'), `${key}\nSPDX: ${String(pkgJson.license)}\n`)
          }
        }
      }
    }
    const nestedNodeModules = join(pkgDir, 'node_modules')
    if (existsSync(nestedNodeModules)) {
      await walkNodeModulesDir(nestedNodeModules)
    }
  }

  const walkNodeModulesDir = async (dir) => {
    for (const entry of await readdir(dir, { withFileTypes: true })) {
      if (!entry.isDirectory() || entry.name.startsWith('.')) continue
      if (entry.name.startsWith('@')) {
        const scopeDir = join(dir, entry.name)
        for (const sub of await readdir(scopeDir, { withFileTypes: true })) {
          if (sub.isDirectory()) await collectNodePkg(join(scopeDir, sub.name), `${entry.name}/${sub.name}`)
        }
      } else {
        await collectNodePkg(join(dir, entry.name), entry.name)
      }
    }
  }

  await walkNodeModulesDir(nodeModules)
  if (missingNodeLicenses.length > 0) {
    throw new Error(`Node packages missing LICENSE metadata: ${missingNodeLicenses.join(', ')}`)
  }

  return { pythonPackages, nodePackages }
}

async function buildManifestAndZip(stageDir, abi, pythonPackages, nodePackages, zipOutPath) {
  const entries = []
  const zipWriteEntries = []
  const seenLower = new Set()

  const walk = async (dir) => {
    const items = (await readdir(dir, { withFileTypes: true })).sort((a, b) => a.name.localeCompare(b.name))
    for (const item of items) {
      const full = join(dir, item.name)
      const rel = relative(stageDir, full).split(sep).join('/')
      if (rel === 'runtime.json') continue
      const stat = lstatSync(full)
      if (stat.isDirectory() && !stat.isSymbolicLink()) {
        await walk(full)
        continue
      }
      const pathErr = validateManifestEntryPath(rel, seenLower)
      if (pathErr !== undefined) throw new Error(pathErr)
      if (stat.isSymbolicLink()) {
        const target = await readlink(full)
        const linkErr = validateSymlinkTarget(rel, target, platform)
        if (linkErr !== undefined) throw new Error(linkErr)
        const targetBuf = Buffer.from(target, 'utf8')
        const sha = createHash('sha256').update(targetBuf).digest('hex')
        entries.push({ path: rel, kind: 'symlink', size: targetBuf.length, sha256: sha, target })
        zipWriteEntries.push({ name: rel, kind: 'symlink', target })
      } else if (stat.isFile()) {
        const executable = platform !== 'win-x64' && (stat.mode & 0o111) !== 0
        const sha = await sha256File(full)
        entries.push({ path: rel, kind: 'file', executable, size: stat.size, sha256: sha })
        zipWriteEntries.push({ name: rel, kind: 'file', sourcePath: full, executable })
      }
    }
  }
  await walk(stageDir)

  const manifest = {
    schema: AGENT_RUNTIME_MANIFEST_SCHEMA,
    version: AGENT_RUNTIME_MANIFEST_VERSION,
    runtimeVersion: pin.runtimeVersion,
    platform,
    pythonVersion: platPin.pythonInterpreter.version,
    abi,
    builtAt: new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'),
    pythonPackages,
    nodePackages,
    entries,
  }

  let manifestDoc = manifest
  if (signKeySpec !== undefined) {
    const pem = signKeySpec.startsWith('env:') ? process.env[signKeySpec.slice(4)] : readFileSync(resolve(signKeySpec), 'utf8')
    if (pem === undefined || pem.trim() === '') throw new Error('Signing private key is empty')
    manifestDoc = signDocument(manifest, pem)
  }

  const manifestBuf = Buffer.from(JSON.stringify(manifestDoc, null, 2) + '\n', 'utf8')
  await createZipArchive(
    [{ name: 'runtime.json', kind: 'file', data: manifestBuf, executable: false }, ...zipWriteEntries],
    zipOutPath,
  )
  return manifest
}

function buildCycloneDxSbom(manifest) {
  const components = [
    {
      type: 'application',
      name: 'cpython',
      version: manifest.pythonVersion,
      purl: `pkg:generic/cpython@${manifest.pythonVersion}`,
    },
    ...Object.entries(manifest.pythonPackages).map(([name, version]) => ({
      type: 'library',
      name,
      version,
      purl: `pkg:pypi/${name.toLowerCase()}@${version}`,
    })),
    ...Object.entries(manifest.nodePackages).map(([name, version]) => ({
      type: 'library',
      name,
      version,
      purl: `pkg:npm/${name.startsWith('@') ? encodeURIComponent(name) : name}@${version}`,
    })),
  ]
  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    version: 1,
    metadata: {
      timestamp: manifest.builtAt,
      component: {
        type: 'container',
        name: `dsh-agent-runtime-${manifest.platform}`,
        version: manifest.runtimeVersion,
      },
    },
    components,
  }
}

async function isMachOFile(file) {
  const stat = lstatSync(file)
  if (!stat.isFile() || stat.size < 28) return false
  const fh = await open(file, 'r')
  try {
    const header = Buffer.alloc(8)
    const { bytesRead } = await fh.read(header, 0, 8, 0)
    if (bytesRead < 8) return false
    const magic = header.readUInt32BE(0)
    if (magic === 0xfeedface || magic === 0xcefaedfe || magic === 0xfeedfacf || magic === 0xcffaedfe) {
      return true
    }
    if (magic === 0xcafebabe) {
      const nfat = header.readUInt32BE(4)
      return nfat >= 1 && nfat <= 20
    }
    if (magic === 0xbebafeca) {
      const nfat = header.readUInt32LE(4)
      return nfat >= 1 && nfat <= 20
    }
    return false
  } finally {
    await fh.close()
  }
}

async function runSmokeChecks(stageDir) {
  console.log('[smoke] Running CI smoke checks with isolated system-only PATH...')
  const smokeTmp = join(dirname(stageDir), 'smoke-out')
  await mkdir(smokeTmp, { recursive: true })
  const systemPath = platform === 'win-x64'
    ? [join(process.env.SystemRoot ?? 'C:\\Windows', 'System32'), process.env.SystemRoot ?? 'C:\\Windows'].join(';')
    : '/usr/bin:/bin'
  const pythonBin = platform === 'win-x64'
    ? join(stageDir, 'python', 'python.exe')
    : join(stageDir, 'python', 'bin', 'python3')
  const pyEnv = {
    PATH: systemPath,
    ...(platform === 'win-x64' && {
      SystemRoot: process.env.SystemRoot ?? 'C:\\Windows',
      TEMP: smokeTmp,
      TMP: smokeTmp,
    }),
    PYTHONNOUSERSITE: '1',
    PYTHONDONTWRITEBYTECODE: '1',
    PYTHONUTF8: '1',
    MPLBACKEND: 'Agg',
    PIP_NO_INDEX: '1',
    PIP_DISABLE_PIP_VERSION_CHECK: '1',
  }

  const listFiles = async (dir) => {
    const out = []
    for (const e of await readdir(dir, { withFileTypes: true })) {
      const p = join(dir, e.name)
      if (e.isDirectory() && !e.isSymbolicLink()) out.push(...await listFiles(p))
      else out.push(p)
    }
    return out
  }
  const filesBefore = new Set(await listFiles(stageDir))

  // 1. Import all 12 Python packages + pandas/openpyxl/docx/matplotlib functional checks
  const pyScript = `
import os, pathlib
for mod in ['defusedxml','lxml','docx','openpyxl','pptx','pypdf','pdfplumber','reportlab','PIL','pandas','numpy','matplotlib']:
    __import__(mod)
import pandas as pd
import docx
import matplotlib.pyplot as plt
out = pathlib.Path(os.environ['SMOKE_OUT'])
df = pd.DataFrame({'a': [1, 2], 'b': ['x', 'y']})
df.to_excel(out / 'test.xlsx', index=False)
df2 = pd.read_excel(out / 'test.xlsx')
assert len(df2) == 2
d = docx.Document()
d.add_paragraph('hello')
d.save(out / 'test.docx')
plt.figure()
plt.plot([1, 2], [3, 4])
plt.savefig(out / 'test.png')
assert (out / 'test.png').exists()
print('PY_SMOKE_OK')
`
  const pyRes = spawnSync(pythonBin, ['-c', pyScript], {
    env: { ...pyEnv, SMOKE_OUT: smokeTmp },
    encoding: 'utf8',
  })
  if (pyRes.status !== 0 || !pyRes.stdout.includes('PY_SMOKE_OK')) {
    throw new Error(`Python smoke failed:\n${pyRes.stdout}\n${pyRes.stderr}`)
  }

  // 2. Node libraries via Electron's native binary (`ELECTRON_RUN_AS_NODE=1`, never .bin/electron wrapper) + sharp SVG -> PNG + pptxgenjs
  const req = createRequire(import.meta.url)
  let electronBin
  try {
    const resolved = req('electron')
    if (typeof resolved === 'string' && existsSync(resolved)) electronBin = resolved
  } catch {
    electronBin = undefined
  }
  if (electronBin === undefined) {
    throw new Error('Electron binary not found; cannot verify ELECTRON_RUN_AS_NODE Node office library compatibility')
  }
  const nodeScript = `
const fs = require('node:fs');
const path = require('node:path');
async function main() {
  for (const mod of ['docx','pptxgenjs','react','react-dom','react-icons','sharp','pdf-lib']) {
    require(mod);
  }
  const sharp = require('sharp');
  const svg = Buffer.from('<svg xmlns="http://www.w3.org/2000/svg" width="64" height="64"><circle cx="32" cy="32" r="24" fill="#111"/></svg>');
  const outPng = path.join(process.env.SMOKE_OUT, 'sharp.png');
  await sharp(svg).png().toFile(outPng);
  if (!fs.existsSync(outPng) || fs.statSync(outPng).size === 0) throw new Error('sharp png empty');
  const PptxGenJS = require('pptxgenjs');
  const pptx = new PptxGenJS();
  const slide = pptx.addSlide();
  slide.addImage({ path: outPng, x: 0.5, y: 0.5, w: 1, h: 1 });
  const pptxBuf = await pptx.write({ outputType: 'nodebuffer' });
  if (!Buffer.isBuffer(pptxBuf) || pptxBuf.length === 0) throw new Error('pptxgenjs buffer empty');
  const { PDFDocument } = require('pdf-lib');
  const pdfDoc = await PDFDocument.create();
  pdfDoc.addPage();
  const pdfBytes = await pdfDoc.save();
  if (!pdfBytes || pdfBytes.length === 0) throw new Error('pdf-lib document empty');
  console.log('NODE_SMOKE_OK');
}
main().catch(err => { console.error(err); process.exit(1); });
`
  const nodeRes = spawnSync(electronBin, ['-e', nodeScript], {
    env: {
      ...pyEnv,
      NODE_PATH: join(stageDir, 'node_modules'),
      SMOKE_OUT: smokeTmp,
      ELECTRON_RUN_AS_NODE: '1',
    },
    encoding: 'utf8',
  })
  if (nodeRes.status !== 0 || !nodeRes.stdout.includes('NODE_SMOKE_OK')) {
    throw new Error(`Node/Electron smoke failed:\n${nodeRes.stdout}\n${nodeRes.stderr}`)
  }

  // 3. Verify PYTHONDONTWRITEBYTECODE=1 left zero extra files inside stageDir
  const files = await listFiles(stageDir)
  const extraFiles = files.filter(f => !filesBefore.has(f))
  if (extraFiles.length > 0) {
    throw new Error(`Smoke run wrote unexpected files into runtime stageDir: ${extraFiles.slice(0, 10).join(', ')}`)
  }
  if (platform === 'win-x64') {
    let maxRel = 0
    for (const f of files) {
      const len = relative(stageDir, f).length
      if (len > maxRel) maxRel = len
    }
    // Prefix budget: C:\Users\<user>\AppData\Local\Programs\DSH Desktop Pro\resources\agent-runtime\<version>\ (~104 chars)
    if (104 + maxRel >= 240) {
      throw new Error(`Windows longest runtime path (${String(maxRel)} + 104) exceeds 240-char MAX_PATH margin`)
    }
    if (platPin.pythonInterpreter.url.toLowerCase().endsWith('.nupkg')) {
      const sigRaw = execFileSync('powershell.exe', [
        '-NoLogo', '-NoProfile', '-NonInteractive', '-Command',
        `$s = Get-AuthenticodeSignature -FilePath '${pythonBin.replace(/'/g, "''")}'; [pscustomobject]@{ Status = [string]$s.Status; Subject = [string]$s.SignerCertificate.Subject } | ConvertTo-Json -Compress`,
      ], { encoding: 'utf8' }).trim()
      const sigInfo = JSON.parse(sigRaw)
      if (sigInfo.Status !== 'Valid') {
        throw new Error(`Windows python.exe Authenticode signature invalid: ${String(sigInfo.Status)}`)
      }
      if (!/Python Software Foundation/i.test(String(sigInfo.Subject ?? ''))) {
        throw new Error(`Windows python.exe Authenticode signer unexpected: ${String(sigInfo.Subject)}`)
      }
    } else {
      console.log('[smoke] Skipping PSF Authenticode check for Windows python-build-standalone interpreter (per design Section 2.1)')
    }
  } else {
    const xattrRes = spawnSync('xattr', ['-rl', stageDir], { encoding: 'utf8', maxBuffer: 16 * 1024 * 1024 })
    if (xattrRes.status !== 0) {
      throw new Error(`xattr check failed: ${xattrRes.stderr ?? ''}`)
    }
    if ((xattrRes.stdout ?? '').includes('com.apple.quarantine')) {
      throw new Error('Quarantine attribute found in staged macOS runtime tree')
    }
    for (const file of files) {
      if (await isMachOFile(file)) {
        runChecked('codesign', ['--verify', '--strict', '--arch', 'arm64', file])
      }
    }
  }
  console.log('✓ CI smoke checks passed')
}

await mkdir(outDir, { recursive: true })
const workDir = join(outDir, `.work-${platform}-${String(process.pid)}`)
const stageDir = join(workDir, 'stage')
await rm(workDir, { recursive: true, force: true })
await mkdir(stageDir, { recursive: true })

try {
  const { pythonExe, sitePackages, abi } = await prepareInterpreter(stageDir)
  await installPythonPackages(pythonExe, sitePackages)
  await installNodePackages(stageDir, workDir)
  await pruneBeforeLicenseCollection(stageDir, { platform, sitePackages })
  const { pythonPackages, nodePackages } = await collectLicensesAndMetadata(stageDir, sitePackages)
  const pruneStats = await pruneRuntimeStage(stageDir, { platform })
  console.log(
    `✓ Pruned ${String(pruneStats.removedFiles)} redundant files (${(pruneStats.removedBytes / 1048576).toFixed(1)} MB); `
    + `remaining ${String(pruneStats.remainingFiles)} files (${(pruneStats.remainingBytes / 1048576).toFixed(1)} MB)`,
  )
  if (!skipSmoke) await runSmokeChecks(stageDir)

  const zipPath = join(outDir, platPin.fileName)
  const manifest = await buildManifestAndZip(stageDir, abi, pythonPackages, nodePackages, zipPath)
  const zipSha = await sha256File(zipPath)
  writeFileSync(zipPath + '.sha256', `${zipSha}  ${platPin.fileName}\n`)
  writeFileSync(
    join(outDir, platPin.fileName.replace(/\.zip$/, '.sbom.cdx.json')),
    JSON.stringify(buildCycloneDxSbom(manifest), null, 2) + '\n',
  )
  console.log(`✓ Built ${zipPath} (${zipSha})`)
} finally {
  await rm(workDir, { recursive: true, force: true }).catch(() => undefined)
}
