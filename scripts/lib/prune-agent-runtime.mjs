import { existsSync } from 'node:fs'
import { lstat, readdir, rm } from 'node:fs/promises'
import { join } from 'node:path'

async function countTree(dir) {
  let files = 0
  let bytes = 0
  if (!existsSync(dir)) return { files, bytes }
  const walk = async (cur) => {
    for (const entry of await readdir(cur, { withFileTypes: true })) {
      const full = join(cur, entry.name)
      const st = await lstat(full)
      if (st.isDirectory() && !st.isSymbolicLink()) {
        await walk(full)
      } else {
        files += 1
        bytes += st.size
      }
    }
  }
  await walk(dir)
  return { files, bytes }
}

async function removeDirCounting(dir) {
  if (!existsSync(dir)) return { files: 0, bytes: 0 }
  const stats = await countTree(dir)
  await rm(dir, { recursive: true, force: true })
  return stats
}

export async function pruneBeforeLicenseCollection(stageDir, options) {
  const { platform, sitePackages } = options
  void platform

  if (existsSync(sitePackages)) {
    for (const entry of await readdir(sitePackages, { withFileTypes: true })) {
      if (entry.name === 'pip' || (entry.name.startsWith('pip-') && entry.name.endsWith('.dist-info'))) {
        await rm(join(sitePackages, entry.name), { recursive: true, force: true })
      }
    }
  }

  for (const rel of ['python/Lib/ensurepip', 'python/lib/python3.12/ensurepip', 'node_modules/@types', 'node_modules/undici-types']) {
    const target = join(stageDir, rel)
    if (existsSync(target)) {
      await rm(target, { recursive: true, force: true })
    }
  }
}

export async function pruneRuntimeStage(stageDir, options) {
  const { platform } = options
  void platform

  let removedFiles = 0
  let removedBytes = 0
  let remainingFiles = 0
  let remainingBytes = 0

  const addRemoved = (delta) => {
    removedFiles += delta.files
    removedBytes += delta.bytes
  }

  const fixedRemoveDirs = [
    'python/include',
    'python/tcl',
    'python/Lib/test',
    'python/Lib/idlelib',
    'python/Lib/tkinter',
    'python/Lib/turtledemo',
    'python/lib/python3.12/test',
    'python/lib/python3.12/idlelib',
    'python/lib/python3.12/tkinter',
    'python/lib/python3.12/turtledemo',
    'node_modules/pdf-lib/es',
    'node_modules/pdf-lib/ts3.4',
    'node_modules/pdf-lib/src',
    'node_modules/pdf-lib/dist',
  ]
  for (const rel of fixedRemoveDirs) {
    addRemoved(await removeDirCounting(join(stageDir, rel)))
  }

  const pyLibDir = join(stageDir, 'python', 'lib')
  if (existsSync(pyLibDir)) {
    for (const entry of await readdir(pyLibDir, { withFileTypes: true })) {
      if (entry.isDirectory() && /^(tcl8|tk8)/i.test(entry.name)) {
        addRemoved(await removeDirCounting(join(pyLibDir, entry.name)))
      }
    }
  }

  const walkPrune = async (dir, area) => {
    if (!existsSync(dir)) return
    for (const entry of await readdir(dir, { withFileTypes: true })) {
      const full = join(dir, entry.name)
      const st = await lstat(full)
      if (st.isDirectory() && !st.isSymbolicLink()) {
        if (area === 'root' && entry.name === 'LICENSES') {
          const licStats = await countTree(full)
          remainingFiles += licStats.files
          remainingBytes += licStats.bytes
          continue
        }
        const nextArea = area === 'root' ? (entry.name === 'python' || entry.name === 'node_modules' ? entry.name : area) : area
        if (entry.name === '__pycache__') {
          addRemoved(await removeDirCounting(full))
          continue
        }
        if (nextArea === 'python' && entry.name === 'tests') {
          addRemoved(await removeDirCounting(full))
          continue
        }
        if (nextArea === 'node_modules' && (entry.name === 'test' || entry.name === 'tests')) {
          addRemoved(await removeDirCounting(full))
          continue
        }
        await walkPrune(full, nextArea)
        continue
      }

      const lower = entry.name.toLowerCase()
      let shouldRemove = false
      if (lower.endsWith('.pyc') || lower.endsWith('.pyo') || lower.endsWith('.h') || lower.endsWith('.hpp') || lower.endsWith('.pyi')) {
        shouldRemove = true
      } else if (area === 'python' && (lower.endsWith('.tcl') || lower.endsWith('.enc'))) {
        shouldRemove = true
      } else if (
        area === 'node_modules'
        && (lower.endsWith('.d.ts') || lower.endsWith('.d.mts') || lower.endsWith('.d.cts') || lower.endsWith('.map'))
      ) {
        shouldRemove = true
      }

      if (shouldRemove) {
        await rm(full, { force: true })
        removedFiles += 1
        removedBytes += st.size
      } else {
        remainingFiles += 1
        remainingBytes += st.size
      }
    }
  }

  await walkPrune(stageDir, 'root')

  const removeEmptyDirs = async (dir, isRoot) => {
    if (!existsSync(dir)) return false
    const entries = await readdir(dir, { withFileTypes: true })
    let hasContent = false
    for (const entry of entries) {
      const full = join(dir, entry.name)
      const st = await lstat(full)
      if (st.isDirectory() && !st.isSymbolicLink()) {
        const childKept = await removeEmptyDirs(full, false)
        if (childKept) hasContent = true
      } else {
        hasContent = true
      }
    }
    if (!isRoot && !hasContent) {
      await rm(dir, { recursive: true, force: true })
      return false
    }
    return true
  }

  await removeEmptyDirs(stageDir, true)

  return { removedFiles, removedBytes, remainingFiles, remainingBytes }
}
