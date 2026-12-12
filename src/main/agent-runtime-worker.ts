import { createHash } from 'node:crypto'
import { lstat, mkdir, open, readdir, readlink, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import { crc32 as zlibCrc32, inflateRawSync } from 'node:zlib'
import {
  extractStreamedZipDataToFile,
  LOCAL_HEADER_SIG,
  sha256File,
  SMALL_ENTRY_FAST_PATH_BYTES,
  type ZipReadAtFn,
} from './agent-runtime-zip.ts'

export type CompactExtractTuple = [number, number, number, number, number, string, string, 0 | 1]

export interface ExtractWorkerPayload {
  zipPath: string
  hostPlatform: NodeJS.Platform
  extractStartPct: number
  extractEndPct: number
  totalBytes: number
  throttleMs: number
  dirs: string[]
  entries: CompactExtractTuple[]
}

export interface VerifyWorkerEntry {
  path: string
  kind: 'file' | 'symlink'
  size: number
  sha256: string
  target?: string
}

export interface VerifyWorkerPayload {
  versionDir: string
  entries: VerifyWorkerEntry[]
}

const WINDOW_BYTES = 4 * 1024 * 1024
const LARGE_CHUNK_BYTES = 512 * 1024
const MAX_INFLIGHT_BYTES = 48 * 1024 * 1024

function sendLine(obj: unknown): void {
  process.stdout.write(JSON.stringify(obj) + '\n')
}

async function readStdinJson<T>(): Promise<T> {
  const chunks: Buffer[] = []
  for await (const chunk of process.stdin) {
    chunks.push(chunk as Buffer)
  }
  return JSON.parse(Buffer.concat(chunks).toString('utf8')) as T
}

async function createDirsLayered(dirs: readonly string[]): Promise<void> {
  const layers = new Map<number, string[]>()
  for (const dir of dirs) {
    const depth = dir.split(/[\\/]/).length
    let list = layers.get(depth)
    if (list === undefined) {
      list = []
      layers.set(depth, list)
    }
    list.push(dir)
  }
  const sortedDepths = [...layers.keys()].sort((a, b) => a - b)
  for (const depth of sortedDepths) {
    const layer = layers.get(depth)
    if (layer === undefined || layer.length === 0) continue
    let idx = 0
    const worker = async (): Promise<void> => {
      for (;;) {
        const i = idx++
        const dir = layer[i]
        if (dir === undefined) return
        await mkdir(dir, { recursive: true })
      }
    }
    await Promise.all(Array.from({ length: Math.min(16, layer.length) }, () => worker()))
  }
}

async function runExtract(): Promise<void> {
  const payload = await readStdinJson<ExtractWorkerPayload>()
  const { zipPath, hostPlatform, extractStartPct, extractEndPct, totalBytes, throttleMs, dirs, entries } = payload
  const writeConcurrency = hostPlatform === 'win32' ? 32 : 16
  const totalFiles = Math.max(1, entries.length)
  const startedAt = Date.now()
  let lastEmitAt = 0
  let doneFiles = 0
  let processedBytes = 0

  const maybeEmitProgress = (): void => {
    const now = Date.now()
    if (now - lastEmitAt < throttleMs) return
    lastEmitAt = now
    const ratio = 0.5 * (doneFiles / totalFiles) + 0.5 * (processedBytes / totalBytes)
    const pct = extractStartPct + Math.round((extractEndPct - extractStartPct) * ratio)
    const elapsedMs = now - startedAt
    const etaSeconds = elapsedMs >= 1500 && ratio >= 0.03 && ratio < 0.99
      ? Math.max(1, Math.round(((elapsedMs / ratio) - elapsedMs) / 1000))
      : undefined
    sendLine({
      type: 'progress',
      percent: Math.min(extractEndPct, pct),
      doneFiles,
      totalFiles: entries.length,
      ...etaSeconds !== undefined && { etaSeconds },
    })
  }

  await createDirsLayered(dirs)

  const handle = await open(zipPath, 'r')
  try {
    const stat = await handle.stat()
    const fileSize = stat.size
    const windowBuf = Buffer.allocUnsafe(WINDOW_BYTES)
    let winStart = 0
    let winEnd = 0

    const readWindowRange = async (offset: number, length: number): Promise<Buffer> => {
      if (length === 0) return Buffer.alloc(0)
      if (offset + length > fileSize) {
        throw new Error('unexpected EOF while reading ZIP archive')
      }
      if (offset >= winStart && offset + length <= winEnd) {
        return windowBuf.subarray(offset - winStart, offset - winStart + length)
      }
      const toFill = Math.min(WINDOW_BYTES, fileSize - offset)
      let filled = 0
      while (filled < toFill) {
        const { bytesRead } = await handle.read(windowBuf, filled, toFill - filled, offset + filled)
        if (bytesRead === 0) throw new Error('unexpected EOF while reading ZIP archive')
        filled += bytesRead
      }
      winStart = offset
      winEnd = offset + filled
      if (offset + length > winEnd) {
        throw new Error('unexpected EOF while reading ZIP archive')
      }
      return windowBuf.subarray(0, length)
    }

    const resolveDataOffset = async (localOffset: number, compSize: number, destPath: string): Promise<number> => {
      if (localOffset + 30 > fileSize) {
        throw new Error('local header out of bounds for ' + destPath)
      }
      const hdr = await readWindowRange(localOffset, 30)
      if (hdr.readUInt32LE(0) !== LOCAL_HEADER_SIG) {
        throw new Error('invalid local file header signature for ' + destPath)
      }
      const flags = hdr.readUInt16LE(6)
      if ((flags & 0x0001) !== 0) {
        throw new Error('encrypted ZIP entry is not allowed: ' + destPath)
      }
      const fileNameLen = hdr.readUInt16LE(26)
      const extraLen = hdr.readUInt16LE(28)
      const dataOffset = localOffset + 30 + fileNameLen + extraLen
      if (dataOffset + compSize > fileSize) {
        throw new Error('compressed data out of bounds for ' + destPath)
      }
      return dataOffset
    }

    const readAt: ZipReadAtFn = (buf, offset, length, position) => handle.read(buf, offset, length, position)

    let activeWrites = 0
    let inflightBytes = 0
    let writeError: unknown
    // Single-slot waiter is safe because only the sequential entry loop waits for drain.
    let drainWaiter: (() => void) | undefined
    const pendingWrites = new Set<Promise<void>>()

    const notifyDrain = (): void => {
      const wake = drainWaiter
      if (wake !== undefined) {
        drainWaiter = undefined
        wake()
      }
    }
    const waitWriteDrain = (): Promise<void> => {
      if (drainWaiter !== undefined) {
        throw new Error('waitWriteDrain supports only a single concurrent waiter')
      }
      return new Promise((resolve) => {
        drainWaiter = resolve
      })
    }

    let sampleNonExec: string | undefined
    let sampleExec: string | undefined

    for (const tuple of entries) {
      const [localOffset, compSize, uncompSize, method, expectedCrc, destPath, expectedSha, execFlag] = tuple
      const fileMode = hostPlatform !== 'win32' && execFlag === 1 ? 0o555 : 0o444
      if (sampleNonExec === undefined && execFlag === 0) sampleNonExec = destPath
      if (hostPlatform !== 'win32' && sampleExec === undefined && execFlag === 1) sampleExec = destPath

      if (uncompSize > SMALL_ENTRY_FAST_PATH_BYTES || compSize > SMALL_ENTRY_FAST_PATH_BYTES) {
        await Promise.all([...pendingWrites])
        if (writeError !== undefined) throw writeError instanceof Error ? writeError : new Error(String(writeError))
        const dataOffset = await resolveDataOffset(localOffset, compSize, destPath)
        const extracted = await extractStreamedZipDataToFile({
          readAt,
          dataOffset,
          compressedSize: compSize,
          uncompressedSize: uncompSize,
          compressionMethod: method,
          expectedCrc,
          entryLabel: destPath,
          destPath,
          maxBytes: uncompSize,
          fileMode,
          chunkBytes: LARGE_CHUNK_BYTES,
        })
        if (extracted.sha256 !== expectedSha) {
          throw new Error('extracted file integrity mismatch for ' + destPath)
        }
        doneFiles += 1
        processedBytes += uncompSize
        maybeEmitProgress()
        continue
      }

      while (activeWrites >= writeConcurrency || (activeWrites > 0 && inflightBytes + uncompSize > MAX_INFLIGHT_BYTES)) {
        await waitWriteDrain()
      }
      if (writeError !== undefined) throw writeError instanceof Error ? writeError : new Error(String(writeError))

      const dataOffset = await resolveDataOffset(localOffset, compSize, destPath)
      const compSlice = compSize === 0 ? Buffer.alloc(0) : await readWindowRange(dataOffset, compSize)
      let raw: Buffer
      if (method === 0) {
        raw = Buffer.from(compSlice)
      } else {
        try {
          raw = inflateRawSync(compSlice, { maxOutputLength: Math.max(1, uncompSize) })
        } catch (err) {
          const code = (err as NodeJS.ErrnoException | undefined)?.code
          if (code === 'ERR_BUFFER_TOO_LARGE') {
            throw new Error('ZIP entry ' + destPath + ' exceeded declared or max size')
          }
          throw err
        }
      }
      if (raw.length > uncompSize) {
        throw new Error('ZIP entry ' + destPath + ' exceeded declared or max size')
      }
      if (raw.length !== uncompSize || (zlibCrc32(raw) >>> 0) !== expectedCrc) {
        throw new Error('ZIP CRC or size mismatch for ' + destPath)
      }
      if (createHash('sha256').update(raw).digest('hex') !== expectedSha) {
        throw new Error('extracted file integrity mismatch for ' + destPath)
      }

      activeWrites += 1
      inflightBytes += raw.length
      const p = writeFile(destPath, raw, { mode: fileMode }).then(() => {
        activeWrites -= 1
        inflightBytes -= raw.length
        doneFiles += 1
        processedBytes += uncompSize
        maybeEmitProgress()
        notifyDrain()
      }, (err: unknown) => {
        activeWrites -= 1
        inflightBytes -= raw.length
        if (writeError === undefined) writeError = err
        notifyDrain()
      })
      pendingWrites.add(p)
      void p.finally(() => { pendingWrites.delete(p) })
    }

    await Promise.all([...pendingWrites])
    if (writeError !== undefined) throw writeError instanceof Error ? writeError : new Error(String(writeError))

    let filesAlreadyReadOnly = true
    const samples: Array<[string | undefined, boolean]> = [[sampleNonExec, false], [sampleExec, true]]
    for (const [samplePath, expectExec] of samples) {
      if (samplePath === undefined) continue
      try {
        const st = await lstat(samplePath)
        if ((st.mode & 0o222) !== 0) {
          filesAlreadyReadOnly = false
          break
        }
        if (expectExec && (st.mode & 0o100) === 0) {
          filesAlreadyReadOnly = false
          break
        }
      } catch {
        filesAlreadyReadOnly = false
        break
      }
    }
    if (sampleNonExec === undefined && sampleExec === undefined) {
      filesAlreadyReadOnly = false
    }

    sendLine({ type: 'done', filesAlreadyReadOnly })
  } finally {
    await handle.close().catch(() => undefined)
  }
}

async function runVerify(): Promise<void> {
  const { versionDir, entries } = await readStdinJson<VerifyWorkerPayload>()
  const expectedMap = new Map(entries.map(e => [e.path, e]))
  const seen = new Set<string>()
  const filesToHash: Array<{ full: string; rel: string; size: number; sha256: string }> = []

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
        filesToHash.push({ full, rel, size: expected.size, sha256: expected.sha256 })
      }
    }
    return undefined
  }

  const walkErr = await walk(versionDir, '')
  if (walkErr !== undefined) {
    sendLine({ ok: false, reason: walkErr })
    return
  }
  const concurrency = process.platform === 'win32' ? 32 : 16
  let nextHashIdx = 0
  let hashErr: string | undefined
  const hashWorker = async (): Promise<void> => {
    while (hashErr === undefined) {
      const i = nextHashIdx++
      const item = filesToHash[i]
      if (item === undefined) return
      const actualSha = await sha256File(item.full, item.size)
      if (actualSha !== item.sha256) {
        hashErr = 'content hash mismatch at ' + item.rel
        return
      }
    }
  }
  await Promise.all(Array.from({ length: Math.min(concurrency, Math.max(1, filesToHash.length)) }, () => hashWorker()))
  if (hashErr !== undefined) {
    sendLine({ ok: false, reason: hashErr })
    return
  }
  if (seen.size !== expectedMap.size) {
    for (const key of expectedMap.keys()) {
      if (!seen.has(key)) {
        sendLine({ ok: false, reason: 'missing file: ' + key })
        return
      }
    }
  }
  sendLine({ ok: true })
}

const mode = process.argv[2]
if (mode === 'extract') {
  runExtract().catch((err: unknown) => {
    sendLine({ type: 'error', message: err instanceof Error ? err.message : String(err) })
    process.exitCode = 1
  })
} else if (mode === 'verify') {
  runVerify().catch((err: unknown) => {
    sendLine({ ok: false, reason: err instanceof Error ? err.message : String(err) })
  })
} else {
  sendLine({ type: 'error', ok: false, message: 'invalid worker mode: ' + String(mode), reason: 'invalid worker mode: ' + String(mode) })
  process.exitCode = 1
}
