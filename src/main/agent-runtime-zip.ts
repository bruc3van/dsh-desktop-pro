/**
 * Zero-dependency streaming ZIP reader and deterministic ZIP writer for Agent runtime packs.
 *
 * Uses Node's built-in `node:zlib` and `node:fs/promises` only (no Electron dependency),
 * avoiding Explorer/Finder/ditto so extracted files never acquire MOTW or quarantine
 * attributes, and hashing bytes inline while streaming to disk.
 * @module dsh-desktop-pro/agent-runtime-zip
 */

import { createHash } from 'node:crypto'
import { createReadStream, createWriteStream } from 'node:fs'
import { open, readFile, writeFile } from 'node:fs/promises'
import { promisify } from 'node:util'
import { crc32 as zlibCrc32, createInflateRaw, deflateRawSync, inflateRaw } from 'node:zlib'

const inflateRawAsync = promisify(inflateRaw)

export const MAX_ZIP_ENTRIES = 50_000
export const MAX_ZIP_UNCOMPRESSED_BYTES = 2 * 1024 * 1024 * 1024 // 2 GB

const EOCD_SIG = 0x06054b50
const ZIP64_EOCD_LOCATOR_SIG = 0x07064b50
const ZIP64_EOCD_SIG = 0x06064b50
const CENTRAL_HEADER_SIG = 0x02014b50
export const LOCAL_HEADER_SIG = 0x04034b50
const ZIP64_EXTRA_ID = 0x0001
const STREAM_CHUNK_BYTES = 256 * 1024
export const SMALL_ENTRY_FAST_PATH_BYTES = 2 * 1024 * 1024

export class Crc32Hasher {
  private crc = 0

  update(chunk: Buffer): void {
    this.crc = zlibCrc32(chunk, this.crc)
  }

  digest(): number {
    return this.crc >>> 0
  }
}

export function crc32(buffer: Buffer): number {
  return zlibCrc32(buffer) >>> 0
}

export interface ZipEntry {
  name: string
  compressionMethod: number
  crc32: number
  compressedSize: number
  uncompressedSize: number
  localHeaderOffset: number
  externalAttr: number
  isDirectory: boolean
  isSymlink: boolean
  executable: boolean
}

export interface ZipArchive {
  readonly entries: readonly ZipEntry[]
  hashArchive(): Promise<string>
  readEntryBuffer(entry: ZipEntry, maxBytes: number): Promise<Buffer>
  extractEntryToFile(entry: ZipEntry, destPath: string, maxBytes: number, mode?: number): Promise<{ size: number; sha256: string }>
  close(): Promise<void>
}

function readUInt64LE(buf: Buffer, offset: number): number {
  const val = buf.readBigUInt64LE(offset)
  if (val > BigInt(Number.MAX_SAFE_INTEGER)) {
    throw new Error('ZIP64 field exceeds safe integer range')
  }
  return Number(val)
}

function parseZip64Extra(extra: Buffer, uncompressed32: number, compressed32: number, offset32: number): {
  uncompressedSize: number
  compressedSize: number
  localHeaderOffset: number
} {
  let uncompressedSize = uncompressed32
  let compressedSize = compressed32
  let localHeaderOffset = offset32
  let pos = 0
  while (pos + 4 <= extra.length) {
    const id = extra.readUInt16LE(pos)
    const size = extra.readUInt16LE(pos + 2)
    pos += 4
    if (pos + size > extra.length) break
    if (id === ZIP64_EXTRA_ID) {
      let fieldPos = pos
      if (uncompressed32 === 0xffffffff && fieldPos + 8 <= pos + size) {
        uncompressedSize = readUInt64LE(extra, fieldPos)
        fieldPos += 8
      }
      if (compressed32 === 0xffffffff && fieldPos + 8 <= pos + size) {
        compressedSize = readUInt64LE(extra, fieldPos)
        fieldPos += 8
      }
      if (offset32 === 0xffffffff && fieldPos + 8 <= pos + size) {
        localHeaderOffset = readUInt64LE(extra, fieldPos)
      }
      break
    }
    pos += size
  }
  return { uncompressedSize, compressedSize, localHeaderOffset }
}

export type ZipReadAtFn = (buf: Buffer, offset: number, length: number, position: number) => Promise<{ bytesRead: number }>

export async function sha256File(filePath: string, knownSize?: number): Promise<string> {
  if (knownSize !== undefined && knownSize <= SMALL_ENTRY_FAST_PATH_BYTES) {
    const buf = await readFile(filePath)
    return createHash('sha256').update(buf).digest('hex')
  }
  const hash = createHash('sha256')
  const stream = createReadStream(filePath)
  for await (const chunk of stream) {
    hash.update(chunk as Buffer)
  }
  return hash.digest('hex')
}

export async function extractStreamedZipDataToFile(options: {
  readAt: ZipReadAtFn
  dataOffset: number
  compressedSize: number
  uncompressedSize: number
  compressionMethod: number
  expectedCrc: number
  entryLabel: string
  destPath: string
  maxBytes: number
  fileMode: number
  chunkBytes?: number
}): Promise<{ size: number; sha256: string }> {
  const {
    readAt, dataOffset, compressedSize, uncompressedSize, compressionMethod,
    expectedCrc, entryLabel, destPath, maxBytes, fileMode,
    chunkBytes = STREAM_CHUNK_BYTES,
  } = options
  const streamCompressed = async (onChunk: (chunk: Buffer) => Promise<void> | void): Promise<void> => {
    let remaining = compressedSize
    let posOffset = dataOffset
    while (remaining > 0) {
      const toRead = Math.min(chunkBytes, remaining)
      const chunkBuf = Buffer.allocUnsafe(toRead)
      const { bytesRead } = await readAt(chunkBuf, 0, toRead, posOffset)
      if (bytesRead === 0) throw new Error(`unexpected EOF reading ${entryLabel}`)
      posOffset += bytesRead
      remaining -= bytesRead
      await onChunk(bytesRead === toRead ? chunkBuf : chunkBuf.subarray(0, bytesRead))
    }
  }

  const out = createWriteStream(destPath, { flags: 'w', mode: fileMode })
  let streamError: Error | undefined
  let abortWaiter: ((err: Error) => void) | undefined
  const recordOutError = (err: Error): void => {
    if (streamError === undefined) streamError = err
    const abort = abortWaiter
    abortWaiter = undefined
    abort?.(streamError)
  }
  out.on('error', (err) => {
    recordOutError(err instanceof Error ? err : new Error(String(err)))
  })
  const sha = createHash('sha256')
  const crc = new Crc32Hasher()
  let actualSize = 0

  const writeOutChunk = (chunk: Buffer): Promise<void> => new Promise((resolve, reject) => {
    if (streamError !== undefined) {
      reject(streamError)
      return
    }
    actualSize += chunk.length
    if (actualSize > maxBytes || actualSize > uncompressedSize) {
      reject(new Error(`ZIP entry ${entryLabel} exceeded declared or max size`))
      return
    }
    sha.update(chunk)
    crc.update(chunk)
    if (!out.write(chunk)) {
      const onDrain = (): void => {
        if (abortWaiter === onFail) abortWaiter = undefined
        out.off('close', onClose)
        resolve()
      }
      const onFail = (err: Error): void => {
        out.off('drain', onDrain)
        out.off('close', onClose)
        reject(err)
      }
      const onClose = (): void => {
        onFail(streamError ?? new Error(`output stream closed prematurely for ${entryLabel}`))
      }
      abortWaiter = onFail
      out.once('drain', onDrain)
      out.once('close', onClose)
    } else {
      resolve()
    }
  })

  try {
    if (compressionMethod === 0) {
      await streamCompressed(writeOutChunk)
    } else {
      await new Promise<void>((resolve, reject) => {
        let settled = false
        let wakeInflateDrain: (() => void) | undefined
        const inflate = createInflateRaw()
        const fail = (err: Error): void => {
          if (settled) return
          settled = true
          if (abortWaiter === fail) abortWaiter = undefined
          const wake = wakeInflateDrain
          wakeInflateDrain = undefined
          wake?.()
          inflate.destroy()
          reject(err)
        }
        if (streamError !== undefined) {
          fail(streamError)
          return
        }
        abortWaiter = fail
        const onOutClose = (): void => {
          fail(streamError ?? new Error(`output stream closed prematurely for ${entryLabel}`))
        }
        out.once('close', onOutClose)
        inflate.on('data', (chunk: Buffer) => {
          if (settled) return
          if (streamError !== undefined) {
            fail(streamError)
            return
          }
          actualSize += chunk.length
          if (actualSize > maxBytes || actualSize > uncompressedSize) {
            fail(new Error(`ZIP entry ${entryLabel} exceeded declared or max size`))
            return
          }
          sha.update(chunk)
          crc.update(chunk)
          if (!out.write(chunk)) {
            inflate.pause()
            out.once('drain', () => { if (!settled) inflate.resume() })
          }
        })
        inflate.on('error', (err) => { fail(err instanceof Error ? err : new Error(String(err))) })
        inflate.on('close', () => {
          if (!settled) fail(new Error(`ZIP inflate stream closed prematurely for ${entryLabel}`))
        })
        inflate.on('end', () => {
          out.off('close', onOutClose)
          if (abortWaiter === fail) abortWaiter = undefined
          if (settled) return
          settled = true
          const wake = wakeInflateDrain
          wakeInflateDrain = undefined
          wake?.()
          resolve()
        })
        void streamCompressed((chunk) => new Promise<void>((res) => {
          if (settled) { res(); return }
          if (!inflate.write(chunk)) {
            const onDrain = (): void => {
              if (wakeInflateDrain === onDrain) wakeInflateDrain = undefined
              res()
            }
            wakeInflateDrain = onDrain
            inflate.once('drain', onDrain)
          } else {
            res()
          }
        })).then(() => {
          if (!settled) inflate.end()
        }, (err: unknown) => {
          fail(err instanceof Error ? err : new Error(String(err)))
        })
      })
    }
    await new Promise<void>((resolve, reject) => {
      if (streamError !== undefined) {
        reject(streamError)
        return
      }
      const onErr = (err: Error): void => {
        out.off('close', onClose)
        reject(err)
      }
      const onClose = (): void => {
        if (streamError !== undefined) reject(streamError)
        else resolve()
      }
      abortWaiter = onErr
      out.once('close', onClose)
      out.end(() => {
        out.off('close', onClose)
        if (abortWaiter === onErr) abortWaiter = undefined
        if (streamError !== undefined) reject(streamError)
        else resolve()
      })
    })
  } catch (err) {
    out.destroy()
    throw err
  }

  if (actualSize !== uncompressedSize || crc.digest() !== expectedCrc) {
    throw new Error(`ZIP CRC or size mismatch for ${entryLabel}`)
  }
  return { size: actualSize, sha256: sha.digest('hex') }
}

async function readExact(readAt: ZipReadAtFn, length: number, position: number): Promise<Buffer> {
  const buf = Buffer.allocUnsafe(length)
  let filled = 0
  while (filled < length) {
    const { bytesRead } = await readAt(buf, filled, length - filled, position + filled)
    if (bytesRead === 0) throw new Error('unexpected EOF while reading ZIP archive')
    filled += bytesRead
  }
  return buf
}

async function locateCentralDirectory(readAt: ZipReadAtFn, fileSize: number): Promise<{
  entryCount: number
  cdSize: number
  cdOffset: number
}> {
  if (fileSize < 22) throw new Error('file is too small to be a ZIP archive')
  const maxTail = Math.min(fileSize, 65_535 + 22)
  const tailOffset = fileSize - maxTail
  const tail = await readExact(readAt, maxTail, tailOffset)

  let eocdLocalPos = -1
  for (let i = tail.length - 22; i >= 0; i--) {
    if (tail.readUInt32LE(i) === EOCD_SIG) {
      const commentLen = tail.readUInt16LE(i + 20)
      if (i + 22 + commentLen === tail.length) {
        eocdLocalPos = i
        break
      }
    }
  }
  if (eocdLocalPos < 0) throw new Error('ZIP End of Central Directory record not found')

  const diskNumber = tail.readUInt16LE(eocdLocalPos + 4)
  const cdStartDisk = tail.readUInt16LE(eocdLocalPos + 6)
  if (diskNumber !== 0 || cdStartDisk !== 0) {
    throw new Error('multi-disk ZIP archives are not supported')
  }

  let entryCount = tail.readUInt16LE(eocdLocalPos + 10)
  let cdSize = tail.readUInt32LE(eocdLocalPos + 12)
  let cdOffset = tail.readUInt32LE(eocdLocalPos + 16)

  const eocdAbsPos = tailOffset + eocdLocalPos
  if (eocdAbsPos >= 20) {
    const locatorBuf = await readExact(readAt, 20, eocdAbsPos - 20)
    if (locatorBuf.readUInt32LE(0) === ZIP64_EOCD_LOCATOR_SIG) {
      const locatorDisk = locatorBuf.readUInt32LE(4)
      const totalDisks = locatorBuf.readUInt32LE(16)
      if (locatorDisk !== 0 || totalDisks > 1) {
        throw new Error('multi-disk ZIP64 archives are not supported')
      }
      const zip64Offset = readUInt64LE(locatorBuf, 8)
      if (zip64Offset + 56 > fileSize) throw new Error('corrupt ZIP64 EOCD offset')
      const zip64Eocd = await readExact(readAt, 56, zip64Offset)
      if (zip64Eocd.readUInt32LE(0) !== ZIP64_EOCD_SIG) throw new Error('invalid ZIP64 EOCD signature')
      if (zip64Eocd.readUInt32LE(16) !== 0 || zip64Eocd.readUInt32LE(20) !== 0) {
        throw new Error('multi-disk ZIP64 EOCD is not supported')
      }
      entryCount = readUInt64LE(zip64Eocd, 32)
      cdSize = readUInt64LE(zip64Eocd, 40)
      cdOffset = readUInt64LE(zip64Eocd, 48)
    }
  }

  if (entryCount > MAX_ZIP_ENTRIES) {
    throw new Error(`ZIP archive has ${String(entryCount)} entries, exceeding limit of ${String(MAX_ZIP_ENTRIES)}`)
  }
  if (cdOffset + cdSize > fileSize) {
    throw new Error('ZIP Central Directory extends past end of file')
  }
  return { entryCount, cdSize, cdOffset }
}

async function resolveDataOffset(readAt: ZipReadAtFn, entry: ZipEntry, fileSize: number): Promise<number> {
  if (entry.localHeaderOffset + 30 > fileSize) {
    throw new Error(`local header out of bounds for ${entry.name}`)
  }
  const header = await readExact(readAt, 30, entry.localHeaderOffset)
  if (header.readUInt32LE(0) !== LOCAL_HEADER_SIG) {
    throw new Error(`invalid local file header signature for ${entry.name}`)
  }
  const flags = header.readUInt16LE(6)
  if ((flags & 0x0001) !== 0) {
    throw new Error(`encrypted ZIP entry is not allowed: ${entry.name}`)
  }
  const fileNameLen = header.readUInt16LE(26)
  const extraLen = header.readUInt16LE(28)
  const dataOffset = entry.localHeaderOffset + 30 + fileNameLen + extraLen
  if (dataOffset + entry.compressedSize > fileSize) {
    throw new Error(`compressed data out of bounds for ${entry.name}`)
  }
  return dataOffset
}

export async function openZipArchive(zipPath: string): Promise<ZipArchive> {
  const handle = await open(zipPath, 'r')
  try {
    let closed = false
    const ensureOpen = (): void => {
      if (closed) throw new Error('ZIP archive is already closed')
    }
    let readChain: Promise<void> = Promise.resolve()
    const serializedRead: ZipReadAtFn = (buf, offset, length, position) => {
      const next = readChain.then(() => {
        ensureOpen()
        return handle.read(buf, offset, length, position)
      })
      readChain = next.then(() => undefined, () => undefined)
      return next
    }
    const stat = await handle.stat()
    const fileSize = stat.size
    const { entryCount, cdSize, cdOffset } = await locateCentralDirectory(serializedRead, fileSize)
    if (cdSize > 128 * 1024 * 1024) {
      throw new Error('ZIP Central Directory exceeds maximum allowed metadata size')
    }
    const cdBuf = await readExact(serializedRead, cdSize, cdOffset)
    const entries: ZipEntry[] = []
    const seenNames = new Set<string>()
    let totalUncompressed = 0
    let pos = 0

    for (let idx = 0; idx < entryCount; idx++) {
      if (pos + 46 > cdBuf.length) throw new Error('truncated ZIP Central Directory entry')
      if (cdBuf.readUInt32LE(pos) !== CENTRAL_HEADER_SIG) {
        throw new Error('invalid ZIP Central Directory signature')
      }
      const versionMadeBy = cdBuf.readUInt16LE(pos + 4)
      const flags = cdBuf.readUInt16LE(pos + 8)
      const method = cdBuf.readUInt16LE(pos + 10)
      const entryCrc = cdBuf.readUInt32LE(pos + 16)
      const comp32 = cdBuf.readUInt32LE(pos + 20)
      const uncomp32 = cdBuf.readUInt32LE(pos + 24)
      const nameLen = cdBuf.readUInt16LE(pos + 28)
      const extraLen = cdBuf.readUInt16LE(pos + 30)
      const commentLen = cdBuf.readUInt16LE(pos + 32)
      const externalAttr = cdBuf.readUInt32LE(pos + 38)
      const offset32 = cdBuf.readUInt32LE(pos + 42)

      if (pos + 46 + nameLen + extraLen + commentLen > cdBuf.length) {
        throw new Error('truncated ZIP Central Directory variable fields')
      }
      if ((flags & 0x0001) !== 0) {
        throw new Error('encrypted ZIP entries are not supported')
      }
      if (method !== 0 && method !== 8) {
        throw new Error(`unsupported ZIP compression method: ${String(method)}`)
      }

      const nameBuf = cdBuf.subarray(pos + 46, pos + 46 + nameLen)
      const utf8 = (flags & 0x0800) !== 0
      const name = utf8 ? nameBuf.toString('utf8') : nameBuf.toString('latin1')
      const extraBuf = cdBuf.subarray(pos + 46 + nameLen, pos + 46 + nameLen + extraLen)
      pos += 46 + nameLen + extraLen + commentLen

      const { uncompressedSize, compressedSize, localHeaderOffset } = parseZip64Extra(extraBuf, uncomp32, comp32, offset32)
      if (method === 0 && compressedSize !== uncompressedSize) {
        throw new Error(`stored ZIP entry size mismatch for ${name}`)
      }
      if (seenNames.has(name)) {
        throw new Error(`duplicate ZIP entry: ${name}`)
      }
      seenNames.add(name)

      totalUncompressed += uncompressedSize
      if (totalUncompressed > MAX_ZIP_UNCOMPRESSED_BYTES) {
        throw new Error('ZIP uncompressed size exceeds 2 GB limit')
      }

      const creatorOs = versionMadeBy >>> 8
      const unixMode = (externalAttr >>> 16) & 0xffff
      const isUnix = creatorOs === 3 || creatorOs === 19 || unixMode !== 0
      const fileType = unixMode & 0o170000
      const isSymlink = isUnix && fileType === 0o120000
      const isDirectory = name.endsWith('/') || (isUnix && fileType === 0o040000)
      const executable = isUnix && !isSymlink && !isDirectory && (unixMode & 0o111) !== 0

      entries.push({
        name,
        compressionMethod: method,
        crc32: entryCrc,
        compressedSize,
        uncompressedSize,
        localHeaderOffset,
        externalAttr,
        isDirectory,
        isSymlink,
        executable,
      })
    }

    async function hashArchive(): Promise<string> {
      ensureOpen()
      const hash = createHash('sha256')
      const chunkBuf = Buffer.allocUnsafe(Math.min(SMALL_ENTRY_FAST_PATH_BYTES, Math.max(1, fileSize)))
      let posOffset = 0
      let remaining = fileSize
      while (remaining > 0) {
        const toRead = Math.min(chunkBuf.length, remaining)
        const { bytesRead } = await serializedRead(chunkBuf, 0, toRead, posOffset)
        if (bytesRead === 0) throw new Error('unexpected EOF while hashing ZIP archive')
        posOffset += bytesRead
        remaining -= bytesRead
        hash.update(bytesRead === chunkBuf.length ? chunkBuf : chunkBuf.subarray(0, bytesRead))
      }
      return hash.digest('hex')
    }

    async function streamCompressedChunks(
      entry: ZipEntry,
      onCompressedChunk: (chunk: Buffer) => Promise<void> | void,
    ): Promise<void> {
      const dataOffset = await resolveDataOffset(serializedRead, entry, fileSize)
      let remaining = entry.compressedSize
      let posOffset = dataOffset
      while (remaining > 0) {
        const toRead = Math.min(STREAM_CHUNK_BYTES, remaining)
        const chunkBuf = Buffer.allocUnsafe(toRead)
        const { bytesRead } = await serializedRead(chunkBuf, 0, toRead, posOffset)
        if (bytesRead === 0) throw new Error(`unexpected EOF reading ${entry.name}`)
        posOffset += bytesRead
        remaining -= bytesRead
        await onCompressedChunk(bytesRead === toRead ? chunkBuf : chunkBuf.subarray(0, bytesRead))
      }
    }

    async function readEntryBuffer(entry: ZipEntry, maxBytes: number): Promise<Buffer> {
      ensureOpen()
      if (entry.uncompressedSize > maxBytes) {
        throw new Error(`ZIP entry ${entry.name} exceeds max buffer limit of ${String(maxBytes)} bytes`)
      }
      if (entry.compressionMethod === 0) {
        const chunks: Buffer[] = []
        const crc = new Crc32Hasher()
        let actualSize = 0
        await streamCompressedChunks(entry, (chunk) => {
          actualSize += chunk.length
          if (actualSize > maxBytes || actualSize > entry.uncompressedSize) {
            throw new Error(`ZIP entry ${entry.name} exceeded size limit`)
          }
          crc.update(chunk)
          chunks.push(chunk)
        })
        if (actualSize !== entry.uncompressedSize || crc.digest() !== entry.crc32) {
          throw new Error(`ZIP CRC or size mismatch for ${entry.name}`)
        }
        return Buffer.concat(chunks, actualSize)
      }

      return await new Promise<Buffer>((resolve, reject) => {
        const chunks: Buffer[] = []
        const crc = new Crc32Hasher()
        let actualSize = 0
        let settled = false
        let wakeDrain: (() => void) | undefined
        const inflate = createInflateRaw()
        const fail = (err: Error): void => {
          if (settled) return
          settled = true
          const wake = wakeDrain
          wakeDrain = undefined
          wake?.()
          inflate.destroy()
          reject(err)
        }
        inflate.on('data', (chunk: Buffer) => {
          actualSize += chunk.length
          if (actualSize > maxBytes || actualSize > entry.uncompressedSize) {
            fail(new Error(`ZIP entry ${entry.name} exceeded declared or max size`))
            return
          }
          crc.update(chunk)
          chunks.push(chunk)
        })
        inflate.on('error', (err) => { fail(err instanceof Error ? err : new Error(String(err))) })
        inflate.on('close', () => {
          if (!settled) fail(new Error(`ZIP inflate stream closed prematurely for ${entry.name}`))
        })
        inflate.on('end', () => {
          if (settled) return
          settled = true
          const wake = wakeDrain
          wakeDrain = undefined
          wake?.()
          if (actualSize !== entry.uncompressedSize || crc.digest() !== entry.crc32) {
            reject(new Error(`ZIP CRC or size mismatch for ${entry.name}`))
            return
          }
          resolve(Buffer.concat(chunks, actualSize))
        })
        void streamCompressedChunks(entry, (chunk) => new Promise<void>((res) => {
          if (settled) { res(); return }
          if (!inflate.write(chunk)) {
            const onDrain = (): void => {
              if (wakeDrain === onDrain) wakeDrain = undefined
              res()
            }
            wakeDrain = onDrain
            inflate.once('drain', onDrain)
          } else {
            res()
          }
        })).then(() => {
          if (!settled) inflate.end()
        }, (err: unknown) => {
          fail(err instanceof Error ? err : new Error(String(err)))
        })
      })
    }

    async function extractEntryToFile(entry: ZipEntry, destPath: string, maxBytes: number, mode?: number): Promise<{ size: number; sha256: string }> {
      ensureOpen()
      const fileMode = mode ?? (entry.executable ? 0o755 : 0o644)
      if (entry.uncompressedSize > maxBytes) {
        throw new Error(`ZIP entry ${entry.name} exceeds limit of ${String(maxBytes)} bytes`)
      }
      if (entry.uncompressedSize <= SMALL_ENTRY_FAST_PATH_BYTES && entry.compressedSize <= SMALL_ENTRY_FAST_PATH_BYTES) {
        const dataOffset = await resolveDataOffset(serializedRead, entry, fileSize)
        let compBuf: Buffer
        if (entry.compressedSize === 0) {
          compBuf = Buffer.alloc(0)
        } else {
          compBuf = Buffer.allocUnsafe(entry.compressedSize)
          let offset = 0
          while (offset < entry.compressedSize) {
            const { bytesRead } = await serializedRead(compBuf, offset, entry.compressedSize - offset, dataOffset + offset)
            if (bytesRead === 0) throw new Error(`unexpected EOF reading ${entry.name}`)
            offset += bytesRead
          }
        }
        let raw: Buffer
        if (entry.compressionMethod === 0) {
          raw = compBuf
        } else {
          try {
            // node:zlib requires maxOutputLength >= 1; zero-byte Deflate entries are still checked against entry.uncompressedSize below.
            raw = await inflateRawAsync(compBuf, { maxOutputLength: Math.max(1, Math.min(maxBytes, entry.uncompressedSize)) })
          } catch (err) {
            const code = (err as NodeJS.ErrnoException | undefined)?.code
            if (code === 'ERR_BUFFER_TOO_LARGE') {
              throw new Error(`ZIP entry ${entry.name} exceeded declared or max size`)
            }
            throw err
          }
        }
        if (raw.length > maxBytes || raw.length > entry.uncompressedSize) {
          throw new Error(`ZIP entry ${entry.name} exceeded declared or max size`)
        }
        if (raw.length !== entry.uncompressedSize || (zlibCrc32(raw) >>> 0) !== entry.crc32) {
          throw new Error(`ZIP CRC or size mismatch for ${entry.name}`)
        }
        const sha256 = createHash('sha256').update(raw).digest('hex')
        await writeFile(destPath, raw, { mode: fileMode })
        return { size: raw.length, sha256 }
      }
      const dataOffset = await resolveDataOffset(serializedRead, entry, fileSize)
      return extractStreamedZipDataToFile({
        readAt: serializedRead,
        dataOffset,
        compressedSize: entry.compressedSize,
        uncompressedSize: entry.uncompressedSize,
        compressionMethod: entry.compressionMethod,
        expectedCrc: entry.crc32,
        entryLabel: entry.name,
        destPath,
        maxBytes,
        fileMode,
        chunkBytes: STREAM_CHUNK_BYTES,
      })
    }

    return {
      entries,
      hashArchive,
      readEntryBuffer,
      extractEntryToFile,
      close: async () => {
        if (closed) return
        closed = true
        await readChain.catch(() => undefined)
        await handle.close()
      },
    }
  } catch (err) {
    await handle.close().catch(() => undefined)
    throw err
  }
}

export interface ZipWriteEntry {
  name: string
  kind: 'file' | 'symlink'
  sourcePath?: string
  data?: Buffer
  target?: string
  executable?: boolean
}

const FIXED_DOS_TIME = 0
const FIXED_DOS_DATE = 0x5421 // 2022-01-01

export async function createZipArchive(items: readonly ZipWriteEntry[], outPath: string): Promise<void> {
  const out = createWriteStream(outPath, { flags: 'w' })
  let streamError: Error | undefined
  let abortWaiter: ((err: Error) => void) | undefined
  out.on('error', (err) => {
    if (streamError === undefined) streamError = err instanceof Error ? err : new Error(String(err))
    const abort = abortWaiter
    abortWaiter = undefined
    abort?.(streamError)
  })
  const writeBuf = (buf: Buffer): Promise<void> => new Promise((resolve, reject) => {
    if (streamError !== undefined) {
      reject(streamError)
      return
    }
    if (!out.write(buf)) {
      const onDrain = (): void => {
        if (abortWaiter === onErr) abortWaiter = undefined
        out.off('close', onClose)
        resolve()
      }
      const onErr = (err: Error): void => {
        out.off('drain', onDrain)
        out.off('close', onClose)
        reject(err)
      }
      const onClose = (): void => {
        onErr(streamError ?? new Error('ZIP write stream closed prematurely'))
      }
      abortWaiter = onErr
      out.once('drain', onDrain)
      out.once('close', onClose)
    } else {
      resolve()
    }
  })

  interface CentralRecord {
    nameBuf: Buffer
    method: number
    crc: number
    compSize: number
    uncompSize: number
    externalAttr: number
    localOffset: number
    needsZip64: boolean
  }

  const centralRecords: CentralRecord[] = []
  let offset = 0

  try {
    for (const item of items) {
      let raw: Buffer
      let method: number
      let comp: Buffer
      let externalAttr: number

      if (item.kind === 'symlink') {
        if (item.target === undefined) throw new Error(`symlink entry ${item.name} is missing target`)
        raw = Buffer.from(item.target, 'utf8')
        method = 0
        comp = raw
        externalAttr = ((0o120777 << 16) >>> 0)
      } else {
        raw = item.data !== undefined ? item.data : item.sourcePath !== undefined ? await readFile(item.sourcePath) : Buffer.alloc(0)
        const deflated = deflateRawSync(raw)
        if (deflated.length < raw.length) {
          method = 8
          comp = deflated
        } else {
          method = 0
          comp = raw
        }
        const mode = item.executable === true ? 0o100755 : 0o100644
        externalAttr = ((mode << 16) >>> 0)
      }

      const crc = crc32(raw)
      const nameBuf = Buffer.from(item.name, 'utf8')
      const needsZip64 = raw.length >= 0xffffffff || comp.length >= 0xffffffff || offset >= 0xffffffff

      const localExtra = needsZip64 ? Buffer.alloc(28) : Buffer.alloc(0)
      if (needsZip64) {
        localExtra.writeUInt16LE(ZIP64_EXTRA_ID, 0)
        localExtra.writeUInt16LE(24, 2)
        localExtra.writeBigUInt64LE(BigInt(raw.length), 4)
        localExtra.writeBigUInt64LE(BigInt(comp.length), 12)
        localExtra.writeBigUInt64LE(BigInt(offset), 20)
      }

      const localHeader = Buffer.alloc(30)
      localHeader.writeUInt32LE(LOCAL_HEADER_SIG, 0)
      localHeader.writeUInt16LE(needsZip64 ? 45 : 20, 4) // version needed
      localHeader.writeUInt16LE(0x0800, 6) // UTF-8 filename
      localHeader.writeUInt16LE(method, 8)
      localHeader.writeUInt16LE(FIXED_DOS_TIME, 10)
      localHeader.writeUInt16LE(FIXED_DOS_DATE, 12)
      localHeader.writeUInt32LE(crc, 14)
      localHeader.writeUInt32LE(needsZip64 ? 0xffffffff : comp.length, 18)
      localHeader.writeUInt32LE(needsZip64 ? 0xffffffff : raw.length, 22)
      localHeader.writeUInt16LE(nameBuf.length, 26)
      localHeader.writeUInt16LE(localExtra.length, 28)

      const localOffset = offset
      await writeBuf(localHeader)
      await writeBuf(nameBuf)
      if (localExtra.length > 0) await writeBuf(localExtra)
      if (comp.length > 0) await writeBuf(comp)

      offset += localHeader.length + nameBuf.length + localExtra.length + comp.length
      centralRecords.push({
        nameBuf,
        method,
        crc,
        compSize: comp.length,
        uncompSize: raw.length,
        externalAttr,
        localOffset,
        needsZip64,
      })
    }

    const cdOffset = offset
    let cdSize = 0
    for (const rec of centralRecords) {
      const extra = rec.needsZip64 ? Buffer.alloc(28) : Buffer.alloc(0)
      if (rec.needsZip64) {
        extra.writeUInt16LE(ZIP64_EXTRA_ID, 0)
        extra.writeUInt16LE(24, 2)
        extra.writeBigUInt64LE(BigInt(rec.uncompSize), 4)
        extra.writeBigUInt64LE(BigInt(rec.compSize), 12)
        extra.writeBigUInt64LE(BigInt(rec.localOffset), 20)
      }
      const central = Buffer.alloc(46)
      central.writeUInt32LE(CENTRAL_HEADER_SIG, 0)
      central.writeUInt16LE((3 << 8) | (rec.needsZip64 ? 45 : 20), 4) // UNIX + version
      central.writeUInt16LE(rec.needsZip64 ? 45 : 20, 6)
      central.writeUInt16LE(0x0800, 8) // UTF-8
      central.writeUInt16LE(rec.method, 10)
      central.writeUInt16LE(FIXED_DOS_TIME, 12)
      central.writeUInt16LE(FIXED_DOS_DATE, 14)
      central.writeUInt32LE(rec.crc, 16)
      central.writeUInt32LE(rec.needsZip64 ? 0xffffffff : rec.compSize, 20)
      central.writeUInt32LE(rec.needsZip64 ? 0xffffffff : rec.uncompSize, 24)
      central.writeUInt16LE(rec.nameBuf.length, 28)
      central.writeUInt16LE(extra.length, 30)
      central.writeUInt16LE(0, 32) // comment length
      central.writeUInt16LE(0, 34) // disk start
      central.writeUInt16LE(0, 36) // internal attr
      central.writeUInt32LE(rec.externalAttr, 38)
      central.writeUInt32LE(rec.needsZip64 ? 0xffffffff : rec.localOffset, 42)
      await writeBuf(central)
      await writeBuf(rec.nameBuf)
      if (extra.length > 0) await writeBuf(extra)
      cdSize += central.length + rec.nameBuf.length + extra.length
    }

    const needsZip64End = centralRecords.length >= 0xffff || cdSize >= 0xffffffff || cdOffset >= 0xffffffff
    if (needsZip64End) {
      const zip64EocdOffset = offset + cdSize
      const zip64Eocd = Buffer.alloc(56)
      zip64Eocd.writeUInt32LE(ZIP64_EOCD_SIG, 0)
      zip64Eocd.writeBigUInt64LE(44n, 4)
      zip64Eocd.writeUInt16LE((3 << 8) | 45, 12)
      zip64Eocd.writeUInt16LE(45, 14)
      zip64Eocd.writeUInt32LE(0, 16)
      zip64Eocd.writeUInt32LE(0, 20)
      zip64Eocd.writeBigUInt64LE(BigInt(centralRecords.length), 24)
      zip64Eocd.writeBigUInt64LE(BigInt(centralRecords.length), 32)
      zip64Eocd.writeBigUInt64LE(BigInt(cdSize), 40)
      zip64Eocd.writeBigUInt64LE(BigInt(cdOffset), 48)
      await writeBuf(zip64Eocd)

      const locator = Buffer.alloc(20)
      locator.writeUInt32LE(ZIP64_EOCD_LOCATOR_SIG, 0)
      locator.writeUInt32LE(0, 4)
      locator.writeBigUInt64LE(BigInt(zip64EocdOffset), 8)
      locator.writeUInt32LE(1, 16)
      await writeBuf(locator)
    }

    const eocd = Buffer.alloc(22)
    eocd.writeUInt32LE(EOCD_SIG, 0)
    eocd.writeUInt16LE(0, 4)
    eocd.writeUInt16LE(0, 6)
    eocd.writeUInt16LE(centralRecords.length >= 0xffff ? 0xffff : centralRecords.length, 8)
    eocd.writeUInt16LE(centralRecords.length >= 0xffff ? 0xffff : centralRecords.length, 10)
    eocd.writeUInt32LE(cdSize >= 0xffffffff ? 0xffffffff : cdSize, 12)
    eocd.writeUInt32LE(cdOffset >= 0xffffffff ? 0xffffffff : cdOffset, 16)
    eocd.writeUInt16LE(0, 20)
    await writeBuf(eocd)

    await new Promise<void>((resolve, reject) => {
      if (streamError !== undefined) {
        reject(streamError)
        return
      }
      const onErr = (err: Error): void => {
        out.off('close', onClose)
        reject(err)
      }
      const onClose = (): void => {
        if (streamError !== undefined) reject(streamError)
        else resolve()
      }
      abortWaiter = onErr
      out.once('close', onClose)
      out.end(() => {
        out.off('close', onClose)
        if (abortWaiter === onErr) abortWaiter = undefined
        if (streamError !== undefined) reject(streamError)
        else resolve()
      })
    })
  } catch (err) {
    out.destroy()
    throw err
  }
}
