#!/usr/bin/env node
import { execSync } from 'node:child_process'
import crypto from 'node:crypto'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import zlib from 'node:zlib'

const KEY_DIR = path.join(os.homedir(), '.markguard-release')
const LEGACY_KEY_DIR = path.join(os.homedir(), '.mavltguard-release')
const PRIVATE_KEY_PATH = path.join(KEY_DIR, 'update-private.pem')
const LEGACY_PRIVATE_KEY_PATH = path.join(LEGACY_KEY_DIR, 'update-private.pem')
const DEFAULT_BASE_REPO = 'https://gitee.com/losertangxuesong/mavlt-guard'
const SEMVER_RE = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/

function parseArgs(argv) {
  const args = {
    initKey: false,
    force: false,
    skipBuild: false,
    version: '',
    minNative: '',
    notes: '',
    baseUrl: '',
    releaseUrl: '',
    outDir: '',
    manifestName: ''
  }
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i]
    if (token === '--init-key') {
      args.initKey = true
    } else if (token === '--force') {
      args.force = true
    } else if (token === '--skip-build') {
      args.skipBuild = true
    } else if (token === '--version') {
      args.version = argv[++i] ?? ''
    } else if (token === '--min-native') {
      args.minNative = argv[++i] ?? ''
    } else if (token === '--notes') {
      args.notes = argv[++i] ?? ''
    } else if (token === '--base-url') {
      args.baseUrl = argv[++i] ?? ''
    } else if (token === '--release-url') {
      args.releaseUrl = argv[++i] ?? ''
    } else if (token === '--out-dir') {
      args.outDir = argv[++i] ?? ''
    } else if (token === '--manifest-name') {
      args.manifestName = argv[++i] ?? ''
    } else {
      throw new Error(`未知参数: ${token}`)
    }
  }
  return args
}

function extractRawEd25519PublicKeyHex(privateKey) {
  const pubKey = crypto.createPublicKey(privateKey)
  const spkiDer = pubKey.export({ type: 'spki', format: 'der' })
  // Ed25519 SPKI DER is always 12-byte header + 32-byte raw public key
  if (spkiDer.length !== 44) {
    throw new Error(`非预期的 Ed25519 SPKI 公钥长度: ${spkiDer.length}`)
  }
  return spkiDer.subarray(12).toString('hex')
}

function initKey(force) {
  fs.mkdirSync(KEY_DIR, { recursive: true, mode: 0o700 })
  if (fs.existsSync(PRIVATE_KEY_PATH) && !force) {
    const existingPem = fs.readFileSync(PRIVATE_KEY_PATH, 'utf8')
    const privateKey = crypto.createPrivateKey(existingPem)
    const pubHex = extractRawEd25519PublicKeyHex(privateKey)
    console.log(`EXISTING_KEY=${PRIVATE_KEY_PATH}`)
    console.log(`PUBLIC_KEY_HEX=${pubHex}`)
    return
  }
  const { privateKey } = crypto.generateKeyPairSync('ed25519')
  const pem = privateKey.export({ type: 'pkcs8', format: 'pem' })
  fs.writeFileSync(PRIVATE_KEY_PATH, pem, { mode: 0o600 })
  fs.chmodSync(PRIVATE_KEY_PATH, 0o600)
  const pubHex = extractRawEd25519PublicKeyHex(privateKey)
  console.log(`GENERATED_KEY=${PRIVATE_KEY_PATH}`)
  console.log(`PUBLIC_KEY_HEX=${pubHex}`)
}

function collectFiles(rootDir, curDir = rootDir, out = []) {
  const entries = fs.readdirSync(curDir, { withFileTypes: true })
  entries.sort((a, b) => a.name.localeCompare(b.name))
  for (const ent of entries) {
    const full = path.join(curDir, ent.name)
    if (ent.isDirectory()) {
      collectFiles(rootDir, full, out)
    } else if (ent.isFile()) {
      const rel = path.relative(rootDir, full).split(path.sep).join('/')
      out.push({ full, rel })
    }
  }
  return out
}

function writeOctal(buf, offset, length, value) {
  const str = value.toString(8).padStart(length - 1, '0')
  buf.write(str, offset, length - 1, 'ascii')
  buf[offset + length - 1] = 0
}

function createUstarHeader(relPath, size) {
  const header = Buffer.alloc(512, 0)
  let name = relPath
  let prefix = ''
  if (Buffer.byteLength(relPath, 'utf8') > 100) {
    const parts = relPath.split('/')
    while (parts.length > 1) {
      const candPrefix = parts.slice(0, -1).join('/')
      const candName = relPath.slice(candPrefix.length + 1)
      if (Buffer.byteLength(candName, 'utf8') <= 100 && Buffer.byteLength(candPrefix, 'utf8') <= 155) {
        prefix = candPrefix
        name = candName
        break
      }
      parts.pop()
    }
  }
  if (Buffer.byteLength(name, 'utf8') > 100 || Buffer.byteLength(prefix, 'utf8') > 155) {
    throw new Error(`文件路径超过 USTAR 限制: ${relPath}`)
  }
  header.write(name, 0, Math.min(100, Buffer.byteLength(name, 'utf8')), 'utf8')
  writeOctal(header, 100, 8, 0o644)
  writeOctal(header, 108, 8, 0)
  writeOctal(header, 116, 8, 0)
  writeOctal(header, 124, 12, size)
  writeOctal(header, 136, 12, 0) // Deterministic mtime = 0
  header.fill(0x20, 148, 156)
  header[156] = '0'.charCodeAt(0)
  header.write('ustar\0', 257, 6, 'ascii')
  header.write('00', 263, 2, 'ascii')
  if (prefix) {
    header.write(prefix, 345, Buffer.byteLength(prefix, 'utf8'), 'utf8')
  }
  let checksum = 0
  for (let i = 0; i < 512; i += 1) {
    checksum += header[i]
  }
  const chkStr = checksum.toString(8).padStart(6, '0')
  header.write(chkStr, 148, 6, 'ascii')
  header[154] = 0
  header[155] = 0x20
  return header
}

function buildDeterministicTarGz(distDir) {
  const files = collectFiles(distDir)
  if (!files.some((f) => f.rel === 'index.html')) {
    throw new Error('dist/index.html 不存在，请先执行构建')
  }
  const chunks = []
  for (const file of files) {
    const data = fs.readFileSync(file.full)
    chunks.push(createUstarHeader(file.rel, data.length))
    chunks.push(data)
    const remainder = data.length % 512
    if (remainder !== 0) {
      chunks.push(Buffer.alloc(512 - remainder, 0))
    }
  }
  // End-of-archive 2 x 512 zero blocks
  chunks.push(Buffer.alloc(1024, 0))
  const tarBuf = Buffer.concat(chunks)
  return {
    gzBuf: zlib.gzipSync(tarBuf, { level: 9 }),
    fileCount: files.length
  }
}

function canonicalPayload(version, minNativeVersion, sha256Hex, sizeBytes) {
  return [
    'markguard-hot-v1',
    `version=${version}`,
    `min_native_version=${minNativeVersion}`,
    `sha256=${sha256Hex}`,
    `size=${sizeBytes}`
  ].join('\n')
}

function main() {
  const args = parseArgs(process.argv.slice(2))
  if (args.initKey) {
    initKey(args.force)
    return
  }

  const pkg = JSON.parse(fs.readFileSync(path.join(process.cwd(), 'package.json'), 'utf8'))
  const version = args.version || pkg.version
  if (!SEMVER_RE.test(version)) {
    throw new Error(`无效的版本号: "${version}"，请使用 X.Y.Z 格式`)
  }
  const minNative = args.minNative || pkg.version
  if (!SEMVER_RE.test(minNative)) {
    throw new Error(`无效的 min-native 版本号: "${minNative}"`)
  }
  const signingKeyPath = fs.existsSync(PRIVATE_KEY_PATH)
    ? PRIVATE_KEY_PATH
    : LEGACY_PRIVATE_KEY_PATH
  if (!fs.existsSync(signingKeyPath)) {
    throw new Error(`未找到签名私钥 ${PRIVATE_KEY_PATH}，请先运行: npm run release:hot -- --init-key`)
  }

  if (!args.skipBuild) {
    execSync('npm run build', { stdio: 'inherit' })
  }

  const distDir = path.join(process.cwd(), 'dist')
  const outDir = args.outDir
    ? path.resolve(process.cwd(), args.outDir)
    : path.join(process.cwd(), 'release-hot')
  const manifestName = args.manifestName || 'markguard-update.json'
  if (path.basename(manifestName) !== manifestName || manifestName === '.' || manifestName === '..') {
    throw new Error(`无效的 manifest 文件名: "${manifestName}"`)
  }
  fs.mkdirSync(outDir, { recursive: true })

  const bundleName = `markguard-hot-${version}.tar.gz`
  const bundlePath = path.join(outDir, bundleName)
  const { gzBuf, fileCount } = buildDeterministicTarGz(distDir)
  fs.writeFileSync(bundlePath, gzBuf)

  const sha256Hex = crypto.createHash('sha256').update(gzBuf).digest('hex')
  const sizeBytes = gzBuf.length
  const payload = canonicalPayload(version, minNative, sha256Hex, sizeBytes)
  const payloadBuf = Buffer.from(payload, 'utf8')

  const privateKey = crypto.createPrivateKey(fs.readFileSync(signingKeyPath, 'utf8'))
  const pubKey = crypto.createPublicKey(privateKey)
  const sigBuf = crypto.sign(null, payloadBuf, privateKey)
  if (!crypto.verify(null, payloadBuf, pubKey, sigBuf)) {
    throw new Error('Ed25519 自校验失败')
  }

  const baseUrl = (args.baseUrl || `${DEFAULT_BASE_REPO}/releases/download/v${version}`).replace(/\/+$/, '')
  const releaseUrl = args.releaseUrl || `${DEFAULT_BASE_REPO}/releases/tag/v${version}`
  const manifest = {
    schemaVersion: 1,
    version,
    minNativeVersion: minNative,
    publishedAt: new Date().toISOString(),
    notes: args.notes || `MarkGuard v${version} 前端热更新`,
    releaseUrl,
    bundle: {
      url: `${baseUrl}/${bundleName}`,
      sha256: sha256Hex,
      size: sizeBytes,
      signature: sigBuf.toString('hex')
    }
  }

  const manifestPath = path.join(outDir, manifestName)
  fs.writeFileSync(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`, 'utf8')

  console.log(`Bundle:   ${bundlePath} (${(sizeBytes / 1024).toFixed(1)} KiB, ${fileCount} files)`)
  console.log(`SHA-256:  ${sha256Hex}`)
  console.log(`Manifest: ${manifestPath}`)
  console.log(`PubKey:   ${extractRawEd25519PublicKeyHex(privateKey)}`)
}

main()
