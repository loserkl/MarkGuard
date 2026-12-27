#!/usr/bin/env node
import { execFileSync } from 'node:child_process'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'

const GITEE_MAX_ASSET_BYTES = 100 * 1024 * 1024
const DEFAULT_GITEE_REPO = 'losertangxuesong/mavlt-guard'
const DEFAULT_GITHUB_REPO = 'loserkl/MarkGuard'
const SEMVER_RE = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/

function parseArgs(argv) {
  const args = {
    version: '',
    artifactsDir: '',
    notesFile: '',
    gitee: false,
    github: false,
    giteeRepo: DEFAULT_GITEE_REPO,
    githubRepo: DEFAULT_GITHUB_REPO
  }
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i]
    if (token === '--version') {
      args.version = argv[++i] ?? ''
    } else if (token === '--artifacts-dir') {
      args.artifactsDir = argv[++i] ?? ''
    } else if (token === '--notes-file') {
      args.notesFile = argv[++i] ?? ''
    } else if (token === '--gitee') {
      args.gitee = true
    } else if (token === '--github') {
      args.github = true
    } else if (token === '--gitee-repo') {
      args.giteeRepo = argv[++i] ?? ''
    } else if (token === '--github-repo') {
      args.githubRepo = argv[++i] ?? ''
    } else {
      throw new Error(`未知参数: ${token}`)
    }
  }
  return args
}

function loadTokensFromEnvFiles() {
  const out = {}
  const candidates = [
    path.join(os.homedir(), '.markguard-release', 'tokens.env'),
    path.join(os.homedir(), '.mavltguard-release', 'tokens.env'),
    path.join(os.homedir(), '.markvault-release', 'tokens.env')
  ]
  for (const filePath of candidates) {
    if (!fs.existsSync(filePath)) {
      continue
    }
    const content = fs.readFileSync(filePath, 'utf8')
    for (const rawLine of content.split(/\r?\n/)) {
      const line = rawLine.trim()
      if (!line || line.startsWith('#')) {
        continue
      }
      const cleaned = line.startsWith('export ') ? line.slice(7).trim() : line
      const eq = cleaned.indexOf('=')
      if (eq <= 0) {
        continue
      }
      const key = cleaned.slice(0, eq).trim()
      let val = cleaned.slice(eq + 1).trim()
      if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
        val = val.slice(1, -1)
      }
      if (key && val && !out[key]) {
        out[key] = val
      }
    }
  }
  return out
}

function resolveToken(envName, fileTokens) {
  return process.env[envName] || fileTokens[envName] || ''
}

function curlRequest(args, options = {}) {
  const fullArgs = ['-sS', '--retry', '3', '--retry-all-errors', '--retry-delay', '2', ...args]
  const stdout = execFileSync('curl', fullArgs, {
    encoding: 'utf8',
    maxBuffer: 20 * 1024 * 1024,
    stdio: ['ignore', 'pipe', 'pipe'],
    ...options
  })
  return stdout
}

function curlGitee(args) {
  // Prefer direct connection for Gitee API to avoid local proxy 502s, fallback to env proxy.
  try {
    const out = curlRequest(['--noproxy', '*', ...args])
    const trimmed = out.trim()
    if (trimmed.startsWith('<!DOCTYPE html>') || trimmed.startsWith('<html')) {
      throw new Error('Gitee direct returned HTML gateway error')
    }
    return out
  } catch {
    return curlRequest(args)
  }
}

function parseJsonSafe(raw) {
  try {
    return JSON.parse(raw)
  } catch {
    return null
  }
}

function collectReleaseFiles(artifactsDir, target) {
  const entries = fs.readdirSync(artifactsDir, { withFileTypes: true })
  entries.sort((a, b) => a.name.localeCompare(b.name))
  const files = []
  for (const ent of entries) {
    if (!ent.isFile()) {
      continue
    }
    const name = ent.name
    if (name === 'RELEASE_NOTES.md' || name.startsWith('.')) {
      continue
    }
    if (target === 'gitee') {
      if (name === 'markguard-update.github.json') {
        continue
      }
      files.push({ localPath: path.join(artifactsDir, name), assetName: name })
    } else if (target === 'github') {
      const hasGhManifest = entries.some((e) => e.isFile() && e.name === 'markguard-update.github.json')
      if (hasGhManifest && name === 'markguard-update.json') {
        continue
      }
      const assetName = name === 'markguard-update.github.json' ? 'markguard-update.json' : name
      files.push({ localPath: path.join(artifactsDir, name), assetName })
    }
  }
  return files
}

function publishToGitee({ repo, tag, releaseName, notesPath, artifactsDir, token }) {
  const apiBase = `https://gitee.com/api/v5/repos/${repo}`
  console.log(`==> [Gitee] 检查发行版 ${repo}@${tag} ...`)

  const existingRaw = curlGitee([
    `${apiBase}/releases/tags/${tag}?access_token=${encodeURIComponent(token)}`
  ])
  const existing = parseJsonSafe(existingRaw)
  let releaseId = existing && existing.id ? String(existing.id) : ''

  if (releaseId) {
    console.log(`    更新已有发行版 id=${releaseId}`)
    curlGitee([
      '-X',
      'PATCH',
      `${apiBase}/releases/${releaseId}`,
      '-F',
      `access_token=${token}`,
      '-F',
      `tag_name=${tag}`,
      '-F',
      `name=${releaseName}`,
      '-F',
      `body=<${notesPath}`
    ])
  } else {
    console.log(`    创建新发行版 ${tag}`)
    const createdRaw = curlGitee([
      '-X',
      'POST',
      `${apiBase}/releases`,
      '-F',
      `access_token=${token}`,
      '-F',
      `tag_name=${tag}`,
      '-F',
      'target_commitish=main',
      '-F',
      `name=${releaseName}`,
      '-F',
      `body=<${notesPath}`
    ])
    const created = parseJsonSafe(createdRaw)
    if (!created || !created.id) {
      throw new Error(`Gitee 创建发行版失败: ${createdRaw.slice(0, 300)}`)
    }
    releaseId = String(created.id)
  }

  const attRaw = curlGitee([
    `${apiBase}/releases/${releaseId}/attach_files?access_token=${encodeURIComponent(token)}&per_page=100`
  ])
  const existingAtts = Array.isArray(parseJsonSafe(attRaw)) ? parseJsonSafe(attRaw) : []

  const files = collectReleaseFiles(artifactsDir, 'gitee')
  for (const file of files) {
    const stat = fs.statSync(file.localPath)
    if (stat.size > GITEE_MAX_ASSET_BYTES) {
      console.log(`    [跳过 >100MB] ${file.assetName} (${stat.size} bytes)`)
      continue
    }
    const stale = existingAtts.find((item) => item && item.name === file.assetName)
    if (stale && stale.id) {
      curlGitee([
        '-X',
        'DELETE',
        `${apiBase}/releases/${releaseId}/attach_files/${stale.id}?access_token=${encodeURIComponent(token)}`
      ])
    }
    console.log(`    [上传] ${file.assetName} (${(stat.size / 1024).toFixed(1)} KiB)`)
    const uploadRaw = curlGitee([
      '-X',
      'POST',
      `${apiBase}/releases/${releaseId}/attach_files`,
      '-F',
      `access_token=${token}`,
      '-F',
      `file=@${file.localPath};filename=${file.assetName}`
    ])
    const uploaded = parseJsonSafe(uploadRaw)
    if (!uploaded || !uploaded.id) {
      throw new Error(`Gitee 上传附件失败 (${file.assetName}): ${uploadRaw.slice(0, 300)}`)
    }
  }

  const verifyRaw = curlGitee([`${apiBase}/releases/tags/${tag}`])
  const verified = parseJsonSafe(verifyRaw)
  if (!verified || !verified.tag_name) {
    throw new Error(`Gitee 发行版回查失败: ${verifyRaw.slice(0, 300)}`)
  }
  const assets = Array.isArray(verified.assets) ? verified.assets : []
  console.log(`    [校验通过] tag=${verified.tag_name}, assets=${assets.length}`)
  for (const asset of assets) {
    console.log(`      - ${asset.name}`)
  }
  console.log(`==> [Gitee] 发布完成: https://gitee.com/${repo}/releases/tag/${tag}`)
}

function publishToGitHub({ repo, tag, releaseName, notesPath, artifactsDir, token }) {
  const apiBase = `https://api.github.com/repos/${repo}`
  const authHeaders = [
    '-H',
    'Accept: application/vnd.github+json',
    '-H',
    `Authorization: Bearer ${token}`,
    '-H',
    'X-GitHub-Api-Version: 2022-11-28'
  ]
  const bodyText = fs.readFileSync(notesPath, 'utf8')
  console.log(`==> [GitHub] 检查发行版 ${repo}@${tag} ...`)

  let releaseObj = null
  try {
    const existingRaw = curlRequest([...authHeaders, `${apiBase}/releases/tags/${tag}`])
    const parsed = parseJsonSafe(existingRaw)
    if (parsed && parsed.id) {
      releaseObj = parsed
    }
  } catch {
    releaseObj = null
  }

  const payload = JSON.stringify({
    tag_name: tag,
    name: releaseName,
    body: bodyText,
    draft: false,
    prerelease: false
  })

  if (releaseObj && releaseObj.id) {
    console.log(`    更新已有发行版 id=${releaseObj.id}`)
    const updatedRaw = curlRequest([
      '-X',
      'PATCH',
      ...authHeaders,
      '-H',
      'Content-Type: application/json',
      '-d',
      payload,
      `${apiBase}/releases/${releaseObj.id}`
    ])
    releaseObj = parseJsonSafe(updatedRaw)
  } else {
    console.log(`    创建新发行版 ${tag}`)
    const createdRaw = curlRequest([
      '-X',
      'POST',
      ...authHeaders,
      '-H',
      'Content-Type: application/json',
      '-d',
      payload,
      `${apiBase}/releases`
    ])
    releaseObj = parseJsonSafe(createdRaw)
  }

  if (!releaseObj || !releaseObj.id) {
    throw new Error('GitHub 创建/更新发行版失败')
  }

  const existingAssets = Array.isArray(releaseObj.assets) ? releaseObj.assets : []
  const files = collectReleaseFiles(artifactsDir, 'github')
  for (const file of files) {
    const stat = fs.statSync(file.localPath)
    const stale = existingAssets.find((item) => item && item.name === file.assetName)
    if (stale && stale.id) {
      curlRequest(['-X', 'DELETE', ...authHeaders, `${apiBase}/releases/assets/${stale.id}`])
    }
    const contentType = file.assetName.endsWith('.json')
      ? 'application/json'
      : file.assetName.endsWith('.txt')
        ? 'text/plain; charset=utf-8'
        : 'application/octet-stream'
    console.log(`    [上传] ${file.assetName} (${(stat.size / 1024).toFixed(1)} KiB)`)
    const uploadUrl = `https://uploads.github.com/repos/${repo}/releases/${releaseObj.id}/assets?name=${encodeURIComponent(file.assetName)}`
    const uploadRaw = curlRequest([
      '-X',
      'POST',
      ...authHeaders,
      '-H',
      `Content-Type: ${contentType}`,
      '--data-binary',
      `@${file.localPath}`,
      uploadUrl
    ])
    const uploaded = parseJsonSafe(uploadRaw)
    if (!uploaded || !uploaded.id) {
      throw new Error(`GitHub 上传附件失败 (${file.assetName}): ${uploadRaw.slice(0, 300)}`)
    }
  }

  const verifyRaw = curlRequest([...authHeaders, `${apiBase}/releases/tags/${tag}`])
  const verified = parseJsonSafe(verifyRaw)
  if (!verified || !verified.tag_name) {
    throw new Error(`GitHub 发行版回查失败: ${verifyRaw.slice(0, 300)}`)
  }
  const assets = Array.isArray(verified.assets) ? verified.assets : []
  console.log(`    [校验通过] tag=${verified.tag_name}, assets=${assets.length}`)
  for (const asset of assets) {
    console.log(`      - ${asset.name}`)
  }
  console.log(`==> [GitHub] 发布完成: https://github.com/${repo}/releases/tag/${tag}`)
}

function main() {
  const args = parseArgs(process.argv.slice(2))
  if (!args.gitee && !args.github) {
    throw new Error('请至少指定一个发布目标: --gitee 或 --github')
  }

  const pkg = JSON.parse(fs.readFileSync(path.join(process.cwd(), 'package.json'), 'utf8'))
  const version = args.version || pkg.version
  if (!SEMVER_RE.test(version)) {
    throw new Error(`无效的版本号: "${version}"，请使用 X.Y.Z 格式`)
  }

  const tag = `v${version}`
  const releaseName = `MarkGuard ${tag}`
  const artifactsDir = path.resolve(process.cwd(), args.artifactsDir || path.join('release-dist', tag))
  if (!fs.existsSync(artifactsDir)) {
    throw new Error(`未找到发布产物目录: ${artifactsDir}`)
  }

  const notesPath = path.resolve(
    process.cwd(),
    args.notesFile || path.join(artifactsDir, 'RELEASE_NOTES.md')
  )
  if (!fs.existsSync(notesPath)) {
    throw new Error(`未找到发行说明文件: ${notesPath}`)
  }

  const fileTokens = loadTokensFromEnvFiles()
  if (args.gitee) {
    const giteeToken = resolveToken('GITEE_TOKEN', fileTokens)
    if (!giteeToken) {
      throw new Error('缺少 GITEE_TOKEN，请通过环境变量或 ~/.markguard-release/tokens.env 提供')
    }
    publishToGitee({
      repo: args.giteeRepo,
      tag,
      releaseName,
      notesPath,
      artifactsDir,
      token: giteeToken
    })
  }

  if (args.github) {
    const githubToken = resolveToken('GITHUB_TOKEN', fileTokens)
    if (!githubToken) {
      throw new Error('缺少 GITHUB_TOKEN，请通过环境变量或 ~/.markguard-release/tokens.env 提供')
    }
    publishToGitHub({
      repo: args.githubRepo,
      tag,
      releaseName,
      notesPath,
      artifactsDir,
      token: githubToken
    })
  }
}

main()
