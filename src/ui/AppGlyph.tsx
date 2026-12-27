import {
  Bot,
  Box,
  Cpu,
  Database,
  FileText,
  Globe,
  MessageSquare,
  Shield,
  Terminal
} from 'lucide-react'
import appIconImg from '../assets/app-icon.png'
import { useAppIcon } from '../lib/iconCache'

interface AppGlyphProps {
  name: string
  category: string
  iconPath?: string | null
  size?: 'sm' | 'md'
}

export function AppGlyph({ name, category, iconPath, size = 'sm' }: AppGlyphProps) {
  const nativeDataUrl = useAppIcon(iconPath)
  const isSelf = name.toLowerCase().includes('markguard')
  const imgSrc = isSelf ? appIconImg : nativeDataUrl

  const dim = size === 'md' ? 'h-9 w-9' : 'h-7 w-7'
  const rounded = size === 'md' ? 'rounded-lg' : 'rounded-md'
  const iconSize = size === 'md' ? 'h-4 w-4' : 'h-3.5 w-3.5'

  if (imgSrc) {
    return (
      <span
        className={`inline-flex shrink-0 items-center justify-center overflow-hidden ${dim} ${
          isSelf ? rounded : ''
        }`}
        aria-hidden="true"
      >
        <img
          src={imgSrc}
          alt=""
          draggable={false}
          className="h-full w-full object-contain select-none"
        />
      </span>
    )
  }

  const tone = resolveTone(category)
  return (
    <span
      className={`inline-flex shrink-0 items-center justify-center font-semibold ${dim} ${rounded} ${tone.bg} ${tone.fg}`}
      aria-hidden="true"
    >
      {tone.kind === 'browser' && <Globe className={iconSize} strokeWidth={1.75} />}
      {tone.kind === 'ai' && <Bot className={iconSize} strokeWidth={1.75} />}
      {tone.kind === 'comm' && <MessageSquare className={iconSize} strokeWidth={1.75} />}
      {tone.kind === 'db' && <Database className={iconSize} strokeWidth={1.75} />}
      {tone.kind === 'dev' && <Terminal className={iconSize} strokeWidth={1.75} />}
      {tone.kind === 'mavlt' && <Shield className={iconSize} strokeWidth={1.75} />}
      {tone.kind === 'doc' && <FileText className={iconSize} strokeWidth={1.75} />}
      {tone.kind === 'sys' && <Cpu className={iconSize} strokeWidth={1.75} />}
      {tone.kind === 'container' && <Box className={iconSize} strokeWidth={1.75} />}
      {tone.kind === 'letter' && (
        <span className="text-2xs uppercase">{(name.trim()[0] || 'A').toUpperCase()}</span>
      )}
    </span>
  )
}

function resolveTone(category: string): {
  bg: string
  fg: string
  kind:
    | 'browser'
    | 'ai'
    | 'comm'
    | 'db'
    | 'dev'
    | 'mavlt'
    | 'doc'
    | 'sys'
    | 'container'
    | 'letter'
} {
  if (category.includes('Mark') || category.includes('Mavlt')) {
    return { bg: 'bg-ink-btn', fg: 'text-ink-onBtn', kind: 'mavlt' }
  }
  if (
    category.includes('浏览器') ||
    category.includes('代理') ||
    category.includes('VPN') ||
    category.includes('企业')
  ) {
    return { bg: 'bg-accent-soft', fg: 'text-accent', kind: 'browser' }
  }
  if (category.includes('AI')) {
    return { bg: 'bg-violet-soft', fg: 'text-violet', kind: 'ai' }
  }
  if (category.includes('沟通') || category.includes('会议')) {
    return { bg: 'bg-emerald-soft', fg: 'text-emerald', kind: 'comm' }
  }
  if (category.includes('数据库')) {
    return { bg: 'bg-sky-soft', fg: 'text-sky', kind: 'db' }
  }
  if (category.includes('容器')) {
    return { bg: 'bg-sky-soft', fg: 'text-sky', kind: 'container' }
  }
  if (category.includes('开发') || category.includes('IDE')) {
    return { bg: 'bg-accent-soft', fg: 'text-accent', kind: 'dev' }
  }
  if (category.includes('办公') || category.includes('输入法')) {
    return { bg: 'bg-violet-soft', fg: 'text-violet', kind: 'doc' }
  }
  if (category.includes('系统')) {
    return { bg: 'bg-subtle', fg: 'text-ink-tertiary', kind: 'sys' }
  }
  return { bg: 'bg-subtle', fg: 'text-ink-secondary', kind: 'letter' }
}
