import { useCallback, useState, type ReactNode } from 'react'
import { ArrowDown, ArrowUp, ArrowUpDown, ChevronLeft, ChevronRight, Search, X } from 'lucide-react'
import { readPersisted, savePersisted } from '../lib/platform'
import { Button } from './Button'

export type SortDir = 'asc' | 'desc'

export interface SortState<K extends string> {
  key: K
  dir: SortDir
}

/**
 * Safely parses `HH:MM:SS`, `MM:SS`, `Xd HH:MM:SS`, or Chinese duration strings into seconds.
 */
export function parseDurationToSeconds(text: string): number {
  const s = text.trim()
  if (!s) {
    return 0
  }
  const dayClock = s.match(/^(?:(\d+)\s*[dD天]\s*)?(\d+):(\d{1,2}):(\d{1,2})$/)
  if (dayClock) {
    const days = Number(dayClock[1] || 0)
    const hours = Number(dayClock[2])
    const mins = Number(dayClock[3])
    const secs = Number(dayClock[4])
    return days * 86400 + hours * 3600 + mins * 60 + secs
  }
  const minSec = s.match(/^(\d+):(\d{1,2})$/)
  if (minSec) {
    return Number(minSec[1]) * 60 + Number(minSec[2])
  }
  let total = 0
  const dMatch = s.match(/(\d+)\s*天/)
  const hMatch = s.match(/(\d+)\s*(?:小时|时|h|H)/)
  const mMatch = s.match(/(\d+)\s*(?:分钟|分|m|M)/)
  const sMatch = s.match(/(\d+)\s*(?:秒|s|S)/)
  if (dMatch) {
    total += Number(dMatch[1]) * 86400
  }
  if (hMatch) {
    total += Number(hMatch[1]) * 3600
  }
  if (mMatch) {
    total += Number(mMatch[1]) * 60
  }
  if (sMatch) {
    total += Number(sMatch[1])
  }
  return total
}

export function compareStrings(a: string, b: string): number {
  return a.localeCompare(b, 'zh-Hans-CN', { sensitivity: 'base', numeric: true })
}

interface UseTableSortOptions<K extends string> {
  defaultKey: K
  defaultDir?: SortDir
  defaultDirs?: Partial<Record<K, SortDir>>
  persistKey?: string
  validKeys?: readonly K[]
}

export function useTableSort<K extends string>({
  defaultKey,
  defaultDir = 'desc',
  defaultDirs,
  persistKey,
  validKeys
}: UseTableSortOptions<K>) {
  const [state, setState] = useState<SortState<K>>(() => {
    const fallback: SortState<K> = { key: defaultKey, dir: defaultDirs?.[defaultKey] ?? defaultDir }
    if (!persistKey) {
      return fallback
    }
    return readPersisted<SortState<K>>(
      persistKey,
      fallback,
      (v): v is SortState<K> => {
        if (!v || typeof v !== 'object') {
          return false
        }
        const obj = v as Record<string, unknown>
        if (typeof obj.key !== 'string') {
          return false
        }
        if (obj.dir !== 'asc' && obj.dir !== 'desc') {
          return false
        }
        if (validKeys && !validKeys.includes(obj.key as K)) {
          return false
        }
        return true
      }
    )
  })

  const commit = useCallback(
    (next: SortState<K>) => {
      setState(next)
      if (persistKey) {
        savePersisted(persistKey, next)
      }
    },
    [persistKey]
  )

  const toggleSort = useCallback(
    (key: K) => {
      setState((prev) => {
        const next: SortState<K> =
          prev.key === key
            ? { key, dir: prev.dir === 'asc' ? 'desc' : 'asc' }
            : { key, dir: defaultDirs?.[key] ?? 'desc' }
        if (persistKey) {
          savePersisted(persistKey, next)
        }
        return next
      })
    },
    [defaultDirs, persistKey]
  )

  const setSort = useCallback(
    (key: K, dir?: SortDir) => {
      const nextDir = dir ?? defaultDirs?.[key] ?? 'desc'
      commit({ key, dir: nextDir })
    },
    [commit, defaultDirs]
  )

  const toggleDir = useCallback(() => {
    setState((prev) => {
      const next: SortState<K> = { key: prev.key, dir: prev.dir === 'asc' ? 'desc' : 'asc' }
      if (persistKey) {
        savePersisted(persistKey, next)
      }
      return next
    })
  }, [persistKey])

  return {
    sortKey: state.key,
    sortDir: state.dir,
    toggleSort,
    setSort,
    toggleDir
  }
}

interface SortableHeaderProps<K extends string> {
  label: string
  sortKey: K
  activeKey: K
  dir: SortDir
  onSort: (key: K) => void
  align?: 'left' | 'right'
  className?: string
}

export function SortableHeader<K extends string>({
  label,
  sortKey,
  activeKey,
  dir,
  onSort,
  align = 'left',
  className = ''
}: SortableHeaderProps<K>) {
  const active = activeKey === sortKey
  const Icon = active ? (dir === 'asc' ? ArrowUp : ArrowDown) : ArrowUpDown
  const tip = active
    ? `按${label}${dir === 'asc' ? '升序，点击切换降序' : '降序，点击切换升序'}`
    : `点击按${label}排序`

  return (
    <button
      type="button"
      aria-pressed={active}
      title={tip}
      onClick={() => onSort(sortKey)}
      className={`group inline-flex min-w-0 items-center gap-1 rounded-xs py-0.5 text-2xs select-none transition-colors mg-focus whitespace-nowrap ${
        align === 'right' ? 'ml-auto justify-end' : 'justify-start'
      } ${
        active
          ? 'font-semibold text-ink-primary'
          : 'font-medium text-ink-tertiary hover:text-ink-primary'
      } ${className}`}
    >
      <span className="truncate">{label}</span>
      <Icon
        className={`h-3 w-3 shrink-0 transition-opacity ${
          active ? 'text-accent-ink opacity-100' : 'opacity-40 group-hover:opacity-80'
        }`}
        strokeWidth={1.75}
      />
    </button>
  )
}

interface TablePaginationProps {
  page: number
  totalPages: number
  totalItems: number
  startIndex: number
  endIndex: number
  onPageChange: (page: number) => void
  className?: string
  rightExtra?: ReactNode
}

export function TablePagination({
  page,
  totalPages,
  totalItems,
  startIndex,
  endIndex,
  onPageChange,
  className = '',
  rightExtra
}: TablePaginationProps) {
  return (
    <div
      className={`flex h-8 shrink-0 items-center justify-between gap-2 border-t border-line-hairline bg-chrome px-3 text-2xs ${className}`}
    >
      <span className="font-num text-ink-tertiary whitespace-nowrap">
        {totalItems === 0 ? '共 0 项' : `第 ${startIndex}–${endIndex} 项 · 共 ${totalItems} 项`}
      </span>
      <div className="flex shrink-0 items-center gap-1">
        {rightExtra}
        <Button
          size="sm"
          variant="ghost"
          disabled={page <= 1}
          onClick={() => onPageChange(Math.max(1, page - 1))}
        >
          <ChevronLeft className="h-3.5 w-3.5" strokeWidth={1.75} />
          上一页
        </Button>
        <span className="min-w-10 text-center font-num font-medium text-ink-secondary">
          {page} / {totalPages}
        </span>
        <Button
          size="sm"
          variant="ghost"
          disabled={page >= totalPages}
          onClick={() => onPageChange(Math.min(totalPages, page + 1))}
        >
          下一页
          <ChevronRight className="h-3.5 w-3.5" strokeWidth={1.75} />
        </Button>
      </div>
    </div>
  )
}

interface SearchInputProps {
  value: string
  onChange: (value: string) => void
  placeholder: string
  ariaLabel?: string
  className?: string
  inputClassName?: string
  dataViewSearch?: boolean
  onEnter?: () => void
}

export function SearchInput({
  value,
  onChange,
  placeholder,
  ariaLabel,
  className = '',
  inputClassName = '',
  dataViewSearch = false,
  onEnter
}: SearchInputProps) {
  return (
    <div className={`relative ${className}`}>
      <Search
        className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-ink-tertiary"
        strokeWidth={1.75}
      />
      <input
        type="text"
        data-view-search={dataViewSearch ? 'true' : undefined}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        onKeyDown={(e) => {
          if (e.key === 'Escape' && value) {
            e.preventDefault()
            e.stopPropagation()
            onChange('')
          } else if (e.key === 'Enter' && onEnter) {
            onEnter()
          }
        }}
        placeholder={placeholder}
        aria-label={ariaLabel ?? placeholder}
        className={`h-7 w-full rounded-sm border border-line bg-input pl-8 pr-7 text-xs text-ink-primary placeholder:text-ink-tertiary transition-colors hover:border-line-strong mg-focus ${inputClassName}`}
      />
      {value && (
        <button
          type="button"
          aria-label="清空搜索"
          title="清空搜索 (Esc)"
          onClick={() => onChange('')}
          className="absolute right-1.5 top-1/2 flex h-4 w-4 -translate-y-1/2 items-center justify-center rounded-xs text-ink-tertiary transition-colors hover:bg-hover hover:text-ink-primary mg-focus"
        >
          <X className="h-3 w-3" strokeWidth={1.75} />
        </button>
      )}
    </div>
  )
}
