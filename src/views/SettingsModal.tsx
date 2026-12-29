import { useEffect, useState } from 'react'
import * as Dialog from '@radix-ui/react-dialog'
import {
  Bell,
  CheckCircle2,
  Copy,
  Database,
  Download,
  Eye,
  EyeOff,
  ExternalLink,
  FolderOpen,
  Gauge,
  Palette,
  RefreshCw,
  RotateCcw,
  ShieldCheck,
  Trash2,
  X
} from 'lucide-react'
import { formatBytes } from '../lib/format'
import { copyPlainText, formatGlobalHotkeyLabel, OPEN_IN_FM_LABEL } from '../lib/platform'
import type {
  AppPreferences,
  HotUpdateCheckResult,
  HotUpdateManifest,
  HotUpdateStatus,
  SelfDiagnostics
} from '../lib/types'
import { Badge } from '../ui/Badge'
import { Button } from '../ui/Button'
import { ConfirmDialog } from '../ui/ConfirmDialog'
import { openContextMenu } from '../ui/ContextMenu'
import { DropdownSelect } from '../ui/DropdownSelect'
import { IconButton } from '../ui/IconButton'
import { Switch } from '../ui/Switch'

type SettingsCategory = 'appearance' | 'performance' | 'alerts' | 'storage'

const CATEGORIES: { id: SettingsCategory; label: string; title: string }[] = [
  { id: 'appearance', label: '外观与启动', title: '外观与启动' },
  { id: 'performance', label: '性能与功耗', title: '性能与功耗' },
  { id: 'alerts', label: '提醒与白名单', title: '提醒与白名单' },
  { id: 'storage', label: '存储与关于', title: '存储与关于' }
]

type UpdateUiState =
  | { phase: 'idle' }
  | { phase: 'checking' }
  | { phase: 'up_to_date'; result: HotUpdateCheckResult }
  | { phase: 'hot_available'; result: HotUpdateCheckResult; manifest: HotUpdateManifest }
  | { phase: 'full_required'; result: HotUpdateCheckResult }
  | { phase: 'applying'; targetVersion: string }
  | { phase: 'error'; message: string }

interface SettingsModalProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  prefs: AppPreferences
  diagnostics: SelfDiagnostics | null
  hotUpdateStatus: HotUpdateStatus | null
  launchAtLogin: boolean
  onSavePrefs: (next: AppPreferences) => Promise<void>
  onToggleLaunchAtLogin: (enabled: boolean) => Promise<void>
  onCheckHotUpdate: () => Promise<HotUpdateCheckResult>
  onApplyHotUpdate: (manifest: HotUpdateManifest) => Promise<HotUpdateStatus>
  onRollbackHotUpdate: () => Promise<HotUpdateStatus>
  onOpenReleasePage: (url: string) => Promise<void>
  onResetPrefs: () => Promise<void>
  onRevealPath: (path: string) => void
  onOpenAudit: () => void
  onNotify: (tone: 'ok' | 'danger' | 'info', text: string) => void
}

function CategoryIcon({ id, active }: { id: SettingsCategory; active: boolean }) {
  const cls = `h-4 w-4 shrink-0 ${active ? 'text-accent' : 'text-ink-tertiary'}`
  switch (id) {
    case 'appearance':
      return <Palette className={cls} strokeWidth={1.75} />
    case 'performance':
      return <Gauge className={cls} strokeWidth={1.75} />
    case 'alerts':
      return <Bell className={cls} strokeWidth={1.75} />
    case 'storage':
      return <Database className={cls} strokeWidth={1.75} />
  }
}

export function SettingsModal({
  open,
  onOpenChange,
  prefs,
  diagnostics,
  hotUpdateStatus,
  launchAtLogin,
  onSavePrefs,
  onToggleLaunchAtLogin,
  onCheckHotUpdate,
  onApplyHotUpdate,
  onRollbackHotUpdate,
  onOpenReleasePage,
  onResetPrefs,
  onRevealPath,
  onOpenAudit,
  onNotify
}: SettingsModalProps) {
  const [category, setCategory] = useState<SettingsCategory>('appearance')
  const [confirmReset, setConfirmReset] = useState(false)
  const [confirmRollback, setConfirmRollback] = useState(false)
  const [busyLogin, setBusyLogin] = useState(false)
  const [clashUrlDraft, setClashUrlDraft] = useState(prefs.clashControllerUrl ?? '')
  const [clashSecretDraft, setClashSecretDraft] = useState(prefs.clashControllerSecret ?? '')
  const [showClashSecret, setShowClashSecret] = useState(false)
  const [savingClash, setSavingClash] = useState(false)
  const [updateState, setUpdateState] = useState<UpdateUiState>({ phase: 'idle' })

  useEffect(() => {
    setClashUrlDraft(prefs.clashControllerUrl ?? '')
    setClashSecretDraft(prefs.clashControllerSecret ?? '')
  }, [prefs.clashControllerUrl, prefs.clashControllerSecret])

  const handleCheckUpdate = async () => {
    setUpdateState({ phase: 'checking' })
    try {
      const result = await onCheckHotUpdate()
      if (result.status === 'hot_available' && result.manifest) {
        setUpdateState({ phase: 'hot_available', result, manifest: result.manifest })
      } else if (result.status === 'full_required') {
        setUpdateState({ phase: 'full_required', result })
      } else {
        setUpdateState({ phase: 'up_to_date', result })
      }
    } catch (err) {
      const message =
        err && typeof err === 'object' && 'message' in err
          ? String((err as { message: unknown }).message)
          : String(err)
      setUpdateState({ phase: 'error', message })
    }
  }

  const handleApplyUpdate = async (manifest: HotUpdateManifest) => {
    setUpdateState({ phase: 'applying', targetVersion: manifest.version })
    try {
      await onApplyHotUpdate(manifest)
      onNotify('ok', `已更新至 v${manifest.version}，正在重载界面…`)
      window.setTimeout(() => {
        window.location.reload()
      }, 350)
    } catch (err) {
      const message =
        err && typeof err === 'object' && 'message' in err
          ? String((err as { message: unknown }).message)
          : String(err)
      setUpdateState({ phase: 'error', message })
    }
  }

  const handleRollbackBundle = async () => {
    try {
      await onRollbackHotUpdate()
      setConfirmRollback(false)
      onNotify('info', '已回滚至内置版本，正在重载界面…')
      window.setTimeout(() => {
        window.location.reload()
      }, 350)
    } catch (err) {
      const message =
        err && typeof err === 'object' && 'message' in err
          ? String((err as { message: unknown }).message)
          : String(err)
      onNotify('danger', message)
    }
  }

  const handleLaunchToggle = async (enabled: boolean) => {
    setBusyLogin(true)
    try {
      await onToggleLaunchAtLogin(enabled)
    } finally {
      setBusyLogin(false)
    }
  }

  const removeTrustedLabel = (label: string) => {
    void onSavePrefs({
      ...prefs,
      trustedLabels: prefs.trustedLabels.filter((item) => item !== label)
    })
  }

  const currentCat = CATEGORIES.find((c) => c.id === category) ?? CATEGORIES[0]

  return (
    <>
      <Dialog.Root open={open} onOpenChange={onOpenChange}>
        <Dialog.Portal>
          <Dialog.Overlay className="fixed inset-0 z-backdrop mg-backdrop mg-anim-fade" />
          <Dialog.Content
            className="mg-surface-modal fixed left-1/2 top-1/2 z-modal flex w-full max-w-3xl -translate-x-1/2 -translate-y-1/2 overflow-hidden outline-none mg-anim-dialog"
            style={{ height: 'min(520px, 84vh)' }}
          >
            <Dialog.Title className="sr-only">偏好设置</Dialog.Title>

            {/* Left Category Rail */}
            <div className="flex w-44 shrink-0 flex-col border-r border-line bg-sidebar select-none">
              <div className="px-4 pt-4 pb-3">
                <span className="text-sm font-semibold text-ink-primary">设置</span>
              </div>

              <nav className="flex-1 space-y-0.5 px-2.5" aria-label="设置分类">
                {CATEGORIES.map((item) => {
                  const active = category === item.id
                  return (
                    <button
                      key={item.id}
                      type="button"
                      role="tab"
                      aria-selected={active}
                      onClick={() => setCategory(item.id)}
                      className={`flex h-8 w-full items-center gap-2.5 rounded-sm px-2.5 text-xs transition-colors mg-focus ${
                        active
                          ? 'mg-nav-active text-ink-primary font-semibold'
                          : 'text-ink-secondary font-medium hover:bg-hover hover:text-ink-primary'
                      }`}
                    >
                      <CategoryIcon id={item.id} active={active} />
                      <span className="truncate">{item.label}</span>
                    </button>
                  )
                })}
              </nav>

              <div className="border-t border-line-hairline p-2.5">
                <Button
                  size="sm"
                  variant="ghost"
                  className="w-full justify-start text-ink-tertiary hover:text-ink-primary"
                  onClick={() => setConfirmReset(true)}
                >
                  <RotateCcw className="h-3.5 w-3.5" strokeWidth={1.75} />
                  恢复默认设置
                </Button>
              </div>
            </div>

            {/* Right Content Pane */}
            <div className="flex min-w-0 flex-1 flex-col bg-window">
              <div className="flex h-11 shrink-0 items-center justify-between border-b border-line px-5">
                <h2 className="text-sm font-semibold text-ink-primary">{currentCat.title}</h2>
                <IconButton label="关闭设置" onClick={() => onOpenChange(false)}>
                  <X className="h-4 w-4" strokeWidth={1.75} />
                </IconButton>
              </div>

              <div className="mg-scroll-pane flex-1 px-5 py-4 space-y-3">
                {category === 'appearance' && (
                  <div className="rounded-md border border-line bg-card divide-y divide-line-hairline px-3.5 text-xs">
                    <div className="flex items-center justify-between gap-4 py-3">
                      <div>
                        <div className="font-medium text-ink-primary">外观主题</div>
                        <div className="text-2xs text-ink-tertiary">
                          浅色瓷白与深色石墨，或跟随系统自动切换
                        </div>
                      </div>
                      <div
                        role="tablist"
                        aria-label="选择外观主题"
                        className="inline-flex shrink-0 items-center rounded-sm border border-line bg-segTrack p-0.5 text-2xs"
                      >
                        {(
                          [
                            ['light', '浅色'],
                            ['dark', '深色'],
                            ['auto', '跟随系统']
                          ] as const
                        ).map(([mode, label]) => (
                          <button
                            key={mode}
                            type="button"
                            role="tab"
                            aria-selected={prefs.theme === mode}
                            onClick={() => void onSavePrefs({ ...prefs, theme: mode })}
                            className={`rounded-xs px-2.5 py-1 font-medium transition-colors mg-focus ${
                              prefs.theme === mode
                                ? 'bg-segActive text-ink-primary shadow-sm'
                                : 'text-ink-tertiary hover:text-ink-primary'
                            }`}
                          >
                            {label}
                          </button>
                        ))}
                      </div>
                    </div>

                    <div className="flex items-center justify-between gap-4 py-3">
                      <div>
                        <div className="font-medium text-ink-primary">顶部菜单栏实时状态</div>
                        <div className="text-2xs text-ink-tertiary">
                          在菜单栏常驻显示 CPU、内存与电量
                        </div>
                      </div>
                      <Switch
                        label="切换菜单栏实时状态"
                        checked={prefs.showMenubarMetrics}
                        onChange={(showMenubarMetrics) =>
                          void onSavePrefs({ ...prefs, showMenubarMetrics })
                        }
                      />
                    </div>

                    <div className="flex items-center justify-between gap-4 py-3">
                      <div>
                        <div className="font-medium text-ink-primary">菜单栏显示模板</div>
                        <div className="text-2xs text-ink-tertiary">
                          按习惯自定义菜单栏显示的指标组合
                        </div>
                      </div>
                      <DropdownSelect
                        ariaLabel="选择菜单栏显示模板"
                        value={prefs.menubarStyle}
                        options={[
                          { value: 'compact', label: 'CPU · 内存 · 电量' },
                          { value: 'cpu_mem', label: '仅 CPU 与内存' },
                          { value: 'network', label: '实时网速 (↓ ↑)' },
                          { value: 'net_mode', label: '网络分流模式 (TUN / VPN / 直连)' },
                          { value: 'power', label: '电量与功耗 (W)' },
                          { value: 'icon_only', label: '仅显示图标' }
                        ]}
                        onChange={(menubarStyle) =>
                          void onSavePrefs({
                            ...prefs,
                            menubarStyle: menubarStyle as typeof prefs.menubarStyle
                          })
                        }
                      />
                    </div>

                    <div className="flex items-center justify-between gap-4 py-3">
                      <div>
                        <div className="font-medium text-ink-primary">全局唤起快捷键</div>
                        <div className="text-2xs text-ink-tertiary">
                          任意界面快速唤起或隐藏 MarkGuard 主窗
                        </div>
                      </div>
                      <DropdownSelect
                        ariaLabel="选择全局唤起快捷键"
                        value={prefs.globalHotkey}
                        options={[
                          { value: 'opt_shift_g', label: formatGlobalHotkeyLabel('opt_shift_g') },
                          { value: 'cmd_shift_m', label: formatGlobalHotkeyLabel('cmd_shift_m') },
                          { value: 'opt_space', label: formatGlobalHotkeyLabel('opt_space') },
                          { value: 'off', label: formatGlobalHotkeyLabel('off') }
                        ]}
                        onChange={(globalHotkey) =>
                          void onSavePrefs({
                            ...prefs,
                            globalHotkey: globalHotkey as typeof prefs.globalHotkey
                          })
                        }
                      />
                    </div>

                    <div className="flex items-center justify-between gap-4 py-3">
                      <div>
                        <div className="font-medium text-ink-primary">登录系统时自动启动</div>
                        <div className="text-2xs text-ink-tertiary">
                          开机登录后静默在菜单栏守护本机状态
                        </div>
                      </div>
                      <Switch
                        label="切换登录自动启动"
                        checked={launchAtLogin}
                        disabled={busyLogin}
                        onChange={(next) => void handleLaunchToggle(next)}
                      />
                    </div>

                    <div className="py-3 space-y-2">
                      <div>
                        <div className="font-medium text-ink-primary">
                          Clash / mihomo 本机只读控制接口（可选）
                        </div>
                        <div className="text-2xs text-ink-tertiary">
                          仅允许连接本机回环地址（如 http://127.0.0.1:9090），用于在「分流诊断」查看实时命中规则与出口节点；留空自动探测
                        </div>
                      </div>
                      <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                        <input
                          type="text"
                          value={clashUrlDraft}
                          onChange={(e) => setClashUrlDraft(e.target.value)}
                          placeholder="http://127.0.0.1:9090（留空自动探测）"
                          className="h-7 w-full rounded-sm border border-line bg-input px-2.5 font-mono-code text-xs text-ink-primary placeholder:text-ink-tertiary mg-focus focus:border-accent"
                        />
                        <div className="flex items-center gap-1">
                          <input
                            type={showClashSecret ? 'text' : 'password'}
                            value={clashSecretDraft}
                            onChange={(e) => setClashSecretDraft(e.target.value)}
                            placeholder="本机 Secret（如无鉴权可留空）"
                            className="h-7 w-full rounded-sm border border-line bg-input px-2.5 font-mono-code text-xs text-ink-primary placeholder:text-ink-tertiary mg-focus focus:border-accent"
                          />
                          <IconButton
                            label={showClashSecret ? '隐藏密钥' : '显示密钥'}
                            onClick={() => setShowClashSecret((v) => !v)}
                          >
                            {showClashSecret ? (
                              <EyeOff className="h-3.5 w-3.5" strokeWidth={1.75} />
                            ) : (
                              <Eye className="h-3.5 w-3.5" strokeWidth={1.75} />
                            )}
                          </IconButton>
                        </div>
                      </div>
                      <div className="flex items-center justify-end gap-2">
                        {(clashUrlDraft || clashSecretDraft) && (
                          <Button
                            size="sm"
                            variant="ghost"
                            disabled={savingClash}
                            onClick={async () => {
                              setSavingClash(true)
                              try {
                                setClashUrlDraft('')
                                setClashSecretDraft('')
                                await onSavePrefs({
                                  ...prefs,
                                  clashControllerUrl: '',
                                  clashControllerSecret: ''
                                })
                                onNotify('ok', '已清空代理控制接口配置')
                              } finally {
                                setSavingClash(false)
                              }
                            }}
                          >
                            清空
                          </Button>
                        )}
                        <Button
                          size="sm"
                          variant="secondary"
                          disabled={savingClash}
                          onClick={async () => {
                            setSavingClash(true)
                            try {
                              await onSavePrefs({
                                ...prefs,
                                clashControllerUrl: clashUrlDraft.trim(),
                                clashControllerSecret: clashSecretDraft.trim()
                              })
                              onNotify('ok', '已保存本机代理控制接口设置')
                            } finally {
                              setSavingClash(false)
                            }
                          }}
                        >
                          保存控制接口
                        </Button>
                      </div>
                    </div>
                  </div>
                )}

                {category === 'performance' && (
                  <div className="rounded-md border border-line bg-card divide-y divide-line-hairline px-3.5 text-xs">
                    <div className="flex items-center justify-between gap-4 py-3">
                      <div>
                        <div className="font-medium text-ink-primary">采集功耗模式</div>
                        <div className="text-2xs text-ink-tertiary">
                          极致节能模式在窗口失焦或隐藏后自动停采，CPU 趋近 0%
                        </div>
                      </div>
                      <DropdownSelect
                        ariaLabel="选择功耗模式"
                        value={prefs.powerMode}
                        options={[
                          { value: 'eco', label: '极致节能（推荐）' },
                          { value: 'balanced', label: '均衡实时' }
                        ]}
                        onChange={(powerMode) => void onSavePrefs({ ...prefs, powerMode })}
                      />
                    </div>

                    <div className="flex items-center justify-between gap-4 py-3">
                      <div>
                        <div className="font-medium text-ink-primary">前台刷新频率</div>
                        <div className="text-2xs text-ink-tertiary">
                          仅在主窗口处于前台可见时生效
                        </div>
                      </div>
                      <DropdownSelect
                        ariaLabel="选择刷新频率"
                        value={String(prefs.pollIntervalSec)}
                        options={[
                          { value: '2', label: '每 2 秒' },
                          { value: '3', label: '每 3 秒' },
                          { value: '5', label: '每 5 秒' },
                          { value: '10', label: '每 10 秒' }
                        ]}
                        onChange={(val) =>
                          void onSavePrefs({ ...prefs, pollIntervalSec: Number(val) })
                        }
                      />
                    </div>
                  </div>
                )}

                {category === 'alerts' && (
                  <>
                    <div className="rounded-md border border-line bg-card divide-y divide-line-hairline px-3.5 text-xs">
                      <div className="flex items-center justify-between gap-4 py-3">
                        <div>
                          <div className="font-medium text-ink-primary">本机健康提醒</div>
                          <div className="text-2xs text-ink-tertiary">
                            磁盘不足、内存紧张或低电量时本地记录提醒
                          </div>
                        </div>
                        <Switch
                          label="切换本机健康提醒"
                          checked={prefs.healthAlertsEnabled}
                          onChange={(healthAlertsEnabled) =>
                            void onSavePrefs({ ...prefs, healthAlertsEnabled })
                          }
                        />
                      </div>

                      <div className="flex items-center justify-between gap-4 py-3">
                        <div>
                          <div className="font-medium text-ink-primary">系统弹窗通知</div>
                          <div className="text-2xs text-ink-tertiary">
                            异常启动项、上传超阈值或健康告警时推送原生通知
                          </div>
                        </div>
                        <Switch
                          label="切换系统弹窗通知"
                          checked={prefs.desktopNotificationsEnabled}
                          onChange={(desktopNotificationsEnabled) =>
                            void onSavePrefs({ ...prefs, desktopNotificationsEnabled })
                          }
                        />
                      </div>

                      <div className="flex items-center justify-between gap-4 py-3">
                        <div>
                          <div className="font-medium text-ink-primary">隔离箱久存提醒</div>
                          <div className="text-2xs text-ink-tertiary">
                            仅提醒确认，绝不会自动删除任何文件
                          </div>
                        </div>
                        <DropdownSelect
                          ariaLabel="选择隔离箱久存提醒周期"
                          value={String(prefs.quarantineRemindDays)}
                          options={[
                            { value: '0', label: '关闭提醒' },
                            { value: '14', label: '超过 14 天' },
                            { value: '30', label: '超过 30 天' },
                            { value: '60', label: '超过 60 天' }
                          ]}
                          onChange={(val) =>
                            void onSavePrefs({ ...prefs, quarantineRemindDays: Number(val) })
                          }
                        />
                      </div>

                      <div className="flex items-center justify-between gap-4 py-3">
                        <div>
                          <div className="font-medium text-ink-primary">低磁盘空间阈值</div>
                          <div className="text-2xs text-ink-tertiary">
                            可用空间低于该值时提醒（6 小时冷却）
                          </div>
                        </div>
                        <DropdownSelect
                          ariaLabel="选择低磁盘空间告警阈值"
                          value={String(prefs.lowDiskAlertGb)}
                          options={[
                            { value: '10', label: '低于 10 GB' },
                            { value: '15', label: '低于 15 GB' },
                            { value: '25', label: '低于 25 GB' },
                            { value: '50', label: '低于 50 GB' }
                          ]}
                          onChange={(val) =>
                            void onSavePrefs({ ...prefs, lowDiskAlertGb: Number(val) })
                          }
                        />
                      </div>

                      <div className="flex items-center justify-between gap-4 py-3">
                        <div>
                          <div className="font-medium text-ink-primary">异常上传流量阈值</div>
                          <div className="text-2xs text-ink-tertiary">
                            标记持续向公网发送大量数据的后台应用
                          </div>
                        </div>
                        <DropdownSelect
                          ariaLabel="选择异常上传流量阈值"
                          value={String(prefs.uploadAlertMbPerMin)}
                          options={[
                            { value: '5', label: '5 MB / 分钟' },
                            { value: '10', label: '10 MB / 分钟' },
                            { value: '25', label: '25 MB / 分钟' },
                            { value: '50', label: '50 MB / 分钟' }
                          ]}
                          onChange={(val) =>
                            void onSavePrefs({ ...prefs, uploadAlertMbPerMin: Number(val) })
                          }
                        />
                      </div>

                      <div className="flex items-center justify-between gap-4 py-3">
                        <div>
                          <div className="font-medium text-ink-primary">新增启动项监测</div>
                          <div className="text-2xs text-ink-tertiary">
                            每分钟比对一次清单，新增启动项写入变更记录
                          </div>
                        </div>
                        <Switch
                          label="切换新增启动项监测"
                          checked={prefs.sentinelEnabled}
                          onChange={(sentinelEnabled) =>
                            void onSavePrefs({ ...prefs, sentinelEnabled })
                          }
                        />
                      </div>
                    </div>

                    <div className="rounded-md border border-line bg-card px-3.5 py-3 space-y-2">
                      <div className="flex items-center gap-1.5 text-xs font-medium text-ink-primary">
                        <ShieldCheck className="h-3.5 w-3.5 text-ink-tertiary" strokeWidth={1.75} />
                        可信启动项白名单
                        <Badge tone="neutral" className="font-num">
                          {prefs.trustedLabels.length}
                        </Badge>
                      </div>
                      {prefs.trustedLabels.length === 0 ? (
                        <div className="text-2xs text-ink-tertiary">
                          暂无白名单项，可在「应用与启动项」中将本人自用脚本加入信任。
                        </div>
                      ) : (
                        <div className="divide-y divide-line-hairline">
                          {prefs.trustedLabels.map((label) => (
                            <div
                              key={label}
                              onContextMenu={(e) =>
                                openContextMenu(e, [
                                  {
                                    id: 'copy-trusted-label',
                                    label: '复制白名单标识',
                                    icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                    onSelect: () =>
                                      void copyPlainText(label).then((ok) =>
                                        onNotify(
                                          ok ? 'ok' : 'danger',
                                          ok ? '已复制白名单标识' : '复制失败'
                                        )
                                      )
                                  },
                                  ...(prefs.trustedLabels.length > 1
                                    ? [
                                        {
                                          id: 'copy-all-trusted-labels',
                                          label: `复制全部白名单 (${prefs.trustedLabels.length})`,
                                          icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                          onSelect: () =>
                                            void copyPlainText(prefs.trustedLabels.join('\n')).then(
                                              (ok) =>
                                                onNotify(
                                                  ok ? 'ok' : 'danger',
                                                  ok ? '已复制全部白名单标识' : '复制失败'
                                                )
                                            )
                                        }
                                      ]
                                    : []),
                                  { type: 'separator' },
                                  {
                                    id: 'remove-trusted-label',
                                    label: '移出信任白名单',
                                    icon: <Trash2 className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                    tone: 'danger',
                                    onSelect: () => removeTrustedLabel(label)
                                  }
                                ])
                              }
                              className="flex items-center justify-between gap-2 py-1.5 text-2xs hover:bg-hover transition-colors"
                            >
                              <span className="truncate font-mono-code text-ink-secondary">
                                {label}
                              </span>
                              <Button
                                size="sm"
                                variant="ghost"
                                onClick={() => removeTrustedLabel(label)}
                              >
                                <Trash2 className="h-3 w-3 text-ink-tertiary" strokeWidth={1.75} />
                                移出
                              </Button>
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
                  </>
                )}

                {category === 'storage' && (
                  <>
                    {diagnostics ? (
                      <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-3 text-xs font-num">
                        <div className="rounded-md border border-line bg-card px-3 py-2.5">
                          <div className="text-2xs text-ink-tertiary">版本与系统</div>
                          <div className="mt-1 font-medium text-ink-primary">
                            v{diagnostics.version} · {diagnostics.osInfo}
                          </div>
                        </div>
                        <div className="rounded-md border border-line bg-card px-3 py-2.5">
                          <div className="text-2xs text-ink-tertiary">自身内存占用</div>
                          <div className="mt-1 font-medium text-ink-primary">
                            {formatBytes(diagnostics.selfMemoryBytes)}
                          </div>
                        </div>
                        <div className="rounded-md border border-line bg-card px-3 py-2.5">
                          <div className="text-2xs text-ink-tertiary">本地数据库</div>
                          <div className="mt-1 flex items-center gap-1 font-medium text-ink-primary">
                            {diagnostics.dbIntegrityOk && (
                              <CheckCircle2 className="h-3.5 w-3.5 text-ok" strokeWidth={2} />
                            )}
                            {formatBytes(diagnostics.dbSizeBytes)}
                          </div>
                        </div>
                        <div className="rounded-md border border-line bg-card px-3 py-2.5">
                          <div className="text-2xs text-ink-tertiary">隔离箱占用</div>
                          <div className="mt-1 font-medium text-ink-primary">
                            {diagnostics.quarantineCount} 项 ·{' '}
                            {formatBytes(diagnostics.quarantineSizeBytes)}
                          </div>
                        </div>
                        <div className="rounded-md border border-line bg-card px-3 py-2.5">
                          <div className="text-2xs text-ink-tertiary">采集方式</div>
                          <div className="mt-1 font-medium text-ok">原生接口 · 低功耗</div>
                        </div>
                        <div className="rounded-md border border-line bg-card px-3 py-2.5">
                          <div className="text-2xs text-ink-tertiary">隐私保护</div>
                          <div className="mt-1 font-medium text-ok">纯本地 · 不联网</div>
                        </div>
                      </div>
                    ) : (
                      <div className="py-4 text-xs text-ink-tertiary">正在读取诊断信息…</div>
                    )}

                    {diagnostics && (
                      <div
                        onContextMenu={(e) =>
                          openContextMenu(e, [
                            {
                              id: 'upd-check-ctx',
                              label: '立即检查更新',
                              icon: <RefreshCw className="h-3.5 w-3.5" strokeWidth={1.75} />,
                              tone: 'accent',
                              disabled:
                                updateState.phase === 'checking' || updateState.phase === 'applying',
                              onSelect: () => void handleCheckUpdate()
                            },
                            {
                              id: 'upd-copy-ver',
                              label: `复制版本号 v${hotUpdateStatus?.activeVersion ?? diagnostics.version}`,
                              icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                              onSelect: () =>
                                void copyPlainText(
                                  `MarkGuard v${hotUpdateStatus?.activeVersion ?? diagnostics.version} (${diagnostics.osInfo})`
                                ).then((ok) =>
                                  onNotify(ok ? 'ok' : 'danger', ok ? '已复制版本信息' : '复制失败')
                                )
                            },
                            ...(hotUpdateStatus?.usingHotBundle
                              ? [
                                  { type: 'separator' as const },
                                  {
                                    id: 'upd-rollback-ctx',
                                    label: '回滚到内置版本',
                                    icon: <RotateCcw className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                    tone: 'warn' as const,
                                    disabled: updateState.phase === 'applying',
                                    onSelect: () => setConfirmRollback(true)
                                  }
                                ]
                              : [])
                          ])
                        }
                        className="rounded-md border border-line bg-card px-3.5 py-3 space-y-2.5 text-xs"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex items-center gap-2 min-w-0">
                            <span className="font-medium text-ink-primary">应用热更新</span>
                            <span className="font-num text-ink-secondary">
                              v{hotUpdateStatus?.activeVersion ?? diagnostics.version}
                            </span>
                            <Badge tone={hotUpdateStatus?.usingHotBundle ? 'accent' : 'neutral'}>
                              {hotUpdateStatus?.usingHotBundle ? '热更新生效中' : '内置版本'}
                            </Badge>
                          </div>
                          <div className="flex items-center gap-1.5">
                            {hotUpdateStatus?.usingHotBundle && (
                              <Button
                                size="sm"
                                variant="ghost"
                                disabled={updateState.phase === 'applying'}
                                onClick={() => setConfirmRollback(true)}
                              >
                                <RotateCcw className="h-3.5 w-3.5" strokeWidth={1.75} />
                                回滚内置版本
                              </Button>
                            )}
                            <Button
                              size="sm"
                              variant="secondary"
                              disabled={
                                updateState.phase === 'checking' || updateState.phase === 'applying'
                              }
                              onClick={() => void handleCheckUpdate()}
                            >
                              <RefreshCw
                                className={`h-3.5 w-3.5 ${
                                  updateState.phase === 'checking' ? 'animate-spin' : ''
                                }`}
                                strokeWidth={1.75}
                              />
                              {updateState.phase === 'checking' ? '检查中…' : '检查更新'}
                            </Button>
                          </div>
                        </div>

                        <div className="text-2xs text-ink-tertiary">
                          仅在手动点击「检查更新」时访问 Gitee Releases，默认保持纯本地零外联。热更新包经 Ed25519 签名校验，不改动系统应用签名。
                        </div>

                        {updateState.phase === 'up_to_date' && (
                          <div className="rounded-sm border border-line-hairline bg-stage px-2.5 py-2 text-2xs text-ink-secondary flex items-center justify-between gap-2">
                            <span>
                              {updateState.result.notes || `当前 v${updateState.result.currentVersion} 已是最新版本`}
                            </span>
                            <Badge tone="safe">已最新</Badge>
                          </div>
                        )}

                        {updateState.phase === 'hot_available' && (
                          <div className="rounded-sm border border-accent-bd bg-accent-soft px-3 py-2.5 space-y-2">
                            <div className="flex items-center justify-between gap-2">
                              <div className="font-medium text-ink-primary font-num">
                                发现热更新 v{updateState.result.latestVersion}
                                {updateState.result.bundleSize
                                  ? ` · ${formatBytes(updateState.result.bundleSize)}`
                                  : ''}
                              </div>
                              <Button
                                size="sm"
                                variant="primary"
                                onClick={() => void handleApplyUpdate(updateState.manifest)}
                              >
                                <Download className="h-3.5 w-3.5" strokeWidth={1.75} />
                                立即热更新
                              </Button>
                            </div>
                            {updateState.result.notes && (
                              <div className="text-2xs text-ink-secondary whitespace-pre-line">
                                {updateState.result.notes}
                              </div>
                            )}
                          </div>
                        )}

                        {updateState.phase === 'applying' && (
                          <div className="rounded-sm border border-accent-bd bg-accent-soft px-3 py-2 text-2xs text-ink-primary font-num">
                            正在下载并校验 Ed25519 签名（v{updateState.targetVersion}）…
                          </div>
                        )}

                        {updateState.phase === 'full_required' && (
                          <div className="rounded-sm border border-warn-bd bg-warn-soft px-3 py-2.5 space-y-2">
                            <div className="flex items-center justify-between gap-2">
                              <div className="text-ink-primary font-medium font-num">
                                发现主版本 v{updateState.result.latestVersion}（需安装完整更新包）
                              </div>
                              {updateState.result.releaseUrl && (
                                <Button
                                  size="sm"
                                  variant="secondary"
                                  onClick={() => {
                                    if (updateState.result.releaseUrl) {
                                      void onOpenReleasePage(updateState.result.releaseUrl)
                                    }
                                  }}
                                >
                                  <ExternalLink className="h-3.5 w-3.5" strokeWidth={1.75} />
                                  前往下载页面
                                </Button>
                              )}
                            </div>
                            {updateState.result.notes && (
                              <div className="text-2xs text-ink-secondary whitespace-pre-line">
                                {updateState.result.notes}
                              </div>
                            )}
                          </div>
                        )}

                        {updateState.phase === 'error' && (
                          <div className="rounded-sm border border-danger-bd bg-danger-soft px-3 py-2 text-2xs text-danger">
                            {updateState.message}
                          </div>
                        )}
                      </div>
                    )}

                    {diagnostics && (
                      <div className="rounded-md border border-line bg-card divide-y divide-line-hairline px-3.5">
                        <div
                          onContextMenu={(e) =>
                            openContextMenu(e, [
                              {
                                id: 'set-reveal-db',
                                label: OPEN_IN_FM_LABEL,
                                icon: <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                tone: 'accent',
                                onSelect: () => onRevealPath(diagnostics.dbPath)
                              },
                              {
                                id: 'set-copy-db',
                                label: '复制数据库路径',
                                icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                onSelect: () =>
                                  void copyPlainText(diagnostics.dbPath).then((ok) =>
                                    onNotify(ok ? 'ok' : 'danger', ok ? '已复制数据库路径' : '复制失败')
                                  )
                              }
                            ])
                          }
                          className="flex items-center justify-between gap-3 py-3"
                        >
                          <div className="min-w-0">
                            <div className="text-xs font-medium text-ink-primary">数据库文件</div>
                            <div className="truncate font-mono-code text-2xs text-ink-tertiary select-all">
                              {diagnostics.dbPath}
                            </div>
                          </div>
                          <Button
                            size="sm"
                            variant="secondary"
                            onClick={() => onRevealPath(diagnostics.dbPath)}
                          >
                            <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.75} />
                            {OPEN_IN_FM_LABEL}
                          </Button>
                        </div>

                        <div
                          onContextMenu={(e) =>
                            openContextMenu(e, [
                              {
                                id: 'set-reveal-qdir',
                                label: OPEN_IN_FM_LABEL,
                                icon: <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                tone: 'accent',
                                onSelect: () => onRevealPath(diagnostics.quarantineDir)
                              },
                              {
                                id: 'set-open-audit',
                                label: '前往隔离箱记录',
                                icon: <RotateCcw className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                onSelect: () => {
                                  onOpenChange(false)
                                  onOpenAudit()
                                }
                              },
                              {
                                id: 'set-copy-qdir',
                                label: '复制隔离箱路径',
                                icon: <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />,
                                onSelect: () =>
                                  void copyPlainText(diagnostics.quarantineDir).then((ok) =>
                                    onNotify(ok ? 'ok' : 'danger', ok ? '已复制隔离箱路径' : '复制失败')
                                  )
                              }
                            ])
                          }
                          className="flex items-center justify-between gap-3 py-3"
                        >
                          <div className="min-w-0">
                            <div className="text-xs font-medium text-ink-primary">隔离箱目录</div>
                            <div className="truncate font-mono-code text-2xs text-ink-tertiary select-all">
                              {diagnostics.quarantineDir}
                            </div>
                          </div>
                          <div className="flex shrink-0 items-center gap-1.5">
                            <Button
                              size="sm"
                              variant="ghost"
                              onClick={() => {
                                onOpenChange(false)
                                onOpenAudit()
                              }}
                            >
                              查看记录
                            </Button>
                            <Button
                              size="sm"
                              variant="secondary"
                              onClick={() => onRevealPath(diagnostics.quarantineDir)}
                            >
                              <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.75} />
                              {OPEN_IN_FM_LABEL}
                            </Button>
                          </div>
                        </div>
                      </div>
                    )}
                  </>
                )}
              </div>
            </div>
          </Dialog.Content>
        </Dialog.Portal>
      </Dialog.Root>

      <ConfirmDialog
        open={confirmReset}
        title="确认恢复默认设置"
        description="将把外观主题、刷新频率、功耗模式和告警阈值重置为初始默认值，不会删除隔离箱文件。"
        confirmLabel="恢复默认"
        onConfirm={async () => {
          await onResetPrefs()
          setConfirmReset(false)
        }}
        onCancel={() => setConfirmReset(false)}
      />

      <ConfirmDialog
        open={confirmRollback}
        title="确认回滚至内置版本"
        description="将停用当前加载的热更新前端资源包，并立即重载恢复为安装包自带的内置界面。"
        confirmLabel="立即回滚"
        onConfirm={handleRollbackBundle}
        onCancel={() => setConfirmRollback(false)}
      />
    </>
  )
}
