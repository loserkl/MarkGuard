import { useState } from 'react'
import {
  Bell,
  CheckCircle2,
  Database,
  FolderOpen,
  Gauge,
  Palette,
  RotateCcw,
  ShieldCheck,
  Trash2
} from 'lucide-react'
import { formatBytes } from '../lib/format'
import type { AppPreferences, SelfDiagnostics } from '../lib/types'
import { Badge } from '../ui/Badge'
import { Button } from '../ui/Button'
import { ConfirmDialog } from '../ui/ConfirmDialog'
import { DropdownSelect } from '../ui/DropdownSelect'
import { Switch } from '../ui/Switch'

interface SettingsViewProps {
  prefs: AppPreferences
  diagnostics: SelfDiagnostics | null
  launchAtLogin: boolean
  onSavePrefs: (next: AppPreferences) => Promise<void>
  onToggleLaunchAtLogin: (enabled: boolean) => Promise<void>
  onResetPrefs: () => Promise<void>
  onRevealPath: (path: string) => void
  onOpenAudit: () => void
}

export function SettingsView({
  prefs,
  diagnostics,
  launchAtLogin,
  onSavePrefs,
  onToggleLaunchAtLogin,
  onResetPrefs,
  onRevealPath,
  onOpenAudit
}: SettingsViewProps) {
  const [confirmReset, setConfirmReset] = useState(false)
  const [busyLogin, setBusyLogin] = useState(false)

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

  return (
    <div className="mg-scroll-pane h-full mg-stage-canvas">
      <div className="w-full max-w-4xl px-5 py-4 space-y-4">
        <div className="flex items-end justify-between gap-3">
          <div>
            <h1 className="font-display text-xl font-semibold text-ink-primary">设置</h1>
            <p className="mt-0.5 text-xs text-ink-tertiary">
              管理外观主题、低功耗策略、本机提醒阈值、开机自启与本地数据目录
            </p>
          </div>
          <Button size="sm" variant="secondary" onClick={() => setConfirmReset(true)}>
            <RotateCcw className="h-3.5 w-3.5" strokeWidth={1.75} />
            恢复默认设置
          </Button>
        </div>

        {/* Section 1: Appearance & Menu Bar */}
        <section className="mg-card p-4 space-y-3.5">
          <div className="flex items-center gap-2 border-b border-line-hairline pb-2.5">
            <Palette className="h-4 w-4 text-ink-secondary" strokeWidth={1.75} />
            <h2 className="text-sm font-semibold text-ink-primary">外观与启动</h2>
          </div>

          <div className="divide-y divide-line-hairline text-xs">
            <div className="flex flex-wrap items-center justify-between gap-3 pb-3">
              <div>
                <div className="font-medium text-ink-primary">外观主题</div>
                <div className="text-2xs text-ink-tertiary">
                  浅色瓷白与深色石墨双主题，也可自动跟随 macOS 系统外观
                </div>
              </div>
              <div
                role="tablist"
                aria-label="选择外观主题"
                className="inline-flex items-center rounded-sm border border-line bg-segTrack p-0.5 text-xs"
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
                    className={`rounded-xs px-3 py-1 font-medium transition-colors mg-focus ${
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

            <div className="flex items-center justify-between gap-3 py-3">
              <div>
                <div className="font-medium text-ink-primary">顶部菜单栏实时状态</div>
                <div className="text-2xs text-ink-tertiary">
                  在 macOS 菜单栏常驻显示 CPU、物理内存与电量；关闭后隐藏窗口进入深度休眠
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

            <div className="flex items-center justify-between gap-3 pt-3">
              <div>
                <div className="font-medium text-ink-primary">登录系统时自动启动</div>
                <div className="text-2xs text-ink-tertiary">
                  通过用户级 LaunchAgent 在登录时静默守护本机健康与启动项变更
                </div>
              </div>
              <Switch
                label="切换登录自动启动"
                checked={launchAtLogin}
                disabled={busyLogin}
                onChange={(next) => void handleLaunchToggle(next)}
              />
            </div>
          </div>
        </section>

        {/* Section 2: Performance & Power */}
        <section className="mg-card p-4 space-y-3.5">
          <div className="flex items-center gap-2 border-b border-line-hairline pb-2.5">
            <Gauge className="h-4 w-4 text-ink-secondary" strokeWidth={1.75} />
            <h2 className="text-sm font-semibold text-ink-primary">性能与功耗</h2>
          </div>

          <div className="divide-y divide-line-hairline text-xs">
            <div className="flex items-center justify-between gap-3 pb-3">
              <div>
                <div className="font-medium text-ink-primary">采集功耗模式</div>
                <div className="text-2xs text-ink-tertiary">
                  极致节能模式在窗口失焦或隐藏至菜单栏后自动停采，后台 CPU 占用趋近于 0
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

            <div className="flex items-center justify-between gap-3 pt-3">
              <div>
                <div className="font-medium text-ink-primary">前台刷新频率</div>
                <div className="text-2xs text-ink-tertiary">
                  仅在主窗口处于前台可见状态时生效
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
        </section>

        {/* Section 3: Health Alerts & Trusted Startup List */}
        <section className="mg-card p-4 space-y-3.5">
          <div className="flex items-center gap-2 border-b border-line-hairline pb-2.5">
            <Bell className="h-4 w-4 text-ink-secondary" strokeWidth={1.75} />
            <h2 className="text-sm font-semibold text-ink-primary">健康提醒与监控</h2>
          </div>

          <div className="divide-y divide-line-hairline text-xs">
            <div className="flex items-center justify-between gap-3 pb-3">
              <div>
                <div className="font-medium text-ink-primary">本机健康提醒</div>
                <div className="text-2xs text-ink-tertiary">
                  磁盘空间不足、内存压力紧张或电池低电量时在本地记录提醒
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

            <div className="flex items-center justify-between gap-3 py-3">
              <div>
                <div className="font-medium text-ink-primary">低磁盘空间告警阈值</div>
                <div className="text-2xs text-ink-tertiary">
                  可用空间低于该值时提醒清理（6 小时冷却避免打扰）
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

            <div className="flex items-center justify-between gap-3 py-3">
              <div>
                <div className="font-medium text-ink-primary">异常上传流量阈值</div>
                <div className="text-2xs text-ink-tertiary">
                  用于标记持续向公网发送大量数据的后台应用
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

            <div className="flex items-center justify-between gap-3 py-3">
              <div>
                <div className="font-medium text-ink-primary">新增启动项监测</div>
                <div className="text-2xs text-ink-tertiary">
                  每分钟比对开机启动项清单，发现新增项时写入变更记录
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

            <div className="pt-3 space-y-2">
              <div className="flex items-center justify-between">
                <div className="font-medium text-ink-primary flex items-center gap-1.5">
                  <ShieldCheck className="h-3.5 w-3.5 text-ink-tertiary" strokeWidth={1.75} />
                  可信启动项白名单
                  <Badge tone="neutral" className="font-num">
                    {prefs.trustedLabels.length}
                  </Badge>
                </div>
              </div>
              {prefs.trustedLabels.length === 0 ? (
                <div className="rounded-sm border border-line-hairline bg-chrome px-3 py-2.5 text-2xs text-ink-tertiary">
                  暂无白名单项。你可以在「应用与启动项」中对本人自用的未签名脚本点击「加入信任」。
                </div>
              ) : (
                <div className="divide-y divide-line-hairline rounded-sm border border-line bg-chrome px-3">
                  {prefs.trustedLabels.map((label) => (
                    <div
                      key={label}
                      className="flex items-center justify-between gap-2 py-2 text-2xs"
                    >
                      <span className="truncate font-mono-code text-ink-secondary">{label}</span>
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
          </div>
        </section>

        {/* Section 4: Data Directories & About */}
        <section className="mg-card p-4 space-y-3.5">
          <div className="flex items-center justify-between gap-2 border-b border-line-hairline pb-2.5">
            <div className="flex items-center gap-2">
              <Database className="h-4 w-4 text-ink-secondary" strokeWidth={1.75} />
              <h2 className="text-sm font-semibold text-ink-primary">数据存储与关于</h2>
            </div>
            <Button size="sm" variant="ghost" onClick={onOpenAudit}>
              打开隔离箱
            </Button>
          </div>

          {diagnostics ? (
            <div className="space-y-3 text-xs font-num">
              <div className="grid grid-cols-2 gap-3 sm:grid-cols-3">
                <div className="rounded-sm border border-line-hairline bg-chrome px-3 py-2">
                  <div className="text-2xs text-ink-tertiary">版本与系统</div>
                  <div className="mt-0.5 font-medium text-ink-primary">
                    v{diagnostics.version} · {diagnostics.osInfo}
                  </div>
                </div>
                <div className="rounded-sm border border-line-hairline bg-chrome px-3 py-2">
                  <div className="text-2xs text-ink-tertiary">自身内存占用</div>
                  <div className="mt-0.5 font-medium text-ink-primary">
                    {formatBytes(diagnostics.selfMemoryBytes)}
                  </div>
                </div>
                <div className="rounded-sm border border-line-hairline bg-chrome px-3 py-2">
                  <div className="text-2xs text-ink-tertiary">本地数据库</div>
                  <div className="mt-0.5 flex items-center gap-1 font-medium text-ink-primary">
                    {diagnostics.dbIntegrityOk && (
                      <CheckCircle2 className="h-3.5 w-3.5 text-ok" strokeWidth={2} />
                    )}
                    {formatBytes(diagnostics.dbSizeBytes)}
                  </div>
                </div>
                <div className="rounded-sm border border-line-hairline bg-chrome px-3 py-2">
                  <div className="text-2xs text-ink-tertiary">隔离箱占用</div>
                  <div className="mt-0.5 font-medium text-ink-primary">
                    {diagnostics.quarantineCount} 项 · {formatBytes(diagnostics.quarantineSizeBytes)}
                  </div>
                </div>
                <div className="rounded-sm border border-line-hairline bg-chrome px-3 py-2">
                  <div className="text-2xs text-ink-tertiary">采集引擎</div>
                  <div className="mt-0.5 font-medium text-ok">原生 FFI（零子进程低功耗）</div>
                </div>
                <div className="rounded-sm border border-line-hairline bg-chrome px-3 py-2">
                  <div className="text-2xs text-ink-tertiary">隐私与遥测</div>
                  <div className="mt-0.5 font-medium text-ok">纯本地运行 · 零外联上报</div>
                </div>
              </div>

              <div className="space-y-2 pt-1">
                <div className="flex items-center justify-between gap-2 rounded-sm border border-line bg-subtle px-3 py-2">
                  <div className="min-w-0">
                    <div className="text-2xs text-ink-tertiary">数据库文件</div>
                    <div className="truncate font-mono-code text-2xs text-ink-secondary select-all">
                      {diagnostics.dbPath}
                    </div>
                  </div>
                  <Button
                    size="sm"
                    variant="secondary"
                    onClick={() => onRevealPath(diagnostics.dbPath)}
                  >
                    <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.75} />
                    访达打开
                  </Button>
                </div>

                <div className="flex items-center justify-between gap-2 rounded-sm border border-line bg-subtle px-3 py-2">
                  <div className="min-w-0">
                    <div className="text-2xs text-ink-tertiary">隔离箱目录</div>
                    <div className="truncate font-mono-code text-2xs text-ink-secondary select-all">
                      {diagnostics.quarantineDir}
                    </div>
                  </div>
                  <Button
                    size="sm"
                    variant="secondary"
                    onClick={() => onRevealPath(diagnostics.quarantineDir)}
                  >
                    <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.75} />
                    访达打开
                  </Button>
                </div>
              </div>
            </div>
          ) : (
            <div className="py-4 text-xs text-ink-tertiary">正在读取诊断信息…</div>
          )}
        </section>
      </div>

      <ConfirmDialog
        open={confirmReset}
        title="确认恢复默认设置"
        description="将把外观主题、刷新频率、功耗模式和告警阈值重置为初始默认值，不会删除隔离箱文件或可信启动项记录之外的本地数据。"
        confirmLabel="恢复默认"
        onConfirm={async () => {
          await onResetPrefs()
          setConfirmReset(false)
        }}
        onCancel={() => setConfirmReset(false)}
      />
    </div>
  )
}
