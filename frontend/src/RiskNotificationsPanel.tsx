import { useCallback, useEffect, useRef, useState } from 'react'
import type { ReactNode } from 'react'
import {
  Bell, CheckCircle2, ChevronLeft, ChevronRight, CircleDashed, Clock3,
  History, KeyRound, LoaderCircle, RefreshCw, Save, Send, ShieldAlert,
} from 'lucide-react'
import { ApiError, requestJSON, UI_PREVIEW_ONLY } from './api'
import { Notice } from './ModuleUI'
import { Badge } from './components/ui/badge'
import { Button } from './components/ui/button'
import { Input } from './components/ui/input'
import { Select } from './components/ui/select'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from './components/ui/table'

type NotificationConfig = {
  enabled: boolean; site_name: string; console_url: string; webhook: string; secret: string
  keyword: string; at_mobiles: string[]; risk_alerts: boolean; action_results: boolean
  scan_summaries: boolean; system_alerts: boolean; ip_alerts: boolean
  minimum_level: 'medium' | 'high'; cooldown_minutes: number
}
type ConfigView = {
  config: NotificationConfig; webhook_configured: boolean; secret_configured: boolean; revision: number
}
type NotificationStatus = {
  enabled: boolean; configured: boolean; mode: string; external_delivery: boolean
  delivery_verified: boolean; last_success: number; last_error_at: number; last_error: string
  pending: number; failed: number; sent: number; worker_ready: boolean; revision: number
}
type NotificationRecord = {
  id: string; state: string; title: string; text: string; kind: string
  created_at: number; updated_at: number; attempts: number; next_attempt_at: number
  last_error: string; event_count: number; revision: number
}
type NotificationHistory = { items: NotificationRecord[]; total: number; limit: number; offset: number }
type TestResult = { preview: boolean; title: string; text: string; queued: boolean; id?: string }

const PAGE_SIZE = 10
const emptyConfig: NotificationConfig = {
  enabled: false, site_name: '云岚站长后台', console_url: '', webhook: '', secret: '', keyword: '',
  at_mobiles: [], risk_alerts: true, action_results: true, scan_summaries: false,
  system_alerts: true, ip_alerts: false, minimum_level: 'medium', cooldown_minutes: 60,
}
const eventOptions = [
  { key: 'risk_alerts', label: '风险账号', detail: '新发现及风险升级，按账号聚合' },
  { key: 'action_results', label: '账号处置', detail: '已验证封禁、解封，以及未完成处置' },
  { key: 'system_alerts', label: '检测异常与恢复', detail: 'AI、扫描及登录日志同步异常' },
  { key: 'scan_summaries', label: '扫描完成摘要', detail: '正常批次结束时发送汇总' },
  { key: 'ip_alerts', label: 'IP 情报异常与恢复', detail: '数据库更新失败及恢复' },
] as const
const stateLabels: Record<string, string> = {
  pending: '等待发送', attempt: '发送中', sending: '发送中', sent: '投递已确认', failed: '发送失败',
  retry: '等待重试', skipped: '已跳过', preview: '演示预览',
}
const numbers = new Intl.NumberFormat('zh-CN')
const stamp = (at?: number) => at ? new Date(at * 1000).toLocaleString('zh-CN', { hour12: false }) : '暂无'
const cloneConfig = (config: NotificationConfig): NotificationConfig => ({ ...config, webhook: '', secret: '', at_mobiles: [...config.at_mobiles] })

function messageContent(text: string) {
  const content = text.replace(/^#{1,6}\s+.+\n*/, '').replace(/\*\*([^*]+)\*\*/g, '$1')
  const parts: ReactNode[] = []
  let offset = 0
  for (const match of content.matchAll(/\[([^\]\n]+)\]\((https?:\/\/[^\s)]+)\)/g)) {
    try {
      const url = new URL(match[2])
      if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password) continue
      parts.push(content.slice(offset, match.index), <a key={match.index} href={url.href} className="text-primary underline underline-offset-4">{match[1]}</a>)
      offset = match.index + match[0].length
    } catch { /* Invalid destinations remain readable text. */ }
  }
  parts.push(content.slice(offset))
  return parts
}

function MessagePreview({ title, text, label }: { title: string; text: string; label: string }) {
  return <article className="overflow-hidden rounded-lg border bg-background" aria-label={label}>
    <header className="flex items-start gap-2 border-b bg-muted/20 px-4 py-3">
      <Bell className="mt-0.5 h-4 w-4 shrink-0 text-primary" />
      <h4 className="min-w-0 break-words text-sm font-semibold leading-6">{title}</h4>
    </header>
    <p className="whitespace-pre-wrap break-words px-4 py-4 text-sm leading-7">{messageContent(text)}</p>
  </article>
}

export default function RiskNotificationsPanel({ tokenVersion, revision, onUnauthorized }: {
  tokenVersion: number; revision: number; onUnauthorized: () => void
}) {
  const [saved, setSaved] = useState<ConfigView | null>(null)
  const [draft, setDraft] = useState<NotificationConfig>(emptyConfig)
  const [mobiles, setMobiles] = useState('')
  const [clearWebhook, setClearWebhook] = useState(false)
  const [clearSecret, setClearSecret] = useState(false)
  const [status, setStatus] = useState<NotificationStatus | null>(null)
  const [history, setHistory] = useState<NotificationHistory | null>(null)
  const [page, setPage] = useState(1)
  const [loading, setLoading] = useState(!UI_PREVIEW_ONLY)
  const [historyLoading, setHistoryLoading] = useState(false)
  const [busy, setBusy] = useState('')
  const [error, setError] = useState('')
  const [message, setMessage] = useState('')
  const [historyError, setHistoryError] = useState('')
  const [testResult, setTestResult] = useState<TestResult | null>(null)
  const [previewKind, setPreviewKind] = useState('risk')
  const [configRevision, setConfigRevision] = useState(0)
  const operation = useRef<AbortController | null>(null)
  const unauthorized = useRef(onUnauthorized)
  unauthorized.current = onUnauthorized
  const parsedMobiles = mobiles.split(/[,\s，]+/).map(value => value.trim()).filter(Boolean)
  const currentDraft = { ...draft, at_mobiles: parsedMobiles }
  const dirty = !!saved && (clearWebhook || clearSecret || JSON.stringify(currentDraft) !== JSON.stringify(cloneConfig(saved.config)))
  const disabled = UI_PREVIEW_ONLY || loading || !!busy || !saved
  const demo = status?.mode === 'demo'
  const configured = !!saved?.webhook_configured && !clearWebhook
  const fail = useCallback((cause: unknown) => {
    if (cause instanceof ApiError && cause.status === 401) unauthorized.current()
    else setError(cause instanceof Error ? cause.message : '风险通知暂时不可用。')
  }, [])

  const loadStatus = useCallback(async (signal: AbortSignal) => {
    const value = await requestJSON<NotificationStatus>('/api/risk/notifications/status', {}, signal)
    if (!signal.aborted) setStatus(value)
  }, [])
  const loadHistory = useCallback(async (signal: AbortSignal) => {
    setHistoryLoading(true)
    try {
      const value = await requestJSON<NotificationHistory>(`/api/risk/notifications/history?limit=${PAGE_SIZE}&offset=${(page - 1) * PAGE_SIZE}`, {}, signal)
      if (!signal.aborted) {
        if (!Array.isArray(value.items)) throw new Error('通知记录返回无效。')
        setHistory(value); setHistoryError('')
      }
    } catch (cause) {
      if (!signal.aborted) {
        if (cause instanceof ApiError && cause.status === 401) unauthorized.current()
        else setHistoryError(cause instanceof Error ? cause.message : '通知记录读取失败。')
      }
    } finally { if (!signal.aborted) setHistoryLoading(false) }
  }, [page])

  useEffect(() => {
    if (UI_PREVIEW_ONLY) return
    const controller = new AbortController()
    setLoading(true); setSaved(null); setStatus(null); setHistory(null); setPage(1)
    setError(''); setHistoryError(''); setMessage(''); setTestResult(null); setBusy('')
    void requestJSON<ConfigView>('/api/risk/notifications/config', {}, controller.signal)
      .then(value => {
        if (controller.signal.aborted) return
        if (!value.config || !Array.isArray(value.config.at_mobiles)) throw new Error('通知配置返回无效。')
        setSaved(value); setDraft(cloneConfig(value.config)); setMobiles(value.config.at_mobiles.join(', '))
        setClearWebhook(false); setClearSecret(false)
      }).catch(cause => { if (!controller.signal.aborted) fail(cause) })
      .finally(() => { if (!controller.signal.aborted) setLoading(false) })
    void loadStatus(controller.signal).catch(cause => { if (!controller.signal.aborted) fail(cause) })
    return () => { controller.abort(); operation.current?.abort(); operation.current = null }
  }, [tokenVersion, configRevision, fail, loadStatus])

  useEffect(() => {
    if (UI_PREVIEW_ONLY) return
    const controller = new AbortController()
    void loadHistory(controller.signal)
    return () => controller.abort()
  }, [loadHistory, tokenVersion, revision])

  useEffect(() => {
    if (UI_PREVIEW_ONLY) return
    const controller = new AbortController()
    let timer: ReturnType<typeof setTimeout>
    const poll = async () => {
      try {
        await loadStatus(controller.signal)
        await loadHistory(controller.signal)
      } catch (cause) { if (!controller.signal.aborted) fail(cause) }
      if (!controller.signal.aborted) timer = setTimeout(poll, 10000)
    }
    timer = setTimeout(poll, 10000)
    return () => { controller.abort(); clearTimeout(timer) }
  }, [loadStatus, loadHistory, tokenVersion, revision, fail])

  async function mutate(name: string, work: (signal: AbortSignal) => Promise<void>) {
    if (operation.current || UI_PREVIEW_ONLY) return
    const controller = new AbortController()
    operation.current = controller; setBusy(name); setError(''); setMessage('')
    try { await work(controller.signal) } catch (cause) { if (!controller.signal.aborted) fail(cause) }
    finally { if (operation.current === controller) { operation.current = null; setBusy('') } }
  }
  function change<K extends keyof NotificationConfig>(key: K, value: NotificationConfig[K]) {
    setDraft(current => ({ ...current, [key]: value }))
    setTestResult(null)
  }
  async function save() {
    await mutate('save', async signal => {
      const value = await requestJSON<ConfigView>('/api/risk/notifications/config', {
        method: 'PUT', body: JSON.stringify({ ...currentDraft, clear_webhook: clearWebhook, clear_secret: clearSecret }),
      }, signal)
      if (signal.aborted) return
      setSaved(value); setDraft(cloneConfig(value.config)); setMobiles(value.config.at_mobiles.join(', '))
      setClearWebhook(false); setClearSecret(false); setTestResult(null)
      setMessage('通知配置已保存。'); await loadStatus(signal)
    })
  }
  async function test() {
    await mutate('test', async signal => {
      const result = await requestJSON<TestResult>('/api/risk/notifications/test', { method: 'POST', body: '{}' }, signal)
      if (signal.aborted) return
      setTestResult(result)
      setMessage(result.preview ? '演示预览已生成，未发送外部消息。' : result.queued ? '测试通知已进入发送队列，投递结果以记录为准。' : '测试请求已处理，投递结果以记录为准。')
      await Promise.all([loadStatus(signal), loadHistory(signal)])
    })
  }
  async function retry(id: string) {
    await mutate(`retry:${id}`, async signal => {
      await requestJSON('/api/risk/notifications/retry', { method: 'POST', body: JSON.stringify({ id }) }, signal)
      if (signal.aborted) return
      setMessage('已提交重试，尚未确认投递。')
      await Promise.all([loadStatus(signal), loadHistory(signal)])
    })
  }
  async function refresh() {
    if (!saved) { setConfigRevision(value => value + 1); return }
    await mutate('refresh', async signal => { await Promise.all([loadStatus(signal), loadHistory(signal)]) })
  }

  const name = draft.site_name.trim() || '云岚站长后台'
  const previews: Record<string, { title: string; text: string }> = {
    risk: { title: `[需人工复核] ${name} · 3个账号`, text: '结论：发现 3 个需复核账号，等待人工复核\n命中：调用突增、令牌多出口\n\n账号 #102 · 需人工复核 · 2项证据\n账号 #118 · 需人工复核 · 3项证据\n账号 #126 · 需人工复核 · 2项证据\n\n处置：尚未封禁\n时间：2026-11-29 10:30 · Asia/Shanghai\n查看：风控中心 / 可疑用户' },
    action: { title: `[封禁已验证] ${name} · 账号 #102`, text: '结果：上游账号状态已核实为禁用\n来源：组合规则处置\n\n账号：#102\n操作：封禁\n核对：已完成\n\n时间：2026-11-29 10:35 · Asia/Shanghai\n查看：风控中心 / 处置记录' },
    fault: { title: `[检测异常] ${name} · AI审核暂不可用`, text: '状态：本次 AI 审核未通过，等待核查\n影响：保留规则结果，本次自动处置受阻\n\n异常：模型响应未通过验证\n处理：检查模型连接与检测记录\n\n时间：2026-11-29 10:40 · Asia/Shanghai\n查看：风控中心 / 扫描批次' },
  }
  const preview = previews[previewKind]
  const verified = !!status?.delivery_verified && status.configured && status.external_delivery

  return <section className="min-w-0 space-y-5" aria-label="钉钉风险通知">
    <div className="flex flex-wrap items-start justify-between gap-3">
      <div className="min-w-0"><h2 className="flex items-center gap-2 text-lg font-semibold"><Bell className="h-5 w-5" />钉钉风险通知</h2><p className="mt-1 text-xs leading-5 text-muted-foreground">风险复核、账号处置与检测异常独立通知，不影响圈钱中心的订单消息。</p></div>
      <div className="flex flex-wrap items-center gap-2">
        <Button type="button" size="icon" variant="outline" className="h-9 w-9" title="刷新通知状态" aria-label="刷新通知状态" disabled={UI_PREVIEW_ONLY || loading || !!busy} onClick={() => void refresh()}><RefreshCw className={`h-4 w-4${busy === 'refresh' ? ' animate-spin' : ''}`} /></Button>
        <Button type="button" size="sm" variant="outline" disabled={disabled || dirty || !configured && !demo} onClick={() => void test()}>{busy === 'test' ? <LoaderCircle className="mr-2 h-4 w-4 animate-spin" /> : <Send className="mr-2 h-4 w-4" />}{demo ? '生成测试预览' : '发送测试通知'}</Button>
        <Button type="button" size="sm" disabled={disabled || !dirty} onClick={() => void save()}>{busy === 'save' ? <LoaderCircle className="mr-2 h-4 w-4 animate-spin" /> : <Save className="mr-2 h-4 w-4" />}保存通知配置</Button>
      </div>
    </div>
    {error && <Notice kind="error">{error}</Notice>}{message && <Notice kind="success">{message}</Notice>}
    {UI_PREVIEW_ONLY && <Notice kind="info">界面预览未读取通知设置，也不会发送消息。</Notice>}
    {demo && <Notice kind="info">演示模式只生成本地预览，不发送钉钉消息。</Notice>}
    {loading && <div className="flex min-h-40 items-center justify-center gap-2 text-sm text-muted-foreground"><LoaderCircle className="h-5 w-5 animate-spin" />正在读取通知配置…</div>}
    <div className="grid min-w-0 gap-5 xl:grid-cols-[minmax(0,1fr)_minmax(320px,.85fr)]">
      <fieldset disabled={disabled} className="min-w-0 space-y-5" aria-busy={!!busy}>
        <section className="space-y-4 border-y py-4">
          <div className="flex flex-wrap items-center justify-between gap-3"><h3 className="flex items-center gap-2 text-base font-semibold"><KeyRound className="h-4 w-4 text-muted-foreground" />机器人与站点</h3><label className="flex items-center gap-2 text-sm font-medium"><input type="checkbox" className="h-4 w-4 accent-primary" checked={draft.enabled} onChange={event => change('enabled', event.target.checked)} />启用风险通知</label></div>
          <div className="space-y-4">
            <div className="grid min-w-0 gap-4 sm:grid-cols-2"><label className="min-w-0 space-y-1.5 text-xs font-medium"><span>站点名称</span><Input value={draft.site_name} maxLength={80} onChange={event => change('site_name', event.target.value)} placeholder="云岚站长后台" /></label><label className="min-w-0 space-y-1.5 text-xs font-medium"><span>后台访问地址</span><Input type="url" value={draft.console_url} maxLength={2000} onChange={event => change('console_url', event.target.value)} placeholder="https://admin.example.com" /></label></div>
            <label className="block min-w-0 space-y-1.5 text-xs font-medium"><span className="flex flex-wrap items-center gap-2">钉钉 Webhook<Badge variant="outline">{saved?.webhook_configured ? '已保存，不回显' : '未配置'}</Badge></span><Input type="password" autoComplete="new-password" aria-label="钉钉 Webhook" value={draft.webhook} maxLength={2048} onChange={event => { change('webhook', event.target.value); if (event.target.value) setClearWebhook(false) }} placeholder={saved?.webhook_configured ? '留空保留已保存的 Webhook' : 'https://oapi.dingtalk.com/robot/send?access_token=…'} /></label>
            {saved?.webhook_configured && <label className="flex items-center gap-2 text-xs text-muted-foreground"><input type="checkbox" className="h-3.5 w-3.5 accent-primary" checked={clearWebhook} onChange={event => { setClearWebhook(event.target.checked); if (event.target.checked) change('webhook', '') }} />清除已保存的 Webhook</label>}
            <label className="block space-y-1.5 text-xs font-medium"><span className="flex flex-wrap items-center gap-2">加签密钥<Badge variant="outline">{saved?.secret_configured ? '已保存，不回显' : '未配置'}</Badge></span><Input type="password" autoComplete="new-password" aria-label="钉钉加签密钥" value={draft.secret} maxLength={512} onChange={event => { change('secret', event.target.value); if (event.target.value) setClearSecret(false) }} placeholder={saved?.secret_configured ? '留空保留当前密钥' : 'SEC…'} /></label>
            {saved?.secret_configured && <label className="flex items-center gap-2 text-xs text-muted-foreground"><input type="checkbox" className="h-3.5 w-3.5 accent-primary" checked={clearSecret} onChange={event => { setClearSecret(event.target.checked); if (event.target.checked) change('secret', '') }} />清除已保存的加签密钥</label>}
            <div className="grid min-w-0 gap-4 sm:grid-cols-2"><label className="min-w-0 space-y-1.5 text-xs font-medium"><span>安全关键词</span><Input value={draft.keyword} maxLength={100} onChange={event => change('keyword', event.target.value)} placeholder="与机器人关键词一致" /></label><label className="min-w-0 space-y-1.5 text-xs font-medium"><span>@手机号</span><Input value={mobiles} maxLength={400} onChange={event => setMobiles(event.target.value)} placeholder="多个号码以逗号分隔" /></label></div>
          </div>
        </section>
        <section className="space-y-4 border-b pb-4">
          <h3 className="flex items-center gap-2 text-base font-semibold"><ShieldAlert className="h-4 w-4 text-muted-foreground" />通知范围</h3>
          <div className="space-y-4">
            <div className="divide-y">{eventOptions.map(item => <label key={item.key} className="flex items-start gap-3 py-3 first:pt-0 last:pb-0"><input type="checkbox" className="mt-0.5 h-4 w-4 shrink-0 accent-primary" checked={draft[item.key]} onChange={event => change(item.key, event.target.checked)} /><span className="min-w-0 text-sm font-medium">{item.label}<small className="mt-1 block text-xs font-normal leading-5 text-muted-foreground">{item.detail}</small></span></label>)}</div>
            <div className="grid min-w-0 gap-4 border-t pt-4 sm:grid-cols-2"><label className="min-w-0 space-y-1.5 text-xs font-medium"><span>最低提醒级别</span><Select aria-label="最低提醒级别" value={draft.minimum_level} onChange={event => change('minimum_level', event.target.value as 'medium' | 'high')}><option value="medium">需复核及以上</option><option value="high">仅需处置</option></Select></label><label className="min-w-0 space-y-1.5 text-xs font-medium"><span>重复风险提醒间隔（分钟）</span><Input type="number" min={1} max={1440} step={1} value={draft.cooldown_minutes} onChange={event => change('cooldown_minutes', Number(event.target.value))} /></label></div>
            <p className="text-xs leading-5 text-muted-foreground">相同风险聚合去重，风险升级仍提醒。通知意见不等于封禁，已验证处置单独标注。</p>
          </div>
        </section>
      </fieldset>
      <div className="min-w-0 space-y-5">
        <section className="space-y-3 rounded-lg border p-4" aria-label="通知投递状态">
          <div className="flex flex-wrap items-center justify-between gap-2"><h3 className="text-sm font-semibold">投递状态</h3><Badge variant={demo ? 'outline' : verified ? 'success' : 'outline'}>{!status ? '状态未读取' : demo ? '本地预览' : verified ? '当前配置有成功回执' : '尚未验证投递'}</Badge></div>
          <dl className="grid grid-cols-2 gap-x-4 gap-y-3 text-xs">
            <div><dt className="text-muted-foreground">机器人</dt><dd className="mt-1 flex items-center gap-1.5">{status?.configured ? <CheckCircle2 className="h-3.5 w-3.5 text-emerald-600" /> : <CircleDashed className="h-3.5 w-3.5" />}{status ? status.configured ? '已配置' : '未配置' : '未读取'}</dd></div>
            <div><dt className="text-muted-foreground">发送任务</dt><dd className="mt-1">{status ? status.worker_ready ? '运行中' : '等待启动' : '未读取'}</dd></div>
            <div><dt className="text-muted-foreground">当前配置待发送 / 失败</dt><dd className="mt-1 tabular-nums">{status ? `${numbers.format(status.pending)} / ${numbers.format(status.failed)}` : '未读取'}</dd></div>
            <div><dt className="text-muted-foreground">当前配置已确认投递</dt><dd className="mt-1 tabular-nums">{status ? numbers.format(status.sent) : '未读取'}</dd></div>
            <div className="col-span-2"><dt className="text-muted-foreground">当前配置最近成功</dt><dd className="mt-1">{status ? stamp(status.last_success) : '未读取'}</dd></div>
          </dl>
          {status?.last_error && <p className="break-words border-t pt-3 text-xs leading-5 text-amber-700 dark:text-amber-400">{status.last_error}</p>}
        </section>
        <section className="min-w-0 space-y-3" aria-label="消息样式预览">
          <div className="flex flex-wrap items-center justify-between gap-3"><h3 className="text-sm font-semibold">消息预览<Badge variant="outline" className="ml-2">示例</Badge></h3><Select aria-label="消息预览类型" value={previewKind} onChange={event => setPreviewKind(event.target.value)} className="max-w-48"><option value="risk">风险待复核</option><option value="action">处置已验证</option><option value="fault">检测异常</option></Select></div>
          <MessagePreview title={preview.title} text={preview.text} label="通知模板示例" />
        </section>
        {testResult?.preview && <section className="space-y-3" aria-label="测试通知预览"><h3 className="text-sm font-semibold">本次测试预览<Badge variant="outline" className="ml-2">未外发</Badge></h3><MessagePreview title={testResult.title} text={testResult.text} label="已生成的测试消息" /></section>}
      </div>
    </div>
    <section className="min-w-0 space-y-3 border-t pt-5" aria-label="风险通知记录">
      <div className="flex flex-wrap items-center justify-between gap-3"><h3 className="flex items-center gap-2 text-base font-semibold"><History className="h-4 w-4 text-muted-foreground" />通知记录</h3><span className="text-xs text-muted-foreground">{history ? `共 ${numbers.format(history.total)} 条` : '未读取'}</span></div>
      {historyError && <Notice kind="error">{historyError}</Notice>}
      <Table className="min-w-[660px]" containerClassName="scroll-region scroll-region--lg" containerLabel="风险通知投递记录"><TableHeader><TableRow>{['标题 / 时间', '状态', '事件 / 尝试', '详情'].map(value => <TableHead key={value}>{value}</TableHead>)}</TableRow></TableHeader><TableBody>
        {history?.items.map(item => <TableRow key={item.id}><TableCell className="max-w-md"><p className="break-words text-sm font-medium">{item.title}</p><p className="mt-1 text-xs text-muted-foreground">{stamp(item.created_at)}</p></TableCell><TableCell><Badge variant={item.state === 'sent' ? 'success' : item.state === 'failed' ? 'warning' : 'outline'}>{stateLabels[item.state] ?? item.state}</Badge>{item.next_attempt_at > 0 && item.state !== 'sent' && <p className="mt-1.5 flex items-center gap-1 text-xs text-muted-foreground"><Clock3 className="h-3 w-3" />{stamp(item.next_attempt_at)}</p>}</TableCell><TableCell className="text-xs tabular-nums">{numbers.format(item.event_count)} / {numbers.format(item.attempts)}</TableCell><TableCell className="max-w-md"><details className="text-xs"><summary className="cursor-pointer text-primary">消息与结果</summary><p className="mt-2 whitespace-pre-wrap break-words leading-6">{messageContent(item.text)}</p>{item.last_error && <p className="mt-2 break-words text-amber-700 dark:text-amber-400">{item.last_error}</p>}<p className="mt-2 break-all font-mono text-[11px] text-muted-foreground">{item.id}</p></details>{item.state === 'failed' && <><Button type="button" size="sm" variant="outline" className="mt-2 h-7 text-xs" disabled={disabled || dirty || demo || item.revision !== saved?.revision} onClick={() => void retry(item.id)}>{busy === `retry:${item.id}` ? <LoaderCircle className="mr-1.5 h-3 w-3 animate-spin" /> : <RefreshCw className="mr-1.5 h-3 w-3" />}重试此消息</Button>{saved && item.revision !== saved.revision && <p className="mt-1 text-xs text-muted-foreground">配置已变化，旧消息不转投。</p>}</>}</TableCell></TableRow>)}
        {!history?.items.length && <TableRow><TableCell colSpan={4} className="h-28 text-center text-sm text-muted-foreground">{historyLoading ? '正在读取通知记录…' : historyError ? '记录读取失败' : '尚无通知记录'}</TableCell></TableRow>}
      </TableBody></Table>
      <div className="flex items-center justify-end gap-2 text-xs text-muted-foreground"><Button type="button" size="icon" variant="outline" className="h-8 w-8" aria-label="上一页通知" title="上一页" disabled={historyLoading || page <= 1} onClick={() => setPage(value => value - 1)}><ChevronLeft className="h-4 w-4" /></Button><span>{page} / {Math.max(1, Math.ceil((history?.total ?? 0) / PAGE_SIZE))}</span><Button type="button" size="icon" variant="outline" className="h-8 w-8" aria-label="下一页通知" title="下一页" disabled={historyLoading || !history || page * PAGE_SIZE >= history.total} onClick={() => setPage(value => value + 1)}><ChevronRight className="h-4 w-4" /></Button></div>
    </section>
  </section>
}
