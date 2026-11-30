import { useEffect, useRef, useState } from 'react'
import type { ReactNode } from 'react'
import { Activity, ChevronDown, ChevronLeft, ChevronRight, Fingerprint, Globe, KeyRound, LoaderCircle, LogIn, Network, Search, ShieldAlert, ShieldBan, UsersRound } from 'lucide-react'
import { ApiError, requestJSON, UI_PREVIEW_ONLY } from './api'
import { useIPDetails } from './IPDetailsContext'
import { Notice } from './ModuleUI'
import { UserIdentityButton } from './components/UserIdentityButton'
import { Badge } from './components/ui/badge'
import { Button } from './components/ui/button'
import { Input } from './components/ui/input'
import { Select } from './components/ui/select'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from './components/ui/table'
import { multiAccountVerdictLabels } from './RiskEvidence'
import type { BanContext, MultiAccountResult } from './RiskEvidence'
import './account-matrix.css'

type Evidence = {
  type: string; strength: string; key: string; source: 'api_call' | 'login'
  description: string; events: number; users: number; first_seen: number; last_seen: number
  event_ids: string[]; truncated: boolean
}
type Member = {
  user: { id: number; username: string; display_name?: string; email?: string; group?: string; role?: number; status?: number; remark?: string }
  browser_ids?: string[]; login_ips?: string[]; call_ips?: string[]; token_ids?: string[]
  inviter_id?: number; login_events: number; call_events: number; first_seen: number; last_seen: number
  details_truncated: boolean
  ai_review?: MatrixAIReview
}
type MatrixAIReview = {
  status: 'pending' | 'reviewed' | 'failed' | 'excluded' | 'disabled'
  verdict?: MultiAccountResult['verdict']
  cached?: boolean
  assessed_at?: number
  reason?: string
  assessment_id?: string
}
type MatrixAISummary = {
  total: number; reviewed: number; pending: number; failed: number; excluded: number
  suspected: number; insufficient: number; not_suspected: number; cached: number
}
type Group = {
  id: string; strength: string; level: string; reason: string; members: Member[]; evidence: Evidence[]
  total_users: number; total_events: number; login_events: number; call_events: number
  first_seen: number; last_seen: number; truncated: boolean; evidence_truncated: boolean
  ai_review?: MatrixAISummary
}
type Matrix = {
  as_of: number; window_start: number; window_end: number; log_read_start: number; timezone: string
  history_complete: boolean; groups: Group[]; warnings: string[]; total_groups: number; all_groups: number
  linked_users: number; limit: number; offset: number; has_more: boolean; sync_state: string
  coverage: {
    login_events: number; call_events: number; native_login_events: number; browser_events: number
    user_agent_events: number; missing_ip_events: number; invalid_ip_events: number
    non_public_ip_events: number; unknown_user_events: number
  }
  login_audit: { state: string; complete: boolean; last_sync: number; message: string }
}
export type MatrixReviewSelection = {
  group_id: string
  user_ids: number[]
  window_start: number
  window_end: number
  total_users: number
  truncated: boolean
}
const relationshipLabels: Record<string, string> = {
  shared_login_ip: '共享登录 IP', shared_call_ip: '共享调用 IP',
  shared_token: '共享调用令牌', shared_verified_browser_id: '历史 BrowserID',
}
const relationshipIcons: Record<string, typeof KeyRound> = {
  shared_login_ip: LogIn, shared_call_ip: Globe,
  shared_token: KeyRound, shared_verified_browser_id: Fingerprint,
}
const confidenceLabels: Record<string, string> = { high: '直接关联证据', medium: '辅助关联', low: '共享出口线索' }
const sourceStatusLabels: Record<string, string> = {
  available: '来源可读', unavailable: '原生结构不可用', unconfigured: '日志库未配置',
  error: '最近同步失败', not_checked: '尚未同步', demo: '演示样本',
}
const numbers = new Intl.NumberFormat('zh-CN')
const PAGE_SIZE = 10

function leadingEvidence(group: Group) {
  return group.evidence.find(item => item.strength === 'high') ?? group.evidence[0]
}

function evidenceIdentity(evidence: Evidence | undefined) {
  if (!evidence) return '关联依据未返回'
  if (evidence.type === 'shared_token') return `调用令牌 #${evidence.key}`
  if (evidence.type === 'shared_verified_browser_id') {
    return evidence.key.length > 24 ? `${evidence.key.slice(0, 12)}…${evidence.key.slice(-8)}` : evidence.key
  }
  return evidence.key
}

function MatrixValues({ values, label, render }: {
  values?: string[]; label: string; render: (value: string) => ReactNode
}) {
  if (!values?.length) return <span className="text-xs text-muted-foreground">未观测</span>
  return <div className="am-values">
    <div className="am-values__items">{values.slice(0, 3).map(value => <span key={value}>{render(value)}</span>)}</div>
    {values.length > 3 && <details className="am-values__more"><summary>另 {values.length - 3} 个{label}<ChevronDown className="h-3 w-3" aria-hidden="true" /></summary><div className="am-values__items">{values.slice(3).map(value => <span key={value}>{render(value)}</span>)}</div></details>}
  </div>
}

function MatrixReviewStatus({ review }: { review?: MatrixAIReview }) {
  const label = review?.status === 'reviewed'
    ? review.verdict ? multiAccountVerdictLabels[review.verdict] : '已复核，暂无多号结论'
    : review?.status === 'pending' ? '待 AI 多号复核'
      : review?.status === 'failed' ? 'AI 复核失败'
        : review?.status === 'excluded' ? '保护策略已排除'
          : review?.status === 'disabled' ? '自动多号复核未启用' : 'AI 复核状态未提供'
  return <div className="am-ai-review-status"><Badge variant={review?.verdict === 'suspected' ? 'warning' : review?.status === 'failed' ? 'destructive' : 'outline'} className="max-w-full whitespace-normal" title={review?.reason}>{label}</Badge>{review?.cached && <Badge variant="secondary">缓存复用</Badge>}</div>
}

export default function AccountMatrix({ tokenVersion, revision, onUnauthorized, onReviewGroup, onBanUser, actionsDisabled = false, multiAccountEnabled, multiAccountWindowSeconds = 604800 }: {
  tokenVersion: number; revision: number; onUnauthorized: () => void
  onReviewGroup?: (selection: MatrixReviewSelection) => void; actionsDisabled?: boolean
  onBanUser?: (id: number, context?: BanContext) => Promise<void> | void
  multiAccountEnabled?: boolean; multiAccountWindowSeconds?: number
}) {
  const { openIP, openUser, openToken } = useIPDetails()
  const [period, setPeriod] = useState('7d')
  const [relation, setRelation] = useState('all')
  const [strength, setStrength] = useState('all')
  const [minUsers, setMinUsers] = useState('2')
  const [searchDraft, setSearchDraft] = useState('')
  const [search, setSearch] = useState('')
  const [page, setPage] = useState(1)
  const [matrix, setMatrix] = useState<Matrix | null>(null)
  const [loading, setLoading] = useState(!UI_PREVIEW_ONLY)
  const [error, setError] = useState('')
  const [selected, setSelected] = useState('')
  const [banning, setBanning] = useState<number | null>(null)
  const pinnedWindow = useRef<{ start: number; end: number } | null>(null)
  const callback = useRef(onUnauthorized)
  callback.current = onUnauthorized
  const sessionToken = sessionStorage.getItem('siteadmin-token') ?? ''

  useEffect(() => {
    pinnedWindow.current = null
    setPage(1)
  }, [period, revision, tokenVersion, sessionToken])

  useEffect(() => {
    if (UI_PREVIEW_ONLY) return
    const controller = new AbortController()
    const range = pinnedWindow.current
    const query = new URLSearchParams({
      period, relation, strength, min_users: minUsers, search,
      limit: String(PAGE_SIZE), offset: String((page - 1) * PAGE_SIZE),
    })
    if (range) { query.set('start', String(range.start)); query.set('end', String(range.end)) }
    setLoading(true)
    setError('')
    setMatrix(null)
    void requestJSON<Matrix>(`/api/risk/account-matrix?${query}`, {}, controller.signal)
      .then(value => {
        if (controller.signal.aborted || (sessionStorage.getItem('siteadmin-token') ?? '') !== sessionToken) return
        if (!Array.isArray(value.groups) || !value.coverage || value.window_end < value.window_start) throw new Error('账号矩阵返回的窗口或证据无效。')
        pinnedWindow.current = value.window_start < value.window_end ? { start: value.window_start, end: value.window_end } : null
        setMatrix(value)
        setSelected(current => value.groups.some(group => group.id === current) ? current : value.groups[0]?.id ?? '')
      })
      .catch(cause => {
        if (controller.signal.aborted) return
        setError(cause instanceof Error ? cause.message : '账号矩阵读取失败。')
        if (cause instanceof ApiError && cause.status === 401) callback.current()
      })
      .finally(() => { if (!controller.signal.aborted) setLoading(false) })
    return () => controller.abort()
  }, [period, relation, strength, minUsers, search, page, revision, tokenVersion, sessionToken])

  const group = matrix?.groups.find(item => item.id === selected)
  const range = matrix ? { start: matrix.window_start, end: matrix.window_end } : undefined
  const time = (at: number) => at > 0 ? new Date(at * 1000).toLocaleString('zh-CN', { timeZone: matrix?.timezone || 'UTC', hour12: false }) : '未记录'
  const shortTime = (at: number) => at > 0 ? new Intl.DateTimeFormat('zh-CN', {
    timeZone: matrix?.timezone || 'UTC', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', hourCycle: 'h23',
  }).format(at * 1000) : '未记录'
  const chooseFilter = (setter: (value: string) => void, value: string) => { setter(value); setPage(1) }
  const inspectIP = (ip: string, source: 'api_call' | 'login', userId?: number) => {
    if (range) openIP({ ip, source, userId, ...range, period: 'custom', view: 'events' })
  }
  const evidenceLink = (item: Evidence) => item.type === 'shared_login_ip' || item.type === 'shared_call_ip'
    ? <button type="button" className="ip-inline-button font-mono" onClick={() => inspectIP(item.key, item.source)}>{item.key}</button>
    : item.type === 'shared_token'
      ? <button type="button" className="ip-inline-button font-mono" onClick={() => openToken(Number(item.key), undefined, 'custom', range)}>令牌 #{item.key}</button>
      : <code className="break-all text-xs">{item.key}</code>

  const memberIdentity = (member: Member) => <>
    <UserIdentityButton userId={member.user.id} username={member.user.username} displayName={member.user.display_name} group={member.user.group} compact onClick={() => openUser(member.user.id, member.user.username, 'login', range)} />
    {member.inviter_id ? <button className="am-inviter" type="button" onClick={() => openUser(member.inviter_id!, undefined, 'overview', range)}>邀请人 #{member.inviter_id}</button> : null}
  </>
  const memberIPs = (member: Member, source: 'login' | 'api_call') => <MatrixValues values={source === 'login' ? member.login_ips : member.call_ips} label={source === 'login' ? '登录 IP' : '调用 IP'} render={ip => <button type="button" className="ip-inline-button" title={`查看${source === 'login' ? '登录' : '调用'} IP`} onClick={() => inspectIP(ip, source, member.user.id)}><code>{ip}</code></button>} />
  const memberTokens = (member: Member) => <MatrixValues values={member.token_ids} label="令牌" render={token => <button type="button" className="ip-inline-button" title="查看令牌分析" onClick={() => openToken(Number(token), undefined, 'custom', range)}><KeyRound className="h-3.5 w-3.5" aria-hidden="true" /><code>#{token}</code></button>} />
  const canBanMember = (member: Member) => Number.isSafeInteger(member.user.id) && member.user.id > 0 &&
    (member.user.role ?? 0) < 10 && (member.user.status ?? 1) === 1
  const banMember = (member: Member) => {
    if (!onBanUser || banning != null || actionsDisabled || UI_PREVIEW_ONLY || !canBanMember(member)) return
    setBanning(member.user.id)
    void Promise.resolve(onBanUser(member.user.id, {
      detection_at: member.ai_review?.assessed_at ?? member.last_seen,
      verdict: member.ai_review?.verdict,
      ai_reason: member.ai_review?.reason,
    })).finally(() => setBanning(current => current === member.user.id ? null : current))
  }
  const banButton = (member: Member) => {
    const disabled = !onBanUser || actionsDisabled || UI_PREVIEW_ONLY || banning === member.user.id || !canBanMember(member)
    const label = (member.user.role ?? 0) >= 10 ? '管理员受保护'
      : (member.user.status ?? 1) === 2 ? '已封禁'
        : banning === member.user.id ? '正在封禁…' : '封禁'
    return <Button type="button" size="sm" variant="destructive" disabled={disabled}
      title={(member.user.role ?? 0) >= 10 ? '管理员账号受保护' : (member.user.status ?? 1) === 2 ? '该用户已封禁' : (member.user.status ?? 1) !== 1 ? '账号状态不可用' : '点击后立即封禁此用户'}
      onClick={() => banMember(member)}>
      {banning === member.user.id ? <LoaderCircle className="mr-2 h-4 w-4 animate-spin" /> : <ShieldBan className="mr-2 h-4 w-4" />}
      {label}
    </Button>
  }

  return <section className="am-matrix" aria-label="账号矩阵">
    <div className="am-heading">
      <div><h2><UsersRound className="h-5 w-5" aria-hidden="true" />账号矩阵</h2><p>账号、登录来源与调用凭据的直接观测关系</p></div>
      <span className="am-heading__count">{matrix ? `${numbers.format(matrix.total_groups)} 个匹配组` : '登录与调用来源'}</span>
    </div>
    <form className="am-filters" onSubmit={event => { event.preventDefault(); setSearch(searchDraft.trim()); setPage(1) }}>
      <label className="space-y-1 text-xs text-muted-foreground"><span>时间窗口</span><Select value={period} onChange={event => chooseFilter(setPeriod, event.target.value)}><option value="24h">最近 24 小时</option><option value="7d">最近 7 天</option><option value="30d">最近 30 天</option></Select></label>
      <label className="space-y-1 text-xs text-muted-foreground"><span>关系类型</span><Select value={relation} onChange={event => chooseFilter(setRelation, event.target.value)}><option value="all">全部关系</option>{Object.entries(relationshipLabels).map(([key, value]) => <option key={key} value={key}>{value}</option>)}<option value="multiple">多项证据</option></Select></label>
      <label className="space-y-1 text-xs text-muted-foreground"><span>证据强度</span><Select value={strength} onChange={event => chooseFilter(setStrength, event.target.value)}><option value="all">全部强度</option><option value="high">直接关联证据</option><option value="low">共享出口线索</option></Select></label>
      <label className="space-y-1 text-xs text-muted-foreground"><span>最少账号</span><Select value={minUsers} onChange={event => chooseFilter(setMinUsers, event.target.value)}>{[2, 3, 5, 10].map(value => <option key={value} value={value}>{value} 个</option>)}</Select></label>
      <div className="am-search"><label className="space-y-1 text-xs text-muted-foreground"><span>账号、IP、令牌或分组</span><Input value={searchDraft} onChange={event => setSearchDraft(event.target.value)} maxLength={128} placeholder="搜索已观测关系" /></label>
        <Button variant="outline" type="submit" aria-label="查询" title="查询" disabled={loading || UI_PREVIEW_ONLY}><Search className="h-4 w-4" aria-hidden="true" /><span className="am-query-label">查询</span></Button>
      </div>
    </form>
    {error && <Notice kind="error">{error}</Notice>}
    {matrix && <>
      <dl className="am-metrics">
        <div><dt><UsersRound aria-hidden="true" />全窗口关联账号</dt><dd>{numbers.format(matrix.linked_users)}<small>个</small></dd></div>
        <div><dt><Network aria-hidden="true" />匹配关联组</dt><dd>{numbers.format(matrix.total_groups)}<small>组</small></dd></div>
        <div><dt><LogIn aria-hidden="true" />成功登录记录</dt><dd>{numbers.format(matrix.coverage.login_events)}<small>条</small></dd></div>
        <div><dt><Activity aria-hidden="true" />API 调用记录</dt><dd>{numbers.format(matrix.coverage.call_events)}<small>条</small></dd></div>
      </dl>
      <div className="am-window"><span>{time(matrix.window_start)} 至 {time(matrix.window_end - 1)}</span><span>{matrix.timezone}</span></div>
      <details className="am-coverage"><summary>来源与覆盖<ChevronDown className="h-3.5 w-3.5" aria-hidden="true" /></summary><div className="am-coverage__body">
        <p>原生成功登录审计 {numbers.format(matrix.coverage.native_login_events)} 条；历史 BrowserID {numbers.format(matrix.coverage.browser_events)} 条；带 User-Agent 的记录 {numbers.format(matrix.coverage.user_agent_events)} 条。</p>
        <p>登录审计：{sourceStatusLabels[matrix.login_audit.state] ?? matrix.login_audit.state} · 最近同步 {time(matrix.login_audit.last_sync)} · {matrix.login_audit.complete ? '本轮已追平' : '完整性未确认'}。</p>
        <p>IP 缺失 {numbers.format(matrix.coverage.missing_ip_events)}，无效 {numbers.format(matrix.coverage.invalid_ip_events)}，非公网 {numbers.format(matrix.coverage.non_public_ip_events)}，账号未关联 {numbers.format(matrix.coverage.unknown_user_events)}。共享 IP 关联仅使用有效公网地址。</p>
        {matrix.log_read_start > 0 && <p>日志读取起点：{time(matrix.log_read_start)}，窗口及下钻沿用此范围。</p>}
        {matrix.warnings.map(value => <p key={value}>{value}</p>)}
      </div></details>
    </>}
    <p className="am-ai-scope" aria-label="矩阵自动复核范围">{multiAccountEnabled === undefined ? '一人多号自动检测策略尚未读取。' : multiAccountEnabled === false ? '一人多号自动检测已关闭。' : `增量巡检自动纳入最近 ${multiAccountWindowSeconds % 86400 === 0 ? `${multiAccountWindowSeconds / 86400} 天` : `${multiAccountWindowSeconds} 秒`} 的关联账号，包括共享 IP 线索；启用 AI 后按证据变化复核。`}当前矩阵筛选和固定窗口用于查看与手动选组，组内状态反映已保存证据的复核覆盖。</p>
    {loading ? <div className="flex min-h-64 items-center justify-center gap-2 text-sm text-muted-foreground"><LoaderCircle className="h-5 w-5 animate-spin" />正在读取账号关系…</div>
      : !matrix?.groups.length ? <div className="flex min-h-52 flex-col items-center justify-center gap-2 border-y py-8"><UsersRound className="h-7 w-7 text-muted-foreground" /><p className="text-sm">{UI_PREVIEW_ONLY ? '数据获取已暂停' : error ? '账号矩阵暂不可用' : '当前筛选没有多账号直接关联'}</p><p className="max-w-xl text-center text-xs leading-5 text-muted-foreground">缺失的历史不作安全结论；同一 User-Agent 不建立设备关联。</p></div>
        : <div className="am-workspace">
          <nav className="am-groups" aria-label="账号关联组">{matrix.groups.map(item => {
            const primary = leadingEvidence(item)
            const Icon = relationshipIcons[primary?.type ?? ''] ?? Network
            return <button key={item.id} type="button" aria-pressed={item.id === selected}
              aria-label={`${numbers.format(item.total_users)} 个账号 · ${item.strength === 'high' ? '直接证据' : '出口线索'} · ${relationshipLabels[primary?.type ?? ''] ?? '关联依据'} ${primary?.key ?? ''}`}
              onClick={() => setSelected(item.id)} className="am-group">
              <span className="am-group__source"><Icon aria-hidden="true" /><span>{relationshipLabels[primary?.type ?? ''] ?? '关联依据'}</span><ChevronRight aria-hidden="true" /></span>
              <strong className="am-group__key" title={primary?.key}>{evidenceIdentity(primary)}</strong>
              <span className="am-group__counts"><span>{numbers.format(item.total_users)} 个账号</span><Badge variant={item.strength === 'high' ? 'warning' : 'outline'}>{item.strength === 'high' ? '直接证据' : '出口线索'}</Badge></span>
              <small>{numbers.format(item.total_events)} 条证据 · {shortTime(item.last_seen)}</small>
              {item.ai_review && <span className="am-group__review">AI 已复核 {item.ai_review.reviewed}/{item.ai_review.total}{item.ai_review.pending > 0 ? ` · 待扫 ${item.ai_review.pending}` : ''}{item.ai_review.suspected > 0 ? ` · 疑似 ${item.ai_review.suspected}` : ''}</span>}
              {item.evidence.length > 1 && <span className="am-group__additional">另 {item.evidence.length - 1} 项关联依据</span>}
            </button>
          })}</nav>
          {group && <section className="am-group-detail" aria-label="当前关联组详情">
            <div className="am-detail-heading"><div><h3>{group.total_users} 个关联账号</h3><div className="am-detail-heading__badges"><Badge variant={group.strength === 'high' ? 'warning' : 'outline'}>{confidenceLabels[group.strength]}</Badge><Badge variant="secondary">{group.ai_review ? `AI 已复核 ${group.ai_review.reviewed}/${group.ai_review.total}` : 'AI 状态未提供'}</Badge></div></div>
              {onReviewGroup && <Button type="button" variant="outline" size="sm" disabled={actionsDisabled || UI_PREVIEW_ONLY || group.truncated || group.members.length !== group.total_users} title={group.truncated || group.members.length !== group.total_users ? '成员列表不完整，未提交局部组复核' : '复核当前组成员及当前固定窗口'} onClick={() => onReviewGroup({
                group_id: group.id, user_ids: group.members.map(member => member.user.id),
                window_start: matrix.window_start, window_end: matrix.window_end,
                total_users: group.total_users, truncated: group.truncated,
              })}><ShieldAlert className="mr-2 h-4 w-4" />复核当前组</Button>}
            </div>
            {group.ai_review && <dl className="am-ai-summary" aria-label="当前关联组 AI 复核覆盖">{([
              ['待 AI 复核', group.ai_review.pending], ['已复核', group.ai_review.reviewed],
              ['疑似一人多号', group.ai_review.suspected], ['证据不足', group.ai_review.insufficient],
              ['本次未支持多号', group.ai_review.not_suspected],
              ['缓存复用', group.ai_review.cached], ['复核失败', group.ai_review.failed],
              ['保护策略排除', group.ai_review.excluded],
            ] as [string, number][]).map(([label, value]) => <div key={label}><dt>{label}</dt><dd>{numbers.format(value)}</dd></div>)}</dl>}
            <div className={`am-interpretation ${group.strength === 'high' ? 'am-interpretation--direct' : ''}`}><ShieldAlert className="h-4 w-4 shrink-0" aria-hidden="true" /><p>{group.strength === 'high' ? '存在调用令牌或历史浏览器直接关联，仍需核实共享服务等正常情况。' : '当前为共享公网出口线索，不能据此认定同一设备、同一人或违规。'}</p></div>
            <div className="am-group-facts"><span><LogIn aria-hidden="true" />成功登录 <strong>{numbers.format(group.login_events)}</strong></span><span><Activity aria-hidden="true" />API 调用 <strong>{numbers.format(group.call_events)}</strong></span><span>去重证据 <strong>{numbers.format(group.total_events)}</strong></span><span>最近 {time(group.last_seen)}</span></div>
            <div className="am-section-heading"><h4>关联依据</h4><span>{group.evidence.length}{group.evidence_truncated ? '+' : ''} 项</span></div>
            <div className="am-evidence">{group.evidence.map(item => {
              const Icon = relationshipIcons[item.type] ?? Network
              return <article key={`${item.type}:${item.key}`} className="am-evidence-row">
                <div className="am-evidence-row__heading"><span className={`am-evidence-kind am-evidence-kind--${item.source}`}><Icon aria-hidden="true" /><strong>{relationshipLabels[item.type] ?? item.type}</strong></span><Badge variant="outline">{item.source === 'login' ? '成功登录审计' : 'API 调用日志'}</Badge></div>
                <div className="am-evidence-row__identity">{evidenceLink(item)}<span>{item.users} 个账号 · {item.events} 条事件</span></div>
                <p>{item.description}</p>
                <details className="am-evidence-records"><summary>记录与时间<ChevronDown className="h-3 w-3" aria-hidden="true" /></summary><div><p>{time(item.first_seen)} 至 {time(item.last_seen)}</p><p className="font-mono">{item.event_ids.join(' · ')}{item.truncated ? ' · 仅显示前 20 条 ID' : ''}</p></div></details>
              </article>
            })}</div>
            {group.evidence_truncated && <p className="text-xs text-amber-600">显示前 100 项证据，事件总数使用全部证据计算。</p>}
            <div className="am-section-heading"><h4>关联账号</h4><span>{group.truncated ? `${group.members.length} / ${group.total_users}` : group.members.length} 个账号</span></div>
            <div className="am-members-desktop"><Table className="min-w-[960px]" containerClassName="scroll-region scroll-region--lg" containerLabel="关联账号明细"><TableHeader><TableRow>{['账号', 'AI 多号复核', '登录 / 调用', '登录 IP', '调用 IP', '令牌', '操作'].map(label => <TableHead key={label}>{label}</TableHead>)}</TableRow></TableHeader><TableBody>{group.members.map(member => <TableRow key={member.user.id}>
              <TableCell>{memberIdentity(member)}<p className="am-member-last">最近 {time(member.last_seen)}</p></TableCell>
              <TableCell><MatrixReviewStatus review={member.ai_review} />{!!member.ai_review?.assessed_at && <p className="am-member-last">{time(member.ai_review.assessed_at)}</p>}</TableCell>
              <TableCell><div className="am-member-counts"><span>登录 <strong>{numbers.format(member.login_events)}</strong></span><span>调用 <strong>{numbers.format(member.call_events)}</strong></span></div></TableCell>
              <TableCell>{memberIPs(member, 'login')}</TableCell>
              <TableCell>{memberIPs(member, 'api_call')}</TableCell>
              <TableCell>{memberTokens(member)}{member.details_truncated && <span className="text-xs text-amber-600">每类最多 50 项</span>}</TableCell>
              <TableCell>{banButton(member)}</TableCell>
            </TableRow>)}</TableBody></Table></div>
            <div className="am-members-mobile" role="list" aria-label="关联账号明细">{group.members.map(member => <article key={member.user.id} className="am-member" role="listitem">
              <header>{memberIdentity(member)}</header>
              <MatrixReviewStatus review={member.ai_review} />
              <div className="am-member-counts"><span>登录 <strong>{numbers.format(member.login_events)}</strong></span><span>调用 <strong>{numbers.format(member.call_events)}</strong></span><span className="am-member-last">最近 {shortTime(member.last_seen)}</span></div>
              <dl className="am-member-values">
                <div><dt><LogIn aria-hidden="true" />登录 IP</dt><dd>{memberIPs(member, 'login')}</dd></div>
                <div><dt><Globe aria-hidden="true" />调用 IP</dt><dd>{memberIPs(member, 'api_call')}</dd></div>
                <div><dt><KeyRound aria-hidden="true" />调用令牌</dt><dd>{memberTokens(member)}</dd></div>
              </dl>
              {member.details_truncated && <p className="text-xs text-amber-600">每类显示前 50 项</p>}
              {onBanUser && <div className="mt-3 flex justify-end">{banButton(member)}</div>}
            </article>)}</div>
            {group.truncated && <p className="text-xs text-amber-600">显示其中 {group.members.length} 个账号，总人数为完整统计。</p>}
            <p className="am-group-span">本组首次观测 {time(group.first_seen)} · 最近观测 {time(group.last_seen)}</p>
          </section>}
        </div>}
    {matrix && <div className="flex flex-wrap items-center justify-between gap-3 border-t pt-3 text-xs text-muted-foreground"><span>匹配 {matrix.total_groups} 组 / 全窗口 {matrix.all_groups} 组</span><div className="flex items-center gap-2"><Button type="button" size="icon" variant="outline" className="h-8 w-8" disabled={loading || page <= 1} aria-label="上一页关联组" title="上一页" onClick={() => setPage(value => value - 1)}><ChevronLeft className="h-4 w-4" /></Button><span>{page} / {Math.max(1, Math.ceil(matrix.total_groups / PAGE_SIZE))}</span><Button type="button" size="icon" variant="outline" className="h-8 w-8" disabled={loading || !matrix.has_more} aria-label="下一页关联组" title="下一页" onClick={() => setPage(value => value + 1)}><ChevronRight className="h-4 w-4" /></Button></div></div>}
  </section>
}
