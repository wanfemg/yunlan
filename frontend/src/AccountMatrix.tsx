import { useEffect, useRef, useState } from 'react'
import type { ReactNode } from 'react'
import { ChevronLeft, ChevronRight, KeyRound, LoaderCircle, Search, ShieldAlert, UsersRound } from 'lucide-react'
import { ApiError, requestJSON, UI_PREVIEW_ONLY } from './api'
import { useIPDetails } from './IPDetailsContext'
import { Notice } from './ModuleUI'
import { UserIdentityButton } from './components/UserIdentityButton'
import { Badge } from './components/ui/badge'
import { Button } from './components/ui/button'
import { Input } from './components/ui/input'
import { Select } from './components/ui/select'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from './components/ui/table'

type Evidence = {
  type: string; strength: string; key: string; source: 'api_call' | 'login'
  description: string; events: number; users: number; first_seen: number; last_seen: number
  event_ids: string[]; truncated: boolean
}
type Member = {
  user: { id: number; username: string; display_name?: string; email?: string; group?: string }
  browser_ids?: string[]; login_ips?: string[]; call_ips?: string[]; token_ids?: string[]
  inviter_id?: number; login_events: number; call_events: number; first_seen: number; last_seen: number
  details_truncated: boolean
}
type Group = {
  id: string; strength: string; level: string; reason: string; members: Member[]; evidence: Evidence[]
  total_users: number; total_events: number; login_events: number; call_events: number
  first_seen: number; last_seen: number; truncated: boolean; evidence_truncated: boolean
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
const confidenceLabels: Record<string, string> = { high: '直接关联证据', medium: '辅助关联', low: '共享出口线索' }
const sourceStatusLabels: Record<string, string> = {
  available: '来源可读', unavailable: '原生结构不可用', unconfigured: '日志库未配置',
  error: '最近同步失败', not_checked: '尚未同步', demo: '演示样本',
}
const numbers = new Intl.NumberFormat('zh-CN')
const PAGE_SIZE = 10

function MatrixValues({ values, label, render }: {
  values?: string[]; label: string; render: (value: string) => ReactNode
}) {
  if (!values?.length) return <span className="text-xs text-muted-foreground">未观测</span>
  return <div className="max-w-52 space-y-1.5">
    <div className="flex flex-wrap gap-1.5">{values.slice(0, 3).map(value => <span key={value}>{render(value)}</span>)}</div>
    {values.length > 3 && <details className="text-xs"><summary className="cursor-pointer text-muted-foreground">另 {values.length - 3} 个{label}</summary><div className="mt-2 flex max-h-36 flex-wrap gap-1.5 overflow-auto">{values.slice(3).map(value => <span key={value}>{render(value)}</span>)}</div></details>}
  </div>
}

export default function AccountMatrix({ tokenVersion, revision, onUnauthorized, onReviewGroup, actionsDisabled = false }: {
  tokenVersion: number; revision: number; onUnauthorized: () => void
  onReviewGroup?: (selection: MatrixReviewSelection) => void; actionsDisabled?: boolean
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
  const chooseFilter = (setter: (value: string) => void, value: string) => { setter(value); setPage(1) }
  const inspectIP = (ip: string, source: 'api_call' | 'login', userId?: number) => {
    if (range) openIP({ ip, source, userId, ...range, period: 'custom', view: 'events' })
  }
  const evidenceLink = (item: Evidence) => item.type === 'shared_login_ip' || item.type === 'shared_call_ip'
    ? <button type="button" className="ip-inline-button font-mono" onClick={() => inspectIP(item.key, item.source)}>{item.key}</button>
    : item.type === 'shared_token'
      ? <button type="button" className="ip-inline-button font-mono" onClick={() => openToken(Number(item.key), undefined, 'custom', range)}>令牌 #{item.key}</button>
      : <code className="break-all text-xs">{item.key}</code>

  return <section className="min-w-0 space-y-4" aria-label="账号矩阵">
    <div className="flex flex-wrap items-center justify-between gap-3">
      <h2 className="flex items-center gap-2 text-lg font-semibold"><UsersRound className="h-5 w-5" />账号矩阵</h2>
      <span className="text-xs text-muted-foreground">{matrix ? `${numbers.format(matrix.total_groups)} 个匹配组 · 全窗口 ${numbers.format(matrix.linked_users)} 个关联账号` : '登录与调用来源'}</span>
    </div>
    <form className="grid gap-3 sm:grid-cols-2 xl:grid-cols-[130px_170px_150px_120px_minmax(180px,1fr)_auto]" onSubmit={event => { event.preventDefault(); setSearch(searchDraft.trim()); setPage(1) }}>
      <label className="space-y-1 text-xs text-muted-foreground"><span>时间窗口</span><Select value={period} onChange={event => chooseFilter(setPeriod, event.target.value)}><option value="24h">最近 24 小时</option><option value="7d">最近 7 天</option><option value="30d">最近 30 天</option></Select></label>
      <label className="space-y-1 text-xs text-muted-foreground"><span>关系类型</span><Select value={relation} onChange={event => chooseFilter(setRelation, event.target.value)}><option value="all">全部关系</option>{Object.entries(relationshipLabels).map(([key, value]) => <option key={key} value={key}>{value}</option>)}<option value="multiple">多项证据</option></Select></label>
      <label className="space-y-1 text-xs text-muted-foreground"><span>证据强度</span><Select value={strength} onChange={event => chooseFilter(setStrength, event.target.value)}><option value="all">全部强度</option><option value="high">直接关联证据</option><option value="low">共享出口线索</option></Select></label>
      <label className="space-y-1 text-xs text-muted-foreground"><span>最少账号</span><Select value={minUsers} onChange={event => chooseFilter(setMinUsers, event.target.value)}>{[2, 3, 5, 10].map(value => <option key={value} value={value}>{value} 个</option>)}</Select></label>
      <label className="space-y-1 text-xs text-muted-foreground"><span>账号、IP、令牌或分组</span><Input value={searchDraft} onChange={event => setSearchDraft(event.target.value)} maxLength={128} placeholder="搜索已观测关系" /></label>
      <Button variant="outline" type="submit" className="self-end" disabled={loading || UI_PREVIEW_ONLY}><Search className="mr-2 h-4 w-4" />查询</Button>
    </form>
    {error && <Notice kind="error">{error}</Notice>}
    {matrix && <>
      <div className="flex flex-wrap gap-x-5 gap-y-2 border-y py-3 text-xs text-muted-foreground">
        <span>{time(matrix.window_start)} 至 {time(matrix.window_end - 1)} · {matrix.timezone}</span>
        <span>成功登录 {numbers.format(matrix.coverage.login_events)} 条</span><span>调用 {numbers.format(matrix.coverage.call_events)} 条</span>
        <span>原生审计 {numbers.format(matrix.coverage.native_login_events)} 条</span><span>历史 BrowserID {numbers.format(matrix.coverage.browser_events)} 条</span>
      </div>
      <details className="rounded-lg border px-3 py-2 text-xs text-muted-foreground"><summary className="cursor-pointer font-medium">来源与覆盖</summary><div className="mt-3 space-y-2 leading-5">
        <p>登录审计：{sourceStatusLabels[matrix.login_audit.state] ?? matrix.login_audit.state} · 最近同步 {time(matrix.login_audit.last_sync)} · {matrix.login_audit.complete ? '本轮已追平' : '完整性未确认'}。</p>
        <p>IP 缺失 {numbers.format(matrix.coverage.missing_ip_events)}，无效 {numbers.format(matrix.coverage.invalid_ip_events)}，非公网 {numbers.format(matrix.coverage.non_public_ip_events)}，账号未关联 {numbers.format(matrix.coverage.unknown_user_events)}。共享 IP 关联仅使用有效公网地址。</p>
        {matrix.log_read_start > 0 && <p>日志读取起点：{time(matrix.log_read_start)}，窗口及下钻沿用此范围。</p>}
        {matrix.warnings.map(value => <p key={value}>{value}</p>)}
      </div></details>
    </>}
    {loading ? <div className="flex min-h-64 items-center justify-center gap-2 text-sm text-muted-foreground"><LoaderCircle className="h-5 w-5 animate-spin" />正在读取账号关系…</div>
      : !matrix?.groups.length ? <div className="flex min-h-52 flex-col items-center justify-center gap-2 border-y py-8"><UsersRound className="h-7 w-7 text-muted-foreground" /><p className="text-sm">{UI_PREVIEW_ONLY ? '数据获取已暂停' : error ? '账号矩阵暂不可用' : '当前筛选没有多账号直接关联'}</p><p className="max-w-xl text-center text-xs leading-5 text-muted-foreground">缺失的历史不作安全结论；同一 User-Agent 不建立设备关联。</p></div>
        : <div className="grid min-w-0 gap-5 lg:grid-cols-[270px_minmax(0,1fr)]">
          <nav className="space-y-1 border-b pb-4 lg:border-b-0 lg:border-r lg:pb-0 lg:pr-4" aria-label="账号关联组">{matrix.groups.map(item => <button key={item.id} type="button" aria-pressed={item.id === selected} onClick={() => setSelected(item.id)} className={`w-full rounded-md border px-3 py-3 text-left ${item.id === selected ? 'border-primary bg-primary/5' : 'border-transparent hover:bg-muted/40'}`}>
            <span className="flex items-center justify-between gap-2 text-sm font-medium"><span>{numbers.format(item.total_users)} 个账号</span><Badge variant={item.strength === 'high' ? 'warning' : 'outline'}>{item.strength === 'high' ? '直接证据' : '出口线索'}</Badge></span>
            <span className="mt-2 block truncate text-xs text-muted-foreground">{item.evidence.map(evidence => relationshipLabels[evidence.type]).filter((value, index, values) => values.indexOf(value) === index).join(' · ')}</span>
            <span className="mt-1 block text-xs text-muted-foreground">{numbers.format(item.total_events)} 条去重证据事件 · 最近 {time(item.last_seen)}</span>
          </button>)}</nav>
          {group && <div className="min-w-0 space-y-4">
            <div className="flex flex-wrap items-center gap-2"><h3 className="text-base font-semibold">{group.total_users} 个关联账号</h3><Badge variant="outline">{confidenceLabels[group.strength]}</Badge><Badge variant="secondary">人工复核</Badge><span className="ml-auto text-xs text-muted-foreground">登录 {group.login_events} · 调用 {group.call_events}</span>
              {onReviewGroup && <Button type="button" variant="outline" size="sm" disabled={actionsDisabled || UI_PREVIEW_ONLY || group.truncated || group.members.length !== group.total_users} title={group.truncated || group.members.length !== group.total_users ? '成员列表不完整，未提交局部组复核' : '复核当前组成员及当前固定窗口'} onClick={() => onReviewGroup({
                group_id: group.id, user_ids: group.members.map(member => member.user.id),
                window_start: matrix.window_start, window_end: matrix.window_end,
                total_users: group.total_users, truncated: group.truncated,
              })}><ShieldAlert className="mr-2 h-4 w-4" />复核当前组</Button>}
            </div>
            <p className="text-xs leading-5 text-muted-foreground">{time(group.first_seen)} 至 {time(group.last_seen)} · {group.total_events} 条证据事件，同一事件跨证据去重。</p>
            <div className="divide-y border-y">{group.evidence.map(item => <div key={`${item.type}:${item.key}`} className="space-y-2 py-3">
              <div className="flex flex-wrap items-center gap-2 text-xs"><strong>{relationshipLabels[item.type]}</strong><span className="text-muted-foreground">{item.source === 'login' ? '成功登录' : 'API 调用'}</span>{evidenceLink(item)}<span className="ml-auto text-muted-foreground">{item.users} 个账号 · {item.events} 条事件</span></div>
              <p className="text-xs leading-5 text-muted-foreground">{item.description}</p>
              <details className="text-xs text-muted-foreground"><summary className="cursor-pointer">{time(item.first_seen)} 至 {time(item.last_seen)}</summary><p className="mt-2 break-all font-mono">{item.event_ids.join(' · ')}{item.truncated ? ' · 仅显示前 20 条 ID' : ''}</p></details>
            </div>)}</div>
            {group.evidence_truncated && <p className="text-xs text-amber-600">显示前 100 项证据，事件总数使用全部证据计算。</p>}
            <Table className="min-w-[680px]" containerClassName="scroll-region scroll-region--lg" containerLabel="关联账号明细"><TableHeader><TableRow>{['账号', '登录 / 调用', '登录 IP', '调用 IP', '令牌'].map(label => <TableHead key={label}>{label}</TableHead>)}</TableRow></TableHeader><TableBody>{group.members.map(member => <TableRow key={member.user.id}>
              <TableCell><UserIdentityButton userId={member.user.id} username={member.user.username} displayName={member.user.display_name} group={member.user.group} compact onClick={() => openUser(member.user.id, member.user.username, 'login', range)} /><p className="mt-1 text-[11px] text-muted-foreground">最近 {time(member.last_seen)}</p>{member.inviter_id ? <button className="mt-1 text-xs text-primary" type="button" onClick={() => openUser(member.inviter_id!, undefined, 'overview', range)}>邀请人 #{member.inviter_id}</button> : null}</TableCell>
              <TableCell className="font-mono text-xs">{member.login_events} / {member.call_events}</TableCell>
              <TableCell><MatrixValues values={member.login_ips} label="登录 IP" render={ip => <button type="button" className="ip-inline-button break-all font-mono text-xs" onClick={() => inspectIP(ip, 'login', member.user.id)}>{ip}</button>} /></TableCell>
              <TableCell><MatrixValues values={member.call_ips} label="调用 IP" render={ip => <button type="button" className="ip-inline-button break-all font-mono text-xs" onClick={() => inspectIP(ip, 'api_call', member.user.id)}>{ip}</button>} /></TableCell>
              <TableCell><MatrixValues values={member.token_ids} label="令牌" render={token => <button type="button" className="ip-inline-button font-mono text-xs" onClick={() => openToken(Number(token), undefined, 'custom', range)}><KeyRound className="h-3 w-3" />#{token}</button>} />{member.details_truncated && <span className="text-xs text-amber-600">每类最多 50 项</span>}</TableCell>
            </TableRow>)}</TableBody></Table>
            {group.truncated && <p className="text-xs text-amber-600">显示其中 {group.members.length} 个账号，总人数为完整统计。</p>}
          </div>}
        </div>}
    {matrix && <div className="flex flex-wrap items-center justify-between gap-3 border-t pt-3 text-xs text-muted-foreground"><span>匹配 {matrix.total_groups} 组 / 全窗口 {matrix.all_groups} 组</span><div className="flex items-center gap-2"><Button type="button" size="icon" variant="outline" className="h-8 w-8" disabled={loading || page <= 1} aria-label="上一页关联组" title="上一页" onClick={() => setPage(value => value - 1)}><ChevronLeft className="h-4 w-4" /></Button><span>{page} / {Math.max(1, Math.ceil(matrix.total_groups / PAGE_SIZE))}</span><Button type="button" size="icon" variant="outline" className="h-8 w-8" disabled={loading || !matrix.has_more} aria-label="下一页关联组" title="下一页" onClick={() => setPage(value => value + 1)}><ChevronRight className="h-4 w-4" /></Button></div></div>}
  </section>
}
