import { useEffect, useRef, useState } from 'react'
import type { FormEvent } from 'react'
import { Loader2, ShieldBan } from 'lucide-react'
import { actionKey, ApiError, requestJSON, UI_PREVIEW_ONLY } from './api'
import { AdminDialog, Notice } from './ModuleUI'
import { Button } from './components/ui/button'

type BanUser = {
  id: number
  username: string
  display_name?: string
  role: number
  status: number
}
type BanResult = {
  action: {
    user_id: number
    action: string
    state: string
    after: { status: number }
    remark_sync?: { state: string; error?: string }
  }
  warning?: string
}
type Confirmation = { scope: string; user: BanUser }
export type UserBanOutcome = { message: string; warning?: string }

function banError(cause: unknown) {
  const text = cause instanceof Error ? cause.message : '封禁未确认，请刷新账号状态后核对。'
  const labels: Record<string, string> = {
    'administrator accounts are excluded from risk actions': '管理员账号受保护，未执行封禁。',
    'unsupported current user status': '账号当前状态已变化，请刷新详情后核对。',
    'another action is already processing this user': '该账号正在处理其他操作，请稍后核对。',
    'upstream action failed; its state is recorded for reconciliation': '上游操作未确认，记录已保存，请刷新详情并在处置历史核对。',
    'upstream status could not be verified; inspect the action record': '上游状态暂未核实，不能视为已封禁，请在处置历史核对。',
  }
  return labels[text] ?? text
}

export default function UserBanControl({ user, tokenVersion = 0, onChanged, onUnauthorized }: {
  user: BanUser
  tokenVersion?: number
  onChanged: (outcome: UserBanOutcome) => void
  onUnauthorized: () => void
}) {
  const session = sessionStorage.getItem('siteadmin-token')
  const scope = JSON.stringify([user.id, tokenVersion, session])
  const scopeRef = useRef(scope)
  scopeRef.current = scope
  const [confirmation, setConfirmation] = useState<Confirmation | null>(null)
  const [reason, setReason] = useState('')
  const [note, setNote] = useState('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const request = useRef<AbortController | null>(null)
  const attempt = useRef<{ payload: string; key: string } | null>(null)
  const callbacks = useRef({ onChanged, onUnauthorized })
  callbacks.current = { onChanged, onUnauthorized }
  const current = confirmation?.scope === scope ? confirmation : null
  const protectedUser = user.role >= 10
  const canBan = !UI_PREVIEW_ONLY && Number.isSafeInteger(user.id) && user.id > 0 &&
    !protectedUser && user.status === 1

  useEffect(() => {
    setConfirmation(null)
    setBusy(false)
    request.current?.abort()
    request.current = null
    attempt.current = null
    return () => {
      request.current?.abort()
      request.current = null
    }
  }, [scope])

  function open() {
    if (!canBan || request.current) return
    setConfirmation({ scope, user: { ...user } })
    setReason('')
    setNote('')
    setError('')
    attempt.current = null
  }

  async function submit(event: FormEvent) {
    event.preventDefault()
    if (!current || !canBan || request.current || !reason.trim()) return
    if ([...note.trim()].length > 255) {
      setError('追加用户备注最多 255 字，原备注与风控标记合计超长时会提示修改。')
      return
    }
    const payload = JSON.stringify({ user_id: current.user.id, action: 'ban', reason: reason.trim(), note: note.trim() })
    if (!attempt.current || attempt.current.payload !== payload) attempt.current = { payload, key: actionKey() }
    const controller = new AbortController()
    request.current = controller
    const submittedScope = scope
    setBusy(true)
    setError('')
    try {
      const result = await requestJSON<BanResult>('/api/risk/actions', {
        method: 'POST', headers: { 'Idempotency-Key': attempt.current.key }, body: payload,
      }, controller.signal)
      if (controller.signal.aborted || submittedScope !== scopeRef.current) return
      if (result.action?.user_id !== current.user.id || result.action.action !== 'ban' ||
        !['verified', 'noop'].includes(result.action.state) || result.action.after?.status !== 2) {
        throw new Error('服务器尚未确认该账号已封禁，请刷新详情并在处置历史核对。')
      }
      setConfirmation(null)
      const warning = result.warning || (result.action.remark_sync && result.action.remark_sync.state !== 'synced'
        ? `封禁已确认，但用户备注尚未同步：${result.action.remark_sync.error || '请在处置历史核对。'}` : '')
      window.dispatchEvent(new Event('siteadmin:entities-changed'))
      callbacks.current.onChanged({ message: `${current.user.username || `用户 #${current.user.id}`} 已封禁。`, warning })
    } catch (cause) {
      if (controller.signal.aborted || submittedScope !== scopeRef.current) return
      setError(banError(cause))
      if (cause instanceof ApiError && cause.status === 401) callbacks.current.onUnauthorized()
    } finally {
      if (request.current === controller) request.current = null
      if (!controller.signal.aborted && submittedScope === scopeRef.current) setBusy(false)
    }
  }

  return <>
    <Button type="button" size="sm" variant="destructive" disabled={!canBan || busy} onClick={open}
      title={protectedUser ? '管理员账号受保护' : user.status === 2 ? '该用户已封禁' : user.status !== 1 ? '账号状态不可用' : '填写原因后封禁此用户'}>
      <ShieldBan className="mr-2 h-4 w-4" />{protectedUser ? '管理员受保护' : user.status === 2 ? '已封禁' : '封禁用户'}
    </Button>
    {current && <AdminDialog title="封禁用户" onClose={() => { if (!request.current) setConfirmation(null) }}>
      <form className="um-action-form" onSubmit={event => void submit(event)}>
        <div className="min-w-0 rounded-lg border border-destructive/20 bg-destructive/5 p-3">
          <p className="break-all font-medium">{current.user.display_name || current.user.username}</p>
          <p className="mt-1 break-all text-xs text-muted-foreground">{current.user.username} · 用户 #{current.user.id}</p>
        </div>
        <p className="text-sm leading-relaxed text-muted-foreground">封禁会停用该账号并撤销有效会话，操作原因与结果保留在处置历史。</p>
        <label className="um-field"><span>封禁原因 <span className="text-destructive">*</span></span>
          <textarea className="um-textarea" aria-label="封禁原因" rows={3} maxLength={500} required
            disabled={busy} value={reason} onChange={event => setReason(event.target.value)} placeholder="填写已核实的封禁原因" />
        </label>
        <label className="um-field"><span>追加用户备注（选填）</span>
          <textarea className="um-textarea" aria-label="追加用户备注" rows={2} maxLength={255}
            disabled={busy} value={note} onChange={event => setNote(event.target.value)} placeholder="记录关联账号或复核结果" />
          <small className="text-xs leading-relaxed text-muted-foreground">保留原备注并追加，仅管理员可见；原内容与标记合计最多 255 字。</small>
        </label>
        {error && <Notice kind="error">{error}</Notice>}
        <div className="um-dialog-actions">
          <Button type="button" variant="outline" disabled={busy} onClick={() => setConfirmation(null)}>取消</Button>
          <Button type="submit" variant="destructive" disabled={busy || !reason.trim()}>
            {busy ? <Loader2 className="mr-2 h-4 w-4 animate-spin" /> : <ShieldBan className="mr-2 h-4 w-4" />}
            {busy ? '正在封禁…' : '确认封禁'}
          </Button>
        </div>
      </form>
    </AdminDialog>}
  </>
}
