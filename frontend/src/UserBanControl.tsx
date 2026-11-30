import { useEffect, useRef, useState } from 'react'
import { Loader2, ShieldBan } from 'lucide-react'
import { actionKey, ApiError, getAuthRevision, requestJSON, UI_PREVIEW_ONLY } from './api'
import { Button } from './components/ui/button'
import BanConfirmDialog from './BanConfirmDialog'

const manualBanReason = '后台人工封禁'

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
  const authRevision = getAuthRevision()
  const scope = JSON.stringify([user.id, user.role, user.status, tokenVersion, session, authRevision])
  const currentScope = useRef(scope)
  currentScope.current = scope
  const [confirmation, setConfirmation] = useState<string | null>(null)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const request = useRef<AbortController | null>(null)
  const inFlight = useRef(false)
  const attempt = useRef<{ scope: string; key: string } | null>(null)
  const callbacks = useRef({ onChanged, onUnauthorized })
  callbacks.current = { onChanged, onUnauthorized }
  const protectedUser = user.role >= 10
  const canBan = !UI_PREVIEW_ONLY && Number.isSafeInteger(user.id) && user.id > 0 &&
    Number.isFinite(user.role) && !protectedUser && user.status === 1

  useEffect(() => {
    setError('')
    setBusy(false)
    setConfirmation(null)
    request.current?.abort()
    request.current = null
    inFlight.current = false
    attempt.current = null
    return () => {
      request.current?.abort()
      request.current = null
    }
  }, [scope])

  async function ban() {
    if (getAuthRevision() !== authRevision) { setConfirmation(null); return }
    if (!canBan || confirmation !== scope || currentScope.current !== scope || inFlight.current) return
    if (!attempt.current || attempt.current.scope !== scope) {
      attempt.current = { scope, key: actionKey() }
    }
    const controller = new AbortController()
    inFlight.current = true
    request.current = controller
    setBusy(true)
    setError('')
    try {
      const result = await requestJSON<BanResult>('/api/risk/actions', {
        method: 'POST', headers: { 'Idempotency-Key': attempt.current.key },
        body: JSON.stringify({ user_id: user.id, action: 'ban', reason: manualBanReason }),
      }, controller.signal)
      if (controller.signal.aborted || currentScope.current !== scope) return
      if (result.action?.user_id !== user.id || result.action.action !== 'ban' ||
        !['verified', 'noop'].includes(result.action.state) || result.action.after?.status !== 2) {
        throw new Error('服务器尚未确认该账号已封禁，请刷新详情并在处置历史核对。')
      }
      const warning = result.warning || (result.action.remark_sync && result.action.remark_sync.state !== 'synced'
        ? `封禁已确认，但用户备注尚未同步：${result.action.remark_sync.error || '请在处置历史核对。'}` : '')
      setConfirmation(null)
      attempt.current = null
      window.dispatchEvent(new Event('siteadmin:entities-changed'))
      callbacks.current.onChanged({ message: `${user.username || `用户 #${user.id}`} 已封禁。`, warning })
    } catch (cause) {
      if (controller.signal.aborted || currentScope.current !== scope) return
      setError(banError(cause))
      if (cause instanceof ApiError && cause.status === 401) callbacks.current.onUnauthorized()
    } finally {
      if (request.current === controller) {
        request.current = null
        inFlight.current = false
        if (!controller.signal.aborted && currentScope.current === scope) setBusy(false)
      }
    }
  }

  return <div className="min-w-0">
    <Button type="button" size="sm" variant="destructive" disabled={!canBan || busy} onClick={() => { setError(''); setConfirmation(scope) }}
      title={protectedUser ? '管理员账号受保护' : user.status === 2 ? '该用户已封禁' : !canBan ? '账号状态不可用' : '确认后封禁此用户'}>
      {busy ? <Loader2 className="mr-2 h-4 w-4 animate-spin" /> : <ShieldBan className="mr-2 h-4 w-4" />}
      {protectedUser ? '管理员受保护' : user.status === 2 ? '已封禁' : busy ? '正在封禁…' : '封禁用户'}
    </Button>
    {confirmation === scope && canBan && <BanConfirmDialog userId={user.id} username={user.username}
      busy={busy} error={error} onCancel={() => setConfirmation(null)} onConfirm={() => void ban()} />}
  </div>
}
