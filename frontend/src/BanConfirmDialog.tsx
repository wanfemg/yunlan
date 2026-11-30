import { Loader2, ShieldBan } from 'lucide-react'
import { AdminDialog, Notice } from './ModuleUI'
import { Button } from './components/ui/button'

export default function BanConfirmDialog({ userId, username, busy = false, error, note, onCancel, onConfirm }: {
  userId: number
  username?: string
  busy?: boolean
  error?: string
  note?: string
  onCancel: () => void
  onConfirm: () => void
}) {
  return <AdminDialog title="确认封禁账号" onClose={() => { if (!busy) onCancel() }}>
    <div className="space-y-4">
      <p className="break-words text-sm leading-relaxed">确认立即封禁账号 <strong>{username ? `${username}（#${userId}）` : `#${userId}`}</strong>？</p>
      <p className="text-sm leading-relaxed text-muted-foreground">确认后将立即停用该账号。</p>
      {note && <p className="whitespace-pre-wrap break-words border-y py-3 text-xs leading-relaxed text-muted-foreground">{note}</p>}
      {error && <Notice kind="error">{error}</Notice>}
      <div className="flex flex-wrap justify-end gap-2 border-t pt-4">
        <Button type="button" variant="outline" disabled={busy} onClick={onCancel}>取消</Button>
        <Button type="button" variant="destructive" disabled={busy} onClick={onConfirm}>
          {busy ? <Loader2 className="mr-2 h-4 w-4 animate-spin" /> : <ShieldBan className="mr-2 h-4 w-4" />}
          {busy ? '正在封禁…' : '确认封禁'}
        </Button>
      </div>
    </div>
  </AdminDialog>
}
