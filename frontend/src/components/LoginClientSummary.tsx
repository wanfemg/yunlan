import { CircleHelp, Globe, Laptop, Smartphone, Tablet } from 'lucide-react'
import { describeLoginClient } from '../lib/login-client'
import './login-client-summary.css'

export function LoginClientSummary({ userAgent, device, compact = false }: {
  userAgent?: string
  device?: Record<string, string>
  compact?: boolean
}) {
  const client = describeLoginClient(userAgent, device)
  const Icon = client.deviceType === 'mobile' ? Smartphone : client.deviceType === 'tablet' ? Tablet
    : client.deviceType === 'desktop' ? Laptop : client.recognized ? Globe : CircleHelp
  const sourceLabel = client.source === 'audit_user_agent' ? '登录 UA 识别'
    : client.source === 'historical_fields' ? '历史设备字段' : '审计未提供客户端'
  return <span className={`login-client-summary${compact ? ' login-client-summary--compact' : ''}`}>
    <span className="login-client-summary__icon"><Icon aria-hidden="true" /></span>
    <span className="login-client-summary__text">
      <span className="login-client-summary__heading">
        <strong>{client.source === 'missing' ? client.deviceName : client.browser}</strong>
        {client.source !== 'missing' && <span className="login-client-summary__os">{client.os}</span>}
      </span>
      <span className="login-client-summary__meta">
        {client.source !== 'missing' && <span>{client.deviceName}</span>}
        <span className="login-client-summary__source">{sourceLabel}</span>
      </span>
    </span>
  </span>
}

export default LoginClientSummary
