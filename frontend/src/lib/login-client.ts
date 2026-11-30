import UAParser from 'ua-parser-js'

export type LoginClientDescription = {
  browser: string
  os: string
  deviceName: string
  deviceType: 'desktop' | 'mobile' | 'tablet' | 'bot' | 'other' | 'unknown'
  source: 'audit_user_agent' | 'historical_fields' | 'missing'
  recognized: boolean
}

function displayValue(value: string | undefined) {
  return value?.trim().slice(0, 100) || ''
}

export function describeLoginClient(userAgent?: string, device?: Record<string, string>): LoginClientDescription {
  const agent = userAgent?.trim().slice(0, 1024) || ''
  if (agent) {
    const parsed = new UAParser(agent).getResult()
    const recognized = Boolean(parsed.browser.name || parsed.os.name || parsed.device.model || parsed.device.type)
    const desktopOS = ['Windows', 'Mac OS', 'Linux', 'Ubuntu', 'Debian', 'Fedora', 'Chrome OS', 'Chromium OS']
      .includes(parsed.os.name || '')
    const deviceType: LoginClientDescription['deviceType'] = parsed.device.type === 'mobile'
      ? 'mobile' : parsed.device.type === 'tablet' ? 'tablet'
        : parsed.device.type ? 'other' : desktopOS ? 'desktop' : 'unknown'
    const model = [parsed.device.vendor, parsed.device.model].filter(Boolean).join(' ')
    const deviceName = model || (deviceType === 'desktop' ? '电脑' : deviceType === 'mobile' ? '手机'
      : deviceType === 'tablet' ? '平板' : '设备类型未识别')
    return {
      browser: parsed.browser.name ? [parsed.browser.name, parsed.browser.major].filter(Boolean).join(' ') : '浏览器未识别',
      os: parsed.os.name ? [parsed.os.name, parsed.os.version].filter(Boolean).join(' ') : '系统未识别',
      deviceName,
      deviceType,
      source: 'audit_user_agent',
      recognized,
    }
  }
  const browser = displayValue(device?.browser)
  const os = displayValue(device?.platform)
  if (browser || os) {
    return {
      browser: browser || '未记录浏览器',
      os: os || '未记录系统',
      deviceName: '设备类型未记录',
      deviceType: 'unknown',
      source: 'historical_fields',
      recognized: true,
    }
  }
  return {
    browser: '未记录浏览器',
    os: '未记录系统',
    deviceName: '未记录客户端',
    deviceType: 'unknown',
    source: 'missing',
    recognized: false,
  }
}
