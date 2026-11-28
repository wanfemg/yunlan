import { useMemo, useState } from 'react'
import { Box } from 'lucide-react'
import type { ModelUsage } from './types'
import { Badge } from './components/ui/badge'
import { Button } from './components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from './components/ui/card'

const colors = ['#3b82f6', '#10b981', '#8b5cf6', '#f97316', '#ec4899', '#06b6d4', '#eab308', '#f43f5e']
const counts = new Intl.NumberFormat('zh-CN')

function numeric(value: number) {
  return Number.isFinite(value) ? Math.max(0, value) : 0
}

function consumption(quota: number, quotaPerUnit: number) {
  if (!Number.isFinite(quotaPerUnit) || quotaPerUnit <= 0) return `${counts.format(quota)} 额度`
  return new Intl.NumberFormat('zh-CN', {
    style: 'currency', currency: 'USD', minimumFractionDigits: 2,
    maximumFractionDigits: quota / quotaPerUnit < 1 ? 4 : 2,
  }).format(quota / quotaPerUnit)
}

export default function ModelUsageChart({ models, quotaPerUnit, periodLabel, emptyLabel }: {
  models: ModelUsage[]
  quotaPerUnit: number
  periodLabel: string
  emptyLabel: string
}) {
  const [metric, setMetric] = useState<'requests' | 'quota'>('requests')
  const rows = useMemo(() => [...models].sort((left, right) =>
    numeric(right[metric]) - numeric(left[metric]) || left.model.localeCompare(right.model),
  ).slice(0, 8), [models, metric])
  const maximum = Math.max(1, ...rows.map(row => numeric(row[metric])))
  const metricLabel = metric === 'requests' ? '请求数量' : '消耗额度'

  return <Card className="flex h-full min-w-0 flex-col overflow-hidden border-border/60 shadow-sm" aria-label="模型使用分布">
    <CardHeader>
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <CardTitle className="flex items-center gap-2 text-lg"><Box className="h-5 w-5 shrink-0 text-muted-foreground" />模型使用分布</CardTitle>
          <CardDescription className="mt-1.5">{periodLabel}内按{metricLabel}排序 · Top 8</CardDescription>
        </div>
        <div className="inline-flex shrink-0 rounded-lg border bg-muted/50 p-1" role="group" aria-label="模型用量排序">
          <Button type="button" size="sm" variant={metric === 'requests' ? 'default' : 'ghost'} className="h-7 px-2.5 text-xs" aria-pressed={metric === 'requests'} onClick={() => setMetric('requests')}>按请求</Button>
          <Button type="button" size="sm" variant={metric === 'quota' ? 'default' : 'ghost'} className="h-7 px-2.5 text-xs" aria-pressed={metric === 'quota'} onClick={() => setMetric('quota')}>按消耗</Button>
        </div>
      </div>
    </CardHeader>
    <CardContent className="min-w-0 flex-1 pb-6 pt-0">
      {rows.length ? <ol className="divide-y" aria-label={`模型${metricLabel}排行`} data-model-metric={metric}>
        {rows.map((row, index) => {
          const model = row.model.trim() || '未知模型'
          const value = metric === 'requests' ? `${counts.format(numeric(row.requests))} 次` : consumption(numeric(row.quota), quotaPerUnit)
          const tooltip = `${model}\n请求数量：${counts.format(numeric(row.requests))} 次\n消耗额度：${consumption(numeric(row.quota), quotaPerUnit)}`
          return <li key={row.model} className="space-y-2.5 py-3.5 first:pt-1 last:pb-0" data-model-name={model} data-model-value={numeric(row[metric])} title={tooltip}>
            <div className="grid min-w-0 grid-cols-1 items-start gap-x-3 gap-y-1.5 sm:grid-cols-[minmax(0,1fr)_auto]">
              <div className="flex min-w-0 items-start gap-2">
                <span className="mt-1.5 h-2 w-2 shrink-0 rounded-sm" style={{ backgroundColor: colors[index % colors.length] }} aria-hidden="true" />
                <span className="min-w-0 break-all text-sm font-medium leading-5">{model}</span>
              </div>
              <div className="flex items-center gap-2 pl-4 text-sm font-semibold tabular-nums sm:justify-end sm:pl-0">
                <span>{value}</span><Badge variant="outline" className="px-1.5 py-0 text-[10px] font-normal">{metricLabel}</Badge>
              </div>
            </div>
            <div className="h-2.5 overflow-hidden rounded-sm bg-muted/60" aria-hidden="true">
              <div className="h-full rounded-sm transition-[width] duration-300" style={{ width: `${numeric(row[metric]) / maximum * 100}%`, backgroundColor: colors[index % colors.length] }} />
            </div>
          </li>
        })}
      </ol> : <div className="flex min-h-[300px] items-center justify-center rounded-lg bg-muted/20 text-sm text-muted-foreground">{emptyLabel}</div>}
    </CardContent>
  </Card>
}
