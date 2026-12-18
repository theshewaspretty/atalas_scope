import { BarChart, PieChart } from 'echarts/charts'
import { GridComponent, LegendComponent, TooltipComponent } from 'echarts/components'
import * as echarts from 'echarts/core'
import { CanvasRenderer } from 'echarts/renderers'
import { useEffect, useRef } from 'react'

echarts.use([BarChart, PieChart, GridComponent, LegendComponent, TooltipComponent, CanvasRenderer])

export const CHART_TEXT = '#94a3b8'
export const CHART_AXIS = '#22355c'

/** Thin Apache ECharts wrapper. `onClick` receives the clicked data item. */
export default function EChart({ option, height = 240, onClick }: { option: any; height?: number; onClick?: (params: any) => void }) {
  const ref = useRef<HTMLDivElement>(null)
  const chart = useRef<echarts.ECharts | null>(null)
  const click = useRef(onClick)
  click.current = onClick

  useEffect(() => {
    if (!ref.current) return
    const c = echarts.init(ref.current, undefined, { renderer: 'canvas' })
    chart.current = c
    c.on('click', (p) => click.current?.(p))
    const ro = new ResizeObserver(() => c.resize())
    ro.observe(ref.current)
    return () => {
      ro.disconnect()
      c.dispose()
      chart.current = null
    }
  }, [])

  useEffect(() => {
    chart.current?.setOption(
      {
        backgroundColor: 'transparent',
        textStyle: { color: CHART_TEXT, fontFamily: 'inherit' },
        tooltip: { backgroundColor: '#0a1224', borderColor: '#22355c', textStyle: { color: '#e2e8f0', fontSize: 12 } },
        ...option,
      },
      true,
    )
  }, [option])

  return <div ref={ref} style={{ height, cursor: onClick ? 'pointer' : 'default' }} />
}
