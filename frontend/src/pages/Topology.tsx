import {
  Background, Controls, type Edge, Handle, MarkerType, MiniMap, type Node, type NodeProps, Position, ReactFlow,
  ReactFlowProvider, useNodesState, useReactFlow,
} from '@xyflow/react'
import '@xyflow/react/dist/style.css'
import { useEffect, useMemo, useState } from 'react'
import { Link, useNavigate, useSearchParams } from 'react-router-dom'
import { Badge, ErrorBox, PageHeader, SampleTag, Spinner, useAsync } from '../components/ui'
import { api } from '../lib/api'
import { fmtDate, fmtNum } from '../lib/format'

// ---- layout constants (pixels) -----------------------------------------------------------
const SW = 214, SH = 108, HW = 150, HH = 40, GAP = 12, PAD = 12, HEAD = 30, ENV_GAP = 44, MAX_ROW = 2700

const CONFIRMED = '#38bdf8'
const INFERRED = '#f59e0b'

type Filters = {
  hiddenEnvs: Set<number>
  os: string
  role: string
  q: string
  vulnOnly: boolean
  agentIssue: boolean
  confirmed: boolean
  inferred: boolean
  hosts: boolean
}

function severityBorder(v: any): string {
  if (v?.Critical > 0) return 'border-red-500 shadow-[0_0_0_1px_rgba(239,68,68,0.5)]'
  if (v?.High > 0) return 'border-orange-500'
  return 'border-navy-500'
}
const HEALTH_DOT: Record<string, string> = { online: 'bg-emerald-400', offline: 'bg-red-500', never: 'bg-amber-400', none: 'bg-slate-500' }
const HEALTH_TEXT: Record<string, string> = { online: 'Agent 정상', offline: 'Agent 오프라인', never: 'Agent 미수집', none: 'Agent 미설치' }

// ---- custom nodes -------------------------------------------------------------------------
function EnvNode({ data }: NodeProps) {
  const d = data as any
  return (
    <div className={`h-full w-full rounded-xl border-2 ${d.env_type === 'cloud' ? 'border-violet-500/50 bg-violet-950/20' : 'border-sky-500/50 bg-sky-950/20'}`}>
      <div className="flex items-center gap-2 px-3 py-1.5 text-[12.5px] font-semibold text-white">
        <span className={`pill ${d.env_type === 'cloud' ? 'bg-violet-500/30 text-violet-200' : 'bg-sky-500/30 text-sky-200'}`}>{d.env_type === 'cloud' ? 'CLOUD' : d.env_type === 'onprem' ? 'ON-PREM' : '미지정'}</span>
        {d.name}
        <span className="font-normal text-slate-400">{[d.cloud_vpc_id, d.cidr, d.region].filter(Boolean).join(' · ')}</span>
        <span className="ml-auto font-normal text-slate-400">서버 {d.count}대</span>
      </div>
      {d.empty && <div className="px-3 py-4 text-[12px] text-slate-500">수집된 서버 없음</div>}
    </div>
  )
}

function SubnetNode({ data }: NodeProps) {
  const d = data as any
  return (
    <div className={`h-full w-full rounded-lg border border-dashed ${d.kind === 'hosts' ? 'border-amber-600/60 bg-amber-950/10' : 'border-navy-500 bg-navy-900/60'}`}>
      <div className="flex items-center gap-2 px-2.5 py-1 text-[11.5px] text-slate-300">
        <span className="font-medium">{d.title}</span>
        {d.sub && <span className="text-slate-500">{d.sub}</span>}
        {d.source === 'agent_derived' && <span className="text-slate-500" title="Agent가 보고한 IP/넷마스크에서 계산한 서브넷">(자동 식별)</span>}
      </div>
    </div>
  )
}

function ServerNode({ data, selected }: NodeProps) {
  const s = (data as any).server
  const comps = [...s.middleware.map((m: any) => ({ ...m, kind: 'mw' })), ...s.databases.map((m: any) => ({ ...m, kind: 'db' }))]
  return (
    <div className={`h-full w-full overflow-hidden rounded-lg border bg-navy-800 px-2.5 py-1.5 text-[11.5px] ${severityBorder(s.vuln)} ${selected ? 'ring-2 ring-blue-400' : ''}`}>
      <Handle type="target" position={Position.Left} className="!h-1.5 !w-1.5 !border-0 !bg-slate-500" />
      <Handle type="source" position={Position.Right} className="!h-1.5 !w-1.5 !border-0 !bg-slate-500" />
      <div className="flex items-center gap-1.5">
        <span className={`h-2 w-2 shrink-0 rounded-full ${HEALTH_DOT[s.agent_health] ?? HEALTH_DOT.none}`} title={HEALTH_TEXT[s.agent_health]} />
        <span className="truncate text-[12.5px] font-semibold text-white" title={s.hostname}>{s.hostname}</span>
        <span className="ml-auto flex shrink-0 gap-0.5">
          {s.roles.map((r: string) => <span key={r} className="rounded bg-blue-600/40 px-1 text-[9.5px] font-semibold text-sky-100">{r}</span>)}
        </span>
      </div>
      <div className="truncate text-slate-400" title={s.os_name}>{s.primary_ip ?? 'IP ?'} · {s.os_family === 'windows' ? '⊞' : '🐧'} {s.os_name ?? 'OS 미확인'}</div>
      <div className="mt-1 flex h-[34px] flex-wrap content-start gap-1 overflow-hidden">
        {comps.map((c: any) => (
          <span key={`${c.kind}${c.id}`} className={`rounded px-1 text-[10px] leading-4 ${c.kind === 'db' ? 'bg-violet-500/25 text-violet-200' : 'bg-teal-500/20 text-teal-200'}`} title={`${c.name} ${c.version ?? ''}`}>
            {c.name.replace(/^(Apache|Oracle|Microsoft|IBM|TmaxSoft) /, '')} {c.version?.split('.').slice(0, 2).join('.') ?? ''}
          </span>
        ))}
      </div>
      <div className="flex items-center gap-1 text-[10px]">
        {s.vuln.Critical > 0 && <span className="rounded bg-red-500/30 px-1 font-semibold text-red-200">C {s.vuln.Critical}</span>}
        {s.vuln.High > 0 && <span className="rounded bg-orange-500/30 px-1 font-semibold text-orange-200">H {s.vuln.High}</span>}
        {s.vuln.needs_review > 0 && <span className="rounded bg-violet-500/25 px-1 text-violet-200" title="추가 확인 필요">? {s.vuln.needs_review}</span>}
        {s.has_eol && <span className="rounded bg-amber-500/25 px-1 text-amber-200">EOL</span>}
        {s.data_source === 'sample' && <span className="ml-auto rounded bg-amber-500/25 px-1 font-semibold text-amber-300">SAMPLE</span>}
      </div>
    </div>
  )
}

function HostNode({ data }: NodeProps) {
  const h = (data as any).host
  return (
    <div className="h-full w-full rounded-md border border-dashed border-amber-500/70 bg-navy-900 px-2 py-1 text-[10.5px]" title={h.evidence ?? ''}>
      <Handle type="target" position={Position.Left} className="!h-1.5 !w-1.5 !border-0 !bg-amber-500" />
      <Handle type="source" position={Position.Right} className="!h-1.5 !w-1.5 !border-0 !bg-amber-500" />
      <div className="truncate font-mono text-amber-200">{h.ip}</div>
      <div className="truncate text-slate-500">{h.hostname ?? '미등록 호스트'}</div>
    </div>
  )
}

const nodeTypes = { env: EnvNode, subnet: SubnetNode, server: ServerNode, host: HostNode }

// ---- graph construction from collected data ------------------------------------------------
function buildGraph(topo: any, f: Filters) {
  const nodes: Node[] = []
  const q = f.q.trim().toLowerCase()
  const pass = (s: any) =>
    (!f.os || s.os_family === f.os) &&
    (!f.role || s.roles.includes(f.role)) &&
    (!q || s.hostname.toLowerCase().includes(q) || (s.primary_ip ?? '').includes(q) ||
      [...s.middleware, ...s.databases].some((c: any) => c.name.toLowerCase().includes(q))) &&
    (!f.vulnOnly || s.vuln.Critical + s.vuln.High > 0) &&
    (!f.agentIssue || s.agent_health !== 'online')

  const envs = [...topo.environments]
  if (topo.servers.some((s: any) => !s.environment_id) || topo.unmanaged_hosts.some((h: any) => !h.environment_id))
    envs.push({ id: 0, name: '환경 미지정', env_type: 'none' })

  let x = 0, y = 0, rowH = 0, shown = 0
  for (const env of envs) {
    if (f.hiddenEnvs.has(env.id)) continue
    const servers = topo.servers.filter((s: any) => (s.environment_id ?? 0) === env.id && pass(s))
    const hosts = f.hosts ? topo.unmanaged_hosts.filter((h: any) => (h.environment_id ?? 0) === env.id) : []
    shown += servers.length

    type Group = { key: string; title: string; sub?: string; source?: string; kind: 'subnet' | 'hosts'; items: any[] }
    const groups: Group[] = []
    for (const sn of topo.subnets.filter((n: any) => n.environment_id === env.id)) {
      const items = servers.filter((s: any) => s.subnet_id === sn.id)
      if (items.length) groups.push({ key: `n${sn.id}`, title: sn.name === sn.cidr ? `Subnet ${sn.cidr}` : sn.name, sub: sn.name === sn.cidr ? sn.zone : `${sn.cidr}${sn.zone ? ` · ${sn.zone}` : ''}`, source: sn.data_source, kind: 'subnet', items })
    }
    const loose = servers.filter((s: any) => !s.subnet_id || !topo.subnets.some((n: any) => n.id === s.subnet_id && n.environment_id === env.id))
    if (loose.length) groups.push({ key: `n-loose-${env.id}`, title: '서브넷 미지정', kind: 'subnet', items: loose })
    if (hosts.length) groups.push({ key: `n-hosts-${env.id}`, title: `미등록 호스트 ${hosts.length}대`, sub: hosts.length > 16 ? '16대만 표시 · 전체는 미등록 서버 목록 참조' : 'Agent 미설치 · 통신/설정에서 발견', kind: 'hosts', items: hosts.slice(0, 16) })

    const sized = groups.map((g) => {
      const w = g.kind === 'hosts' ? HW : SW
      const h = g.kind === 'hosts' ? HH : SH
      const cols = Math.min(g.kind === 'hosts' ? 4 : 3, Math.max(1, g.items.length))
      const rows = Math.ceil(g.items.length / cols)
      return { ...g, w, h, cols, width: PAD * 2 + cols * w + (cols - 1) * GAP, height: HEAD + rows * h + (rows - 1) * GAP + PAD }
    })
    const envW = Math.max(300, ...sized.map((g) => g.width)) + PAD * 2
    const envH = HEAD + 6 + (sized.length ? sized.reduce((a, g) => a + g.height + GAP, 0) : 56)
    if (x > 0 && x + envW > MAX_ROW) {
      x = 0
      y += rowH + ENV_GAP
      rowH = 0
    }
    const envId = `e${env.id}`
    nodes.push({
      id: envId, type: 'env', position: { x, y }, style: { width: envW, height: envH }, selectable: false, zIndex: 0,
      data: { ...env, count: servers.length, empty: !sized.length },
    })
    let gy = HEAD + 6
    for (const g of sized) {
      nodes.push({
        id: g.key, type: 'subnet', parentId: envId, extent: 'parent', position: { x: PAD, y: gy }, selectable: false, draggable: false, zIndex: 1,
        style: { width: g.width, height: g.height }, data: { title: g.title, sub: g.sub, source: g.source, kind: g.kind },
      })
      g.items.forEach((item: any, i: number) => {
        const pos = { x: PAD + (i % g.cols) * (g.w + GAP), y: HEAD + Math.floor(i / g.cols) * (g.h + GAP) }
        nodes.push(
          g.kind === 'hosts'
            ? { id: `h${item.id}`, type: 'host', parentId: g.key, extent: 'parent', position: pos, zIndex: 10, style: { width: HW, height: HH }, data: { host: item } }
            : { id: `s${item.id}`, type: 'server', parentId: g.key, extent: 'parent', position: pos, zIndex: 10, style: { width: SW, height: SH }, data: { server: item } },
        )
      })
      gy += g.height + GAP
    }
    x += envW + ENV_GAP
    rowH = Math.max(rowH, envH)
  }

  const present = new Set(nodes.map((n) => n.id))
  const hostByIp = new Map<string, string>()
  for (const n of nodes) if (n.type === 'host') hostByIp.set((n.data as any).host.ip, n.id)
  const agg = new Map<string, { source: string; target: string; links: any[]; confirmed: boolean }>()
  let external = 0
  for (const l of topo.links) {
    if ((l.confidence === 'confirmed' && !f.confirmed) || (l.confidence !== 'confirmed' && !f.inferred)) continue
    const src = l.source_server_id ? `s${l.source_server_id}` : hostByIp.get(l.source_ip)
    const tgt = l.target_server_id ? `s${l.target_server_id}` : hostByIp.get(l.target_ip)
    if (!src || !tgt) {
      external++
      continue
    }
    if (!present.has(src) || !present.has(tgt) || src === tgt) continue
    const key = `${src}>${tgt}`
    const e = agg.get(key) ?? { source: src, target: tgt, links: [], confirmed: false }
    e.links.push(l)
    e.confirmed = e.confirmed || l.confidence === 'confirmed'
    agg.set(key, e)
  }
  const edges: Edge[] = [...agg.entries()].map(([key, e]) => {
    const ports = [...new Set(e.links.map((l) => l.target_port).filter((p) => p != null))]
    const color = e.confirmed ? CONFIRMED : INFERRED
    return {
      id: key, source: e.source, target: e.target, data: { links: e.links, confirmed: e.confirmed }, zIndex: 5,
      label: ports.slice(0, 3).join(', ') + (ports.length > 3 ? ` +${ports.length - 3}` : ''),
      labelStyle: { fill: color, fontSize: 10.5, fontWeight: 600 }, labelBgPadding: [4, 2] as [number, number], labelBgBorderRadius: 3,
      style: { stroke: color, strokeWidth: e.confirmed ? 1.8 : 1.4, strokeDasharray: e.confirmed ? undefined : '6 5' },
      markerEnd: { type: MarkerType.ArrowClosed, color, width: 16, height: 16 },
    }
  })
  return {
    nodes, edges, shown, external,
    confirmed: edges.filter((e) => (e.data as any).confirmed).length,
    inferred: edges.filter((e) => !(e.data as any).confirmed).length,
  }
}

// ---- side panel ---------------------------------------------------------------------------
function LinkList({ links, names }: { links: any[]; names: Map<number, string> }) {
  return (
    <ul className="space-y-1.5">
      {links.map((l) => (
        <li key={l.id} className="rounded border border-navy-700 bg-navy-900 p-2">
          <div className="flex flex-wrap items-center gap-1.5">
            <Badge value={l.confidence} />
            <span className="font-medium text-slate-100">{names.get(l.source_server_id) ?? l.source_ip} → {names.get(l.target_server_id) ?? l.target_ip ?? l.target_host}</span>
            <span className="font-mono text-sky-300">{l.protocol}/{l.target_port}</span>
            {l.data_source === 'sample' && <SampleTag />}
          </div>
          <div className="mt-1 text-[11.5px] text-slate-400">{[l.source_component, l.target_component].filter(Boolean).join(' → ')}</div>
          <div className="break-all text-[11.5px] text-slate-500">근거({l.evidence_type}): {l.evidence} · 최근 {fmtDate(l.last_seen_at)}</div>
        </li>
      ))}
    </ul>
  )
}

function Flow({ topo, filters, focus }: { topo: any; filters: Filters; focus: string | null }) {
  const navigate = useNavigate()
  const rf = useReactFlow()
  const graph = useMemo(() => buildGraph(topo, filters), [topo, filters])
  const [nodes, setNodes, onNodesChange] = useNodesState<Node>([])
  const [sel, setSel] = useState<{ type: 'server'; id: number } | { type: 'edge'; id: string } | { type: 'host'; id: number } | null>(null)
  const names = useMemo(() => new Map<number, string>(topo.servers.map((s: any) => [s.id, s.hostname])), [topo])

  useEffect(() => {
    setNodes(graph.nodes)
    const t = setTimeout(() => {
      if (focus && graph.nodes.some((n) => n.id === `s${focus}`)) {
        rf.fitView({ nodes: [{ id: `s${focus}` }], padding: 3, duration: 400 })
        setSel({ type: 'server', id: Number(focus) })
      } else rf.fitView({ padding: 0.08, duration: 300 })
    }, 80)
    return () => clearTimeout(t)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [graph])

  const server = sel?.type === 'server' ? topo.servers.find((s: any) => s.id === sel.id) : null
  const host = sel?.type === 'host' ? topo.unmanaged_hosts.find((h: any) => h.id === sel.id) : null
  const edge = sel?.type === 'edge' ? graph.edges.find((e) => e.id === sel.id) : null
  const serverLinks = server ? topo.links.filter((l: any) => l.source_server_id === server.id || l.target_server_id === server.id) : []
  const hostLinks = host ? topo.links.filter((l: any) => l.target_ip === host.ip || l.source_ip === host.ip) : []

  return (
    <div className="flex h-full gap-3">
      <div className="card relative flex min-w-0 flex-1 flex-col overflow-hidden">
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1 border-b border-navy-700 px-3 py-1.5 text-[11.5px] text-slate-300">
          <span className="flex items-center gap-1.5"><svg width="30" height="8"><line x1="0" y1="4" x2="30" y2="4" stroke={CONFIRMED} strokeWidth="2" /></svg>확인된 연결 (실제 소켓 관측) {graph.confirmed}</span>
          <span className="flex items-center gap-1.5"><svg width="30" height="8"><line x1="0" y1="4" x2="30" y2="4" stroke={INFERRED} strokeWidth="2" strokeDasharray="6 5" /></svg>추정된 연결 (설정 파일 기반, 통신 미확인) {graph.inferred}</span>
          <span className="flex items-center gap-1"><i className="h-2 w-2 rounded-full bg-emerald-400" />Agent 정상</span>
          <span className="flex items-center gap-1"><i className="h-2 w-2 rounded-full bg-red-500" />오프라인</span>
          <span className="flex items-center gap-1"><i className="h-2 w-2 rounded-full bg-slate-500" />미설치</span>
          <span className="flex items-center gap-1"><i className="h-2.5 w-2.5 rounded-sm border border-red-500" />Critical 보유</span>
          <span className="flex items-center gap-1"><i className="h-2.5 w-2.5 rounded-sm border border-orange-500" />High 보유</span>
          <span className="flex items-center gap-1"><i className="h-2.5 w-2.5 rounded-sm border border-dashed border-amber-500" />미등록 호스트</span>
          {graph.external > 0 && <span className="text-slate-500">외부·미식별 대상 {graph.external}건은 <Link to="/tables/topology_links">서버 간 연결</Link> 표 참조</span>}
          <span className="ml-auto text-slate-500">표시 서버 {graph.shown}대</span>
        </div>
        <div className="min-h-0 flex-1">
        <ReactFlow
          nodes={nodes}
          edges={graph.edges}
          onNodesChange={onNodesChange}
          nodeTypes={nodeTypes}
          colorMode="dark"
          minZoom={0.1}
          maxZoom={2}
          nodesConnectable={false}
          deleteKeyCode={null}
          onNodeClick={(_, n) => (n.type === 'server' ? setSel({ type: 'server', id: (n.data as any).server.id }) : n.type === 'host' ? setSel({ type: 'host', id: (n.data as any).host.id }) : undefined)}
          onNodeDoubleClick={(_, n) => n.type === 'server' && navigate(`/servers/${(n.data as any).server.id}`)}
          onEdgeClick={(_, e) => setSel({ type: 'edge', id: e.id })}
          onPaneClick={() => setSel(null)}
          proOptions={{ hideAttribution: true }}
        >
          <Background color="#182848" gap={24} />
          <Controls showInteractive={false} />
          <MiniMap pannable zoomable nodeColor={(n) => (n.type === 'server' ? '#3b82f6' : n.type === 'host' ? '#f59e0b' : 'transparent')} nodeStrokeColor={(n) => (n.type === 'env' ? '#475569' : 'transparent')} />
        </ReactFlow>
        </div>
        {!topo.servers.length && <div className="pointer-events-none absolute inset-0 flex items-center justify-center text-slate-500">수집된 서버가 없습니다. Agent 수집 후 실제 데이터로 구성도가 그려집니다.</div>}
      </div>

      {(server || edge || host) && (
        <aside className="card w-[360px] shrink-0 overflow-y-auto p-4">
          <button className="float-right text-slate-400 hover:text-white" onClick={() => setSel(null)} aria-label="닫기">✕</button>
          {server && (
            <div className="space-y-3">
              <div>
                <div className="flex flex-wrap items-center gap-2 text-[15px] font-semibold text-white">{server.hostname} {server.data_source === 'sample' && <SampleTag />}</div>
                <div className="text-slate-400">{server.primary_ip} · {server.os_name} {server.os_version}</div>
              </div>
              <div className="flex flex-wrap gap-1.5"><Badge value={server.agent_health} /> {server.roles.map((r: string) => <span key={r} className="pill bg-blue-600/25 text-sky-200">{r}</span>)} {server.has_eol && <Badge value="eol" />}</div>
              <Link className="btn btn-primary w-full" to={`/servers/${server.id}`}>상세 인벤토리 보기</Link>
              <div className="grid grid-cols-4 gap-2 text-center">
                {(['Critical', 'High', 'Medium', 'Low'] as const).map((k) => (
                  <Link key={k} to={`/tables/findings?f_server_id=${server.id}&f_severity=${k}&f_is_present=true&f_status=open,in_progress`} className="rounded border border-navy-700 bg-navy-900 py-1.5 text-inherit">
                    <div className="text-[10.5px] text-slate-400">{k}</div><div className="font-semibold tabular-nums text-slate-100">{fmtNum(server.vuln[k])}</div>
                  </Link>
                ))}
              </div>
              <div>
                <div className="card-title mb-1">Middleware</div>
                {server.middleware.length ? server.middleware.map((m: any) => <div key={m.id} className="flex justify-between gap-2"><span>{m.name} <span className="font-mono text-sky-300">{m.version}</span></span><span className="text-slate-500">{(m.ports ?? []).join(', ')}</span></div>) : <div className="text-slate-500">없음</div>}
              </div>
              <div>
                <div className="card-title mb-1">Database</div>
                {server.databases.length ? server.databases.map((m: any) => <div key={m.id} className="flex justify-between gap-2"><span>{m.name} <span className="font-mono text-sky-300">{m.version}</span> {m.sid && <span className="text-slate-400">({m.sid})</span>}</span><span className="text-slate-500">{m.port}</span></div>) : <div className="text-slate-500">없음</div>}
              </div>
              <div>
                <div className="card-title mb-1">연결 ({serverLinks.length})</div>
                {serverLinks.length ? <LinkList links={serverLinks} names={names} /> : <div className="text-slate-500">관측/추정된 연결 없음</div>}
              </div>
            </div>
          )}
          {edge && (
            <div className="space-y-3">
              <div className="text-[14px] font-semibold text-white">연결 상세</div>
              <p className="text-[11.5px] text-slate-400">확인 = Agent가 실제 TCP 연결을 관측. 추정 = 설정 파일의 접속 정보로 유추했으며 실제 통신 여부는 미확인.</p>
              <LinkList links={(edge.data as any).links} names={names} />
            </div>
          )}
          {host && (
            <div className="space-y-3">
              <div className="text-[14px] font-semibold text-white">미등록 호스트 <span className="font-mono text-amber-200">{host.ip}</span> {host.data_source === 'sample' && <SampleTag />}</div>
              <p className="text-slate-400">관리 서버와의 통신 또는 설정에서 발견됐지만 Agent가 설치되지 않은 호스트입니다. OS·소프트웨어 정보는 수집되지 않았습니다.</p>
              <div className="text-[12px] text-slate-300">탐지 근거: {host.source} · {host.evidence ?? '-'}</div>
              <LinkList links={hostLinks} names={names} />
              <Link className="btn w-full" to={`/tables/discovered_hosts?q=${host.ip}`}>미등록 서버 목록에서 보기</Link>
            </div>
          )}
        </aside>
      )}
    </div>
  )
}

export default function Topology() {
  const [sp] = useSearchParams()
  const [includeSample, setIncludeSample] = useState(true)
  const { data: topo, error, loading, reload } = useAsync<any>(() => api(`/api/v1/topology?include_sample=${includeSample}`), [includeSample])
  const [f, setF] = useState<Filters>({ hiddenEnvs: new Set(), os: '', role: '', q: '', vulnOnly: false, agentIssue: false, confirmed: true, inferred: true, hosts: true })
  const set = <K extends keyof Filters>(k: K, v: Filters[K]) => setF((prev) => ({ ...prev, [k]: v }))
  const roles = useMemo(() => [...new Set<string>((topo?.servers ?? []).flatMap((s: any) => s.roles))].sort(), [topo])
  const hasSample = topo?.servers.some((s: any) => s.data_source === 'sample')

  const check = (label: string, k: 'vulnOnly' | 'agentIssue' | 'confirmed' | 'inferred' | 'hosts') => (
    <label className="flex cursor-pointer items-center gap-1.5 whitespace-nowrap text-[12px] text-slate-300">
      <input type="checkbox" className="accent-blue-500" checked={f[k]} onChange={(e) => set(k, e.target.checked)} />{label}
    </label>
  )

  return (
    <div className="flex h-full flex-col">
      <PageHeader
        title="Infrastructure Topology"
        desc="On-Premises와 Cloud VPC를 하나의 구성도로 표시합니다. 배치와 연결은 모두 수집된 실제 데이터에서 생성됩니다. (서버 더블클릭 = 상세 인벤토리)"
        right={<button className="btn btn-sm" onClick={reload}>{loading ? '불러오는 중…' : '새로고침'}</button>}
      />
      <div className="card mb-3 flex flex-wrap items-center gap-x-4 gap-y-2 px-3 py-2">
        <input className="input !w-52" placeholder="호스트명 / IP / 제품 검색" value={f.q} onChange={(e) => set('q', e.target.value)} />
        <div className="flex flex-wrap gap-1">
          {(topo?.environments ?? []).map((e: any) => (
            <button
              key={e.id}
              className={`btn btn-sm ${f.hiddenEnvs.has(e.id) ? 'opacity-40' : 'border-blue-500/60 text-white'}`}
              onClick={() => { const n = new Set(f.hiddenEnvs); if (n.has(e.id)) n.delete(e.id); else n.add(e.id); set('hiddenEnvs', n) }}
            >
              {e.name}
            </button>
          ))}
        </div>
        <select className="input !w-auto" value={f.os} onChange={(e) => set('os', e.target.value)}>
          <option value="">OS 전체</option><option value="windows">Windows</option><option value="linux">Linux</option>
        </select>
        <select className="input !w-auto" value={f.role} onChange={(e) => set('role', e.target.value)}>
          <option value="">역할 전체</option>{roles.map((r) => <option key={r} value={r}>{r}</option>)}
        </select>
        {check('취약 서버만 (Critical/High)', 'vulnOnly')}
        {check('Agent 이상만', 'agentIssue')}
        {check('확인된 연결', 'confirmed')}
        {check('추정된 연결', 'inferred')}
        {check('미등록 호스트', 'hosts')}
        {(hasSample || !includeSample) && (
          <label className="flex cursor-pointer items-center gap-1.5 whitespace-nowrap text-[12px] text-amber-300">
            <input type="checkbox" className="accent-amber-500" checked={includeSample} onChange={(e) => setIncludeSample(e.target.checked)} />샘플 데이터 포함
          </label>
        )}
      </div>
      <ErrorBox error={error} />
      <div className="min-h-[480px] flex-1">
        {topo ? (
          <ReactFlowProvider><Flow topo={topo} filters={f} focus={sp.get('focus')} /></ReactFlowProvider>
        ) : !error ? <Spinner /> : null}
      </div>
    </div>
  )
}
