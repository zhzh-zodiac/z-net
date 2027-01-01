//! 零依赖内嵌只读 Web 监控面板（适合无 GUI Linux 服务器）。
//!
//! 设计原则：
//! - **只读安全**：仅接受 `GET` 请求，只暴露 `status` / `conns` / `metrics-*` 查询，不开放配置写入；
//! - **零外部依赖**：基于 `tokio::net::TcpListener` 的极简 HTTP/1.1 服务 + 内嵌纯原生 JS/SVG 单页 HTML；
//! - **兼容 EasyTier VIP 延迟就绪**：若监听地址是尚未创建的虚拟网卡 IP（如 `10.144.0.1:17780`），
//!   自动每隔 2 秒重试绑定直到 EasyTier TUN 就绪。

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::api::{self, Request};
use crate::metrics::{BreakdownSort, MetricDimension, TimeRange};
use crate::state::{DaemonState, Phase};

const MAX_CONNECTIONS: usize = 32;
const MAX_HTTP_HEADER_BYTES: usize = 8 * 1024;
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(10);
const BIND_RETRY_INTERVAL: Duration = Duration::from_secs(2);

/// 启动后台只读 Web 监控服务任务。
pub fn spawn(state: Arc<DaemonState>, listen_addr: SocketAddr) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let listener = loop {
            if state.phase() == Phase::Stopping {
                return;
            }
            match TcpListener::bind(listen_addr).await {
                Ok(l) => {
                    println!("metrics web  http://{listen_addr}");
                    crate::logging::info(
                        "metrics-web",
                        format!("listening on http://{listen_addr}"),
                    );
                    break l;
                }
                Err(err) => {
                    crate::logging::warn(
                        "metrics-web",
                        format!("bind {listen_addr} pending ({err}); retrying in 2s"),
                    );
                    tokio::time::sleep(BIND_RETRY_INTERVAL).await;
                }
            }
        };

        serve_listener(listener, state).await;
    })
}

async fn serve_listener(listener: TcpListener, state: Arc<DaemonState>) {
    let connections = Arc::new(tokio::sync::Semaphore::new(MAX_CONNECTIONS));
    loop {
        if state.phase() == Phase::Stopping {
            break;
        }
        match listener.accept().await {
            Ok((stream, _peer)) => {
                let Ok(permit) = connections.clone().try_acquire_owned() else {
                    continue;
                };
                let st = Arc::clone(&state);
                tokio::spawn(async move {
                    let _permit = permit;
                    let _ = tokio::time::timeout(CONNECTION_TIMEOUT, handle_conn(stream, st)).await;
                });
            }
            Err(err) => {
                crate::logging::warn("metrics-web", format!("accept error: {err}"));
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        }
    }
}

async fn handle_conn(mut stream: TcpStream, state: Arc<DaemonState>) -> std::io::Result<()> {
    let mut buf = vec![0u8; MAX_HTTP_HEADER_BYTES];
    let mut read_len = 0usize;
    loop {
        if read_len >= buf.len() {
            break;
        }
        let n = stream.read(&mut buf[read_len..]).await?;
        if n == 0 {
            break;
        }
        read_len += n;
        if buf[..read_len].windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    if read_len == 0 {
        return Ok(());
    }
    let local = stream.local_addr()?;
    let resp = match std::str::from_utf8(&buf[..read_len])
        .ok()
        .and_then(|head| head.split_once("\r\n\r\n"))
        .and_then(|(head, _)| checked_request_line(head, local))
    {
        Some(line) => dispatch_http_request(line, &state),
        None => HttpResponse::error(400, "Bad Request", "invalid Host or request headers"),
    };
    stream.write_all(&resp.to_bytes()).await?;
    stream.shutdown().await
}

fn checked_request_line(head: &str, local: SocketAddr) -> Option<&str> {
    let mut lines = head.split("\r\n");
    let request = lines.next()?;
    let mut host = None;
    for header in lines {
        if header.starts_with([' ', '\t']) || header.contains(['\r', '\n', '\0']) {
            return None;
        }
        let (name, value) = header.split_once(':')?;
        if name.trim() != name {
            return None;
        }
        if name.eq_ignore_ascii_case("host")
            && host.replace(value.trim_matches([' ', '\t'])).is_some()
        {
            return None;
        }
    }
    let host = host?;
    let suffix = format!(":{}", local.port());
    let host = host.strip_suffix(&suffix).unwrap_or(host);
    let allowed = if local.ip().is_loopback() {
        host.eq_ignore_ascii_case("localhost") || matches!(host, "127.0.0.1" | "[::1]")
    } else {
        match local.ip() {
            std::net::IpAddr::V4(ip) => host == ip.to_string(),
            std::net::IpAddr::V6(ip) => host == format!("[{ip}]"),
        }
    };
    allowed.then_some(request)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HttpResponse {
    pub status: u16,
    pub reason: &'static str,
    pub content_type: &'static str,
    pub body: Vec<u8>,
}

impl HttpResponse {
    fn ok_html(html: &'static str) -> Self {
        Self {
            status: 200,
            reason: "OK",
            content_type: "text/html; charset=utf-8",
            body: html.as_bytes().to_vec(),
        }
    }

    fn ok_json(json: String) -> Self {
        Self {
            status: 200,
            reason: "OK",
            content_type: "application/json; charset=utf-8",
            body: json.into_bytes(),
        }
    }

    fn error(status: u16, reason: &'static str, message: &str) -> Self {
        let body = serde_json::json!({ "ok": false, "error": message }).to_string();
        Self {
            status,
            reason,
            content_type: "application/json; charset=utf-8",
            body: body.into_bytes(),
        }
    }

    fn to_bytes(&self) -> Vec<u8> {
        let header = format!(
            "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
            self.status,
            self.reason,
            self.content_type,
            self.body.len()
        );
        let mut out = Vec::with_capacity(header.len() + self.body.len());
        out.extend_from_slice(header.as_bytes());
        out.extend_from_slice(&self.body);
        out
    }
}

pub(crate) fn dispatch_http_request(request_line: &str, state: &DaemonState) -> HttpResponse {
    let mut parts = request_line.split_whitespace();
    let Some(method) = parts.next() else {
        return HttpResponse::error(400, "Bad Request", "empty request line");
    };
    let Some(target) = parts.next() else {
        return HttpResponse::error(400, "Bad Request", "missing request target");
    };
    if method != "GET" {
        return HttpResponse::error(
            405,
            "Method Not Allowed",
            "read-only dashboard only allows GET",
        );
    }

    let (path, raw_query) = match target.split_once('?') {
        Some((p, q)) => (p, q),
        None => (target, ""),
    };
    let params = parse_query(raw_query);

    match path {
        "/" | "/index.html" => HttpResponse::ok_html(DASHBOARD_HTML),
        "/api/status" => json_api(state, &Request::Status),
        "/api/conns" => json_api(state, &Request::Conns),
        "/api/metrics/overview" => {
            let series_secs = params
                .get("series_secs")
                .and_then(|v| v.parse::<usize>().ok());
            json_api(state, &Request::MetricsOverview { series_secs })
        }
        "/api/metrics/breakdown" => {
            let dim = params
                .get("dim")
                .and_then(|v| parse_dimension(v))
                .unwrap_or(MetricDimension::Peer);
            let range = params
                .get("range")
                .and_then(|v| parse_range(v))
                .unwrap_or(TimeRange::Session);
            let origin = params
                .get("origin")
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty() && s != "all");
            let outbound = params
                .get("outbound")
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty());
            let limit = params.get("limit").and_then(|v| v.parse::<usize>().ok());
            let sort = params
                .get("sort")
                .and_then(|v| parse_sort(v))
                .unwrap_or(BreakdownSort::Total);
            json_api(
                state,
                &Request::MetricsBreakdown {
                    dim,
                    range,
                    origin,
                    outbound,
                    limit,
                    sort,
                },
            )
        }
        "/api/metrics/history" => {
            let scope_type = params
                .get("scope_type")
                .cloned()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "total".to_owned());
            let scope_key = params.get("scope_key").cloned().filter(|s| !s.is_empty());
            let range = params
                .get("range")
                .and_then(|v| parse_range(v))
                .unwrap_or(TimeRange::Hours24);
            json_api(
                state,
                &Request::MetricsHistory {
                    scope_type,
                    scope_key,
                    range,
                },
            )
        }
        _ => HttpResponse::error(404, "Not Found", "route not found"),
    }
}

fn json_api(state: &DaemonState, req: &Request) -> HttpResponse {
    let mut resp = if matches!(req, Request::Status) {
        api::status_response(state, false)
    } else {
        api::handle(state, req)
    };
    if matches!(req, Request::Status) {
        if let Some(serde_json::Value::Object(data)) = &mut resp.data {
            data.remove("remote_control");
            data.remove("mobile_gateway");
        }
    }
    match serde_json::to_string(&resp) {
        Ok(json) => HttpResponse::ok_json(json),
        Err(err) => HttpResponse::error(500, "Internal Server Error", &err.to_string()),
    }
}

fn parse_query(raw: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for pair in raw.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = match pair.split_once('=') {
            Some((k, v)) => (k, v),
            None => (pair, ""),
        };
        map.insert(percent_decode(k), percent_decode(v));
    }
    map
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                let high = char::from(bytes[i + 1]).to_digit(16);
                let low = char::from(bytes[i + 2]).to_digit(16);
                if let (Some(high), Some(low)) = (high, low) {
                    out.push((high * 16 + low) as u8);
                    i += 3;
                } else {
                    out.push(b'%');
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn parse_dimension(raw: &str) -> Option<MetricDimension> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "outbound" => Some(MetricDimension::Outbound),
        "scene" => Some(MetricDimension::Scene),
        "domain" => Some(MetricDimension::Domain),
        "root_domain" => Some(MetricDimension::RootDomain),
        "ip" => Some(MetricDimension::Ip),
        "process" => Some(MetricDimension::Process),
        "peer" => Some(MetricDimension::Peer),
        _ => None,
    }
}

fn parse_range(raw: &str) -> Option<TimeRange> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "session" => Some(TimeRange::Session),
        "today" => Some(TimeRange::Today),
        "7d" => Some(TimeRange::Days7),
        "30d" => Some(TimeRange::Days30),
        "1h" => Some(TimeRange::Hour1),
        "24h" => Some(TimeRange::Hours24),
        _ => None,
    }
}

fn parse_sort(raw: &str) -> Option<BreakdownSort> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "total" => Some(BreakdownSort::Total),
        "speed" => Some(BreakdownSort::Speed),
        "up" => Some(BreakdownSort::Up),
        "down" => Some(BreakdownSort::Down),
        "conns" => Some(BreakdownSort::Conns),
        _ => None,
    }
}

const DASHBOARD_HTML: &str = r##"<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>z-net Linux Monitor</title>
<style>
:root{--bg:#0f1419;--panel:#161d26;--border:#253040;--text:#e6edf3;--muted:#8b9bb0;--up:#38bdf8;--down:#34d399;--warn:#f59e0b;--err:#f87171}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif}
.wrap{max-width:1200px;margin:0 auto;padding:20px}
header{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:12px;margin-bottom:18px}
h1{margin:0;font-size:20px;font-weight:600}
.pill{display:inline-flex;align-items:center;gap:6px;padding:4px 10px;border-radius:999px;background:var(--panel);border:1px solid var(--border);font-size:12px;color:var(--muted)}
.dot{width:8px;height:8px;border-radius:50%;background:var(--down)}.dot.off{background:var(--err)}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:12px;margin-bottom:16px}
.card{background:var(--panel);border:1px solid var(--border);border-radius:10px;padding:14px}
.label{font-size:12px;color:var(--muted);margin-bottom:4px}
.val{font-size:20px;font-weight:600;font-variant-numeric:tabular-nums}
.sub{font-size:12px;color:var(--muted);margin-top:4px;font-variant-numeric:tabular-nums}
.up{color:var(--up)}.down{color:var(--down)}
.section{background:var(--panel);border:1px solid var(--border);border-radius:10px;padding:14px;margin-bottom:16px}
.sec-head{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:8px;margin-bottom:10px}
.sec-title{font-size:14px;font-weight:600}
select{background:var(--bg);color:var(--text);border:1px solid var(--border);border-radius:6px;padding:4px 8px;font-size:12px}
svg.chart{width:100%;height:150px;display:block;background:#111720;border-radius:8px;border:1px solid var(--border)}
table{width:100%;border-collapse:collapse;font-size:13px;font-variant-numeric:tabular-nums}
th,td{text-align:left;padding:7px 8px;border-bottom:1px solid var(--border)}
th{color:var(--muted);font-weight:500;font-size:12px}
td.num,th.num{text-align:right}
.bar{height:6px;background:#223042;border-radius:3px;overflow:hidden;min-width:60px}
.bar>span{display:block;height:100%;background:linear-gradient(90deg,var(--up),var(--down))}
.two{display:grid;grid-template-columns:1fr 1fr;gap:16px}
@media(max-width:860px){.two{grid-template-columns:1fr}}
</style>
</head>
<body>
<div class="wrap">
<header>
  <div><h1>z-net 节点实时监控</h1></div>
  <div style="display:flex;gap:8px;flex-wrap:wrap" id="badges"></div>
</header>
<div class="grid" id="cards"></div>
<div class="two">
  <div class="section">
    <div class="sec-head">
      <span class="sec-title">实时速率波形（最近 60s）</span>
      <select id="seriesLayer">
        <option value="series_host">整机物理网卡</option>
        <option value="series_easytier">EasyTier 隧道</option>
        <option value="series_proxy">共享出口代转</option>
      </select>
    </div>
    <svg class="chart" id="speedChart" viewBox="0 0 600 150" preserveAspectRatio="none"></svg>
    <div class="sub" style="display:flex;justify-content:space-between;margin-top:6px">
      <span><span class="up">■</span> 上行 (TX) &nbsp; <span class="down">■</span> 下行 (RX)</span>
      <span id="speedMax">峰值: -</span>
    </div>
  </div>
  <div class="section">
    <div class="sec-head">
      <span class="sec-title">历史流量趋势</span>
      <select id="histRange">
        <option value="1h">最近 1 小时</option>
        <option value="24h" selected>最近 24 小时</option>
        <option value="today">今日</option>
        <option value="7d">最近 7 天</option>
        <option value="30d">最近 30 天</option>
      </select>
    </div>
    <svg class="chart" id="histChart" viewBox="0 0 600 150" preserveAspectRatio="none"></svg>
    <div class="sub" id="histMeta">-</div>
  </div>
</div>
<div class="section">
  <div class="sec-head">
    <span class="sec-title">多维流量排行</span>
    <div style="display:flex;gap:8px;flex-wrap:wrap">
      <select id="bdDim">
        <option value="peer" selected>共享对端 (Peer)</option>
        <option value="outbound">出口线路 (Outbound)</option>
        <option value="root_domain">根域名</option>
        <option value="domain">完整域名</option>
        <option value="ip">目标 IP</option>
      </select>
      <select id="bdRange">
        <option value="session" selected>本次会话</option>
        <option value="today">今日</option>
        <option value="7d">7 天</option>
        <option value="30d">30 天</option>
      </select>
      <select id="bdSort">
        <option value="total" selected>按总流量</option>
        <option value="speed">按实时速率</option>
        <option value="conns">按连接数</option>
      </select>
    </div>
  </div>
  <table>
    <thead><tr><th>对象</th><th class="num">实时上/下行</th><th class="num">累计上行</th><th class="num">累计下行</th><th class="num">连接</th><th>占比</th></tr></thead>
    <tbody id="bdBody"></tbody>
  </table>
</div>
<div class="two">
  <div class="section">
    <div class="sec-head"><span class="sec-title">组网对端 & 共享出口</span></div>
    <table>
      <thead><tr><th>名称 / 节点</th><th>地址 / 端口</th><th>状态</th></tr></thead>
      <tbody id="netBody"></tbody>
    </table>
  </div>
  <div class="section">
    <div class="sec-head"><span class="sec-title">活跃连接（最多 30 条）</span></div>
    <table>
      <thead><tr><th>目标</th><th>出口 / 对端</th><th class="num">流量</th></tr></thead>
      <tbody id="connBody"></tbody>
    </table>
  </div>
</div>
</div>
<script>
const fmtB=b=>{if(b<1024)return b+' B';const u=['KB','MB','GB','TB'];let i=-1;do{b/=1024;i++}while(b>=1024&&i<u.length-1);return b.toFixed(b>=100?0:b>=10?1:2)+' '+u[i]};
const fmtS=b=>fmtB(b)+'/s';
const esc=s=>String(s??'').replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
const getJ=async u=>{const r=await fetch(u);const j=await r.json();return j.ok?j.data:null};

function drawSpeed(pts){
  const svg=document.getElementById('speedChart');
  if(!pts||pts.length===0){svg.innerHTML='';return}
  const max=Math.max(1024,...pts.map(p=>Math.max(p.up_bps,p.down_bps)));
  document.getElementById('speedMax').textContent='量程峰值: '+fmtS(max);
  const w=600,h=150,pad=8;
  const x=i=>pts.length===1?w:((i/(pts.length-1))*w);
  const y=v=>h-pad-((v/max)*(h-pad*2));
  const upLine=pts.map((p,i)=>`${x(i).toFixed(1)},${y(p.up_bps).toFixed(1)}`).join(' ');
  const dnLine=pts.map((p,i)=>`${x(i).toFixed(1)},${y(p.down_bps).toFixed(1)}`).join(' ');
  svg.innerHTML=`<polyline fill="none" stroke="#34d399" stroke-width="2" points="${dnLine}"/>`+
                `<polyline fill="none" stroke="#38bdf8" stroke-width="2" points="${upLine}"/>`;
}

function drawHist(hist){
  const svg=document.getElementById('histChart');
  if(!hist||!hist.points||hist.points.length===0){
    svg.innerHTML='';
    document.getElementById('histMeta').textContent='暂无历史分桶数据';
    return;
  }
  const pts=hist.points;
  const max=Math.max(1,...pts.map(p=>p.bytes_up+p.bytes_down));
  const sumUp=pts.reduce((a,p)=>a+p.bytes_up,0),sumDn=pts.reduce((a,p)=>a+p.bytes_down,0);
  document.getElementById('histMeta').textContent=`区间累计 ↑ ${fmtB(sumUp)} / ↓ ${fmtB(sumDn)}（${pts.length} 个分桶）`;
  const w=600,h=150,bw=Math.max(2,(w/pts.length)-2);
  svg.innerHTML=pts.map((p,i)=>{
    const tot=p.bytes_up+p.bytes_down;
    const bh=Math.max(1,(tot/max)*(h-14));
    const x=(i*(w/pts.length))+1;
    return `<rect x="${x.toFixed(1)}" y="${(h-bh).toFixed(1)}" width="${bw.toFixed(1)}" height="${bh.toFixed(1)}" rx="2" fill="#38bdf8" opacity="0.85"/>`;
  }).join('');
}

async function refresh(){
  try{
    const [st,ov,bd,hs,cn]=await Promise.all([
      getJ('/api/status'),
      getJ('/api/metrics/overview?series_secs=60'),
      getJ(`/api/metrics/breakdown?dim=${bdDim.value}&range=${bdRange.value}&sort=${bdSort.value}&limit=15`),
      getJ(`/api/metrics/history?scope_type=total&range=${histRange.value}`),
      getJ('/api/conns')
    ]);
    if(st){
      const exits=(st.shared_exit_status||[]).filter(e=>e.running).length;
      badges.innerHTML=`
        <span class="pill"><span class="dot ${st.overlay_running?'':'off'}"></span>EasyTier ${st.overlay_running?'在线':'离线'}</span>
        <span class="pill">平台: ${esc(st.platform)}</span>
        <span class="pill">VIP: ${esc(st.virtual_ipv4||'-')}</span>
        <span class="pill">共享出口: ${exits} 运行中</span>`;
      const rows=[];
      for(const e of (st.shared_exit_status||[])){
        rows.push(`<tr><td>出口: ${esc(e.id)}</td><td>${esc(e.listen_addr)}</td><td>${e.running?'运行中':'异常: '+esc(e.error||'stopped')}</td></tr>`);
      }
      for(const p of (st.peers||[])){
        rows.push(`<tr><td>节点: ${esc(p.hostname||p.id)}</td><td>${esc(p.virtual_ipv4||'-')}</td><td>${esc(p.cost||p.nat_type||'online')}</td></tr>`);
      }
      netBody.innerHTML=rows.join('')||'<tr><td colspan="3" style="color:var(--muted)">暂无对端或出口</td></tr>';
    }
    if(ov){
      const card=(t,l,extra)=>`<div class="card"><div class="label">${t}</div><div class="val"><span class="up">↑ ${fmtS(l.up_bps)}</span><br><span class="down">↓ ${fmtS(l.down_bps)}</span></div><div class="sub">累计 ↑ ${fmtB(l.bytes_up)} / ↓ ${fmtB(l.bytes_down)}${extra||''}</div></div>`;
      cards.innerHTML=
        card('整机物理网卡',ov.host_physical)+
        card('EasyTier 组网隧道',ov.easytier)+
        card('共享出口代转',ov.proxy_shared)+
        `<div class="card"><div class="label">连接与存储</div><div class="val">${ov.active_connections} 活跃连接</div><div class="sub">历史缓冲 ${ov.closed_connections_buffered} 条<br>DB ${fmtB(ov.db_size_bytes)} / ${fmtB(ov.db_max_bytes)}</div></div>`;
      drawSpeed(ov[seriesLayer.value]||[]);
    }
    if(bd){
      bdBody.innerHTML=(bd.items||[]).map(it=>`<tr>
        <td>${esc(it.key)}</td>
        <td class="num"><span class="up">${fmtS(it.up_bps)}</span> / <span class="down">${fmtS(it.down_bps)}</span></td>
        <td class="num">${fmtB(it.bytes_up)}</td>
        <td class="num">${fmtB(it.bytes_down)}</td>
        <td class="num">${it.active_conns}/${it.total_conns}</td>
        <td><div class="bar"><span style="width:${Math.min(100,it.share_pct).toFixed(1)}%"></span></div></td>
      </tr>`).join('')||'<tr><td colspan="6" style="color:var(--muted)">暂无流量数据</td></tr>';
    }
    drawHist(hs);
    if(cn){
      connBody.innerHTML=(cn.slice(0,30)).map(c=>`<tr>
        <td>${esc(c.target)}</td>
        <td>${esc(c.outbound||'-')}${c.peer?' ← '+esc(c.peer):''}</td>
        <td class="num">↑${fmtB(c.bytes_up||0)} ↓${fmtB(c.bytes_down||0)}</td>
      </tr>`).join('')||'<tr><td colspan="3" style="color:var(--muted)">暂无活跃连接</td></tr>';
    }
  }catch(e){console.error(e)}
}
[seriesLayer,histRange,bdDim,bdRange,bdSort].forEach(el=>el.addEventListener('change',refresh));
refresh();
setInterval(refresh,2000);
</script>
</body>
</html>
"##;

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn listener_rejects_external_host_and_bounds_idle_connections() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let local = listener.local_addr().unwrap();
        let server = tokio::spawn(serve_listener(listener, Arc::new(DaemonState::new())));
        tokio::time::timeout(Duration::from_secs(3), async {
            for (host, status) in [("external.test", "400"), ("localhost", "200")] {
                let mut conn = TcpStream::connect(local).await.unwrap();
                conn.write_all(format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n").as_bytes())
                    .await
                    .unwrap();
                let mut data = String::new();
                conn.read_to_string(&mut data).await.unwrap();
                assert!(data.starts_with(&format!("HTTP/1.1 {status}")));
            }
            let mut idle = Vec::new();
            for _ in 0..MAX_CONNECTIONS {
                idle.push(TcpStream::connect(local).await.unwrap());
            }
            let mut overflow = TcpStream::connect(local).await.unwrap();
            assert_eq!(overflow.read(&mut [0]).await.unwrap(), 0);
        })
        .await
        .unwrap();
        server.abort();
    }

    #[test]
    fn percent_decoding_never_slices_utf8() {
        assert_eq!(percent_decode("%中%a中%+%GG"), "%中%a中% %GG");
        assert_eq!(percent_decode("%E4%b8%AD+%2f%"), "中 /%");
    }

    #[test]
    fn host_must_match_listener_and_be_unique() {
        let local = "127.0.0.1:17780".parse().unwrap();
        let vip = "10.144.0.1:17780".parse().unwrap();
        let valid = |addr, host| {
            checked_request_line(&format!("GET / HTTP/1.1\r\nhOsT: {host}"), addr).is_some()
        };
        for name in ["LocalHost", "127.0.0.1:17780", "[::1]"] {
            assert!(valid(local, name));
            assert!(!valid(vip, name));
        }
        assert!(valid(vip, "10.144.0.1:17780"));
        assert!(!valid(local, "10.144.0.1:17780"));
        for bad in [
            "localhost.evil",
            "localhost:80",
            "localhost\r\nHost: localhost",
            "evil.test",
            "",
        ] {
            assert!(!valid(local, bad));
        }
        assert!(checked_request_line("GET / HTTP/1.1", local).is_none());
    }

    #[test]
    fn dispatch_serves_dashboard_and_read_only_api() {
        let state = DaemonState::new();
        let html = dispatch_http_request("GET / HTTP/1.1", &state);
        assert_eq!(html.status, 200);
        assert_eq!(html.content_type, "text/html; charset=utf-8");
        assert!(String::from_utf8_lossy(&html.body).contains("z-net"));

        let status = dispatch_http_request("GET /api/status HTTP/1.1", &state);
        assert_eq!(status.status, 200);
        let parsed: serde_json::Value = serde_json::from_slice(&status.body).unwrap();
        assert_eq!(parsed["ok"], true);

        assert!(parsed["data"].get("remote_control").is_none());
        assert!(parsed["data"].get("platform").is_some());

        let ov = dispatch_http_request("GET /api/metrics/overview?series_secs=30 HTTP/1.1", &state);
        assert_eq!(ov.status, 200);
        let parsed: serde_json::Value = serde_json::from_slice(&ov.body).unwrap();
        assert_eq!(parsed["ok"], true);

        let bd = dispatch_http_request(
            "GET /api/metrics/breakdown?dim=peer&range=session&origin=shared&limit=10&sort=speed HTTP/1.1",
            &state,
        );
        assert_eq!(bd.status, 200);
        let parsed: serde_json::Value = serde_json::from_slice(&bd.body).unwrap();
        assert_eq!(parsed["ok"], true);
        assert_eq!(parsed["data"]["dim"], "peer");

        let filtered = dispatch_http_request(
            "GET /api/metrics/breakdown?dim=domain&outbound=%20A%20 HTTP/1.1",
            &state,
        );
        let parsed: serde_json::Value = serde_json::from_slice(&filtered.body).unwrap();
        assert_eq!(parsed["data"]["outbound"], "A");

        let post = dispatch_http_request("POST /api/status HTTP/1.1", &state);
        assert_eq!(post.status, 405);

        let missing = dispatch_http_request("GET /nope HTTP/1.1", &state);
        assert_eq!(missing.status, 404);
    }
}
