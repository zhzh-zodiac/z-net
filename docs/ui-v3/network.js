'use strict';
(()=>{
const root=document.documentElement, area=$('#network'), search=$('#netFind');
const dataset=$('#networkSet'),status=$('#networkStatus');
const safe=s=>String(s??'').replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;').replaceAll('"','&quot;');
const dark=()=>root.classList.contains('dark');
const netScope=()=>root.dataset.scope;
const isGrid=()=>netScope()==='matrix';
let report,observer=0,target=null,showAll=false,revision=0,clock='',slotOrder=[],pointer=[0,0];
let liveStatus='ok',localSelection='',lastDataset='',priorMode='';
const query=()=>search.value.trim().toLowerCase();
const matchesNode=n=>/^\d+[.]\d+[.]\d+[.]\d+$/.test(query())?n.ip===query():[n.name,n.id,n.ip,n.short,n.relay?'中继':''].join(' ').toLowerCase().includes(query());
const shortName=n=>n.duplicate?n.name+' #'+n.id:n.name;
const badge=n=>[n.ip||'无虚拟 IP','ID '+n.id,n.offline?'离线':''].filter(Boolean).join(' · ');
const level=v=>v==null?'notseen':v>=100?'high':v>=15?'mid':'low';
const nodeList=()=>report.nodes.map((_,i)=>i);
const unavailable=()=>['empty','error','old'].includes(status.value);
function localNodes(){
 const types={laptop:'local',phone:'mobile',desktop:'home',tablet:'mobile',server:'nas'};
 return [{id:'local',name:'MacBook Pro',short:'本机',kind:'local',ip:'10.20.0.1'},
  ...routePeers.map(p=>({id:p.id,name:p.name,ip:p.ip,short:p.name.split(' ')[0].slice(0,5)+'·'+p.id.slice(1),via:p.via,kind:p.kind||types[deviceArt[p.id]]||deviceArt[p.id]||'home'})),
  ...Object.keys(relayNames).filter(v=>members(v).length).map(id=>({id,name:relayNames[id],short:'R'+id.slice(1),relay:true,kind:'hop'}))];
}
// Never mutate the sample records. All local views read this same projection by ID.
function routeProjection(base,nodes){
 const ids=new Map(nodes.map(n=>[n.id,n]));
 return base.map(p=>{
  const n=ids.get(p.id),pending=!!(n.offline||ids.get(p.via)?.offline);
  const duplicate=!!n.duplicate;
  const issue=pending?(n.offline?'设备离线':'中继离线'):duplicate?'地址冲突':p.issue;
  return {...p,ip:n.ip,name:n.name+(duplicate?' #'+n.id:''),duplicate,pending,issue};
 });
}
function syncRoutes(){
 liveStatus=status.value;
 peers=routeProjection(routePeers,report.nodes);
 const down=report.nodes.find(n=>n.offline);
 routeWarning=down?down.name+' 已离线 · '+peers.filter(p=>p.pending).length+' 条路由待确认，延迟为上次读数':
  status.value==='conflict'?'同名同地址 · 请按节点 ID 区分设备':status.value==='stale'?'全网直连快照已过期 · 这里显示本机路由':'';
 if(filter!=='all'&&!peers.some(filters[filter][1]))filter='all';
 matches=findPeers(filter,$('#query').value);
 build();update(true);
 if(!standalone)parent.postMessage({type:'mesh-live',peers:peers.map(p=>({
  id:p.id,name:p.name,ip:p.ip,issue:p.issue,pending:p.pending,duplicate:p.duplicate,
  down:down?.name,path:viaName(p.via),stamp:clock.split(' ')[0]||'16:24:41'
 }))},'*');
}
function load(reset=false){
 if(reset||lastDataset!==dataset.value)revision=0;
 const prev=report?.nodes,ids=[prev?.[observer]?.id,prev?.[target]?.id];
 report=peerSnapshot.build(dataset.value,status.value,localNodes(),revision);
 if(dataset.value==='live')syncRoutes();
 const find=id=>report.nodes.findIndex(n=>n.id===id);
 if(reset||lastDataset!==dataset.value){
  compareHubs=hasDual()&&dataset.value!=='live';
  observer=compareHubs||dataset.value==='relay40'?report.nodes.findIndex(n=>n.relay):0;
  target=null;showAll=false;search.value='';revision=0;clock='';
  lastDataset=dataset.value;
 }else{
  observer=Math.max(0,find(ids[0]));const b=find(ids[1]);target=b>=0&&b!==observer?b:null;
 }
 // Preserve the exact seat occupied by every surviving ID on refresh.
 if(!hasDual()||!report.nodes[observer].relay)compareHubs=false;
 const old=reset?[]:slotOrder.slice(0,report.nodes.length).map(i=>find(prev[i].id));
 const free=nodeList().filter(i=>!old.includes(i));
 slotOrder=nodeList().map(i=>old[i]>=0?old[i]:free.shift());
 if(slotOrder.some(i=>i==null))slotOrder=nodeList();
 swapCenter(observer);
 pointer=[observer,target??observer];
}
function swapCenter(i){
 const k=slotOrder.indexOf(i);
 if(k>0)[slotOrder[0],slotOrder[k]]=[slotOrder[k],slotOrder[0]];
}
function select(i,j=null,focusKey=''){
 compareHubs=false;
 observer=i;target=i===j?null:j;
 pointer=[i,target??i];swapCenter(i);search.value='';
 render(focusKey,true);
}
function reportScope(){
 if(!standalone)parent.postMessage({type:'mesh-scope',independent:dataset.value!=='live'},'*');
}
function showView(view,focusPair=false){
 hint.hidden=true;
 const entering=netScope()==='local';
 if(entering&&view!=='local'){
  if(!report)load(true);
  if(dataset.value==='live'&&selected!==localSelection){
   area.classList.remove('showPanel');
   compareHubs=false;
   const index=report.nodes.findIndex(n=>n.id===selected);
   observer=report.nodes[index]?.relay?index:0;
   target=!observer&&index>0?index:null;
   swapCenter(observer);pointer=[observer,target??observer];search.value='';
  }
 }
 if(!entering&&view==='local'){
  if(dataset.value==='live'&&!unavailable()){
   const id=report.nodes[target===0?observer:target??observer].id;
   if(selected!==id){
    filter='all';$('#query').value='';matches=peers;selected=id==='local'?'':id;update(true);
   }
  }
  localSelection=selected;
 }
 const missing=view==='local'&&dataset.value!=='live';
 $('#noRoute').hidden=!missing;
 if(missing){
  $('#noRoute p').textContent=dataset.selectedOptions[0].text+' 仅提供直连报告。切换到当前组网（'+routePeers.length+' 台对端）查看模拟路由，或返回全网视图保留选择。';
 }
 root.classList.toggle('noRoutes',missing);
 root.dataset.scope=view;
 if(view==='matrix')pointer=[observer,target??observer];
 if(view==='global'&&target!==null)area.classList.add('showPanel');
 reportScope();
 all('#scopes button').forEach(b=>b.setAttribute('aria-pressed',String(b.dataset.view===view)));
 area.hidden=$('#netTools').hidden=view==='local';
 if(view==='local'){draw();locate();return}
 const key=isGrid()?'c'+pointer.join('-'):'node'+(target??observer);
 render(focusPair?key:'',true);
}
// A rounded perimeter with outward labels. No ordering by RTT or visibility.
function denseOrbit(n,w,h){
 const pts=[null],cx=w/2,cy=h/2;
 const across=Math.round((n-1)*.30);
 const top=Math.floor(across/2),right=Math.ceil((n-1-across)/2);
 const padX=Math.min(220,180+(w-788)*.18),padY=Math.min(100,69+(h-486)*.15);
 const step=(j,total)=>total===1?0:2*j/(total-1)-1;
 for(const [side,total] of [['top',top],['right',right],['bottom',across-top],['left',n-1-across-right]]){
  const vertical=side==='left'||side==='right';
  const pitch=vertical?(h-2*padY)/(total-1):(w-2*padX)/(total-1);
  for(let j=0;j<total;j++){
   const t=step(j,total)*(side==='bottom'||side==='left'?-1:1);
   // Keep the two end labels clear of the adjacent side's hit area.
   const corner=22+Math.min(59,(w-2*padX)/(2*Math.max(1,top-1)));
   const offset=112+(padX-corner-112)*t**2,margin=47+12*t**2;
   const x=vertical?(side==='left'?offset:w-offset):cx+t*(cx-padX);
   const y=vertical?cy+t*(cy-padY):(side==='top'?margin:h-margin);
   const gap=vertical?Math.min(18,pitch*.54):20;
   const inward=side==='top'||side==='left'?gap:-gap;
   const port=vertical?[x+inward,y]:[x,y+inward];
   pts.push({point:[x,y],port,side,vertical,pitch});
  }
 }
 return pts;
}
const kindName=node=>({local:'笔记本',home:'台式机',mini:'迷你主机',nas:'服务器 / NAS',mobile:'手机',hop:'中继'}[node.kind]||'类型未知');
let gridW=886,gridH=660;
const sizeWatch=new ResizeObserver(entries=>{
 const el=entries[0]?.target;
 if(!el?.isConnected||!el.clientWidth)return;
 const width=Math.max(564,el.clientWidth),height=Math.max(area.classList.contains("showPanel")&&innerWidth<=1100?390:486,el.clientHeight);
 if(gridW===width&&gridH===height)return;
 gridW=width;gridH=height;
 const key=el.contains(document.activeElement)&&document.activeElement.dataset.key;
 const wrapper=document.createElement('div');
 wrapper.innerHTML=graph();
 el.replaceChildren(wrapper.querySelector('svg'));
 frameSelection(el);
 if(key)focusKey(key);
});
const measure=document.createElement('canvas').getContext('2d');
function fitName(name,width,size){
 measure.font='600 '+size+'px -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif';
 if(measure.measureText(name).width<=width)return name;
 let chars=Array.from(name);
 while(chars.length>2&&measure.measureText(chars.join('')+'…').width>width)chars.pop();
 return chars.join('')+'…';
}
// One fixed perimeter for all local paths. Reserve a bottom seat only when
// the route table explicitly places every destination behind a known hub.
function localSeats(peers,slots,w,h){
 const hubs=[...new Set(peers.map(p=>p.via).filter(v=>v&&v!=='direct'))].sort();
 const outer=peers.every(p=>hubs.includes(p.via));
 const arc=denseOrbit(peers.length+1+Number(outer),w,h).slice(1);
 const home=outer?arc.splice(arc.findIndex(p=>p.side==='bottom')+Math.floor(arc.filter(p=>p.side==='bottom').length/2),1)[0]:null;
 const turn=id=>(slots.get(id)+Math.PI*.75+2*Math.PI)%(2*Math.PI);
 const order=peers.slice().sort((a,b)=>turn(a.id)-turn(b.id));
 const seats=new Map(order.map((p,i)=>[p.id,arc[i]]));
 const core=new Map(),cx=w/2,cy=h/2;
 const gap=Math.min(154,w*.152);
 hubs.forEach((id,i)=>core.set(id,[cx+(i-(hubs.length-1)/2)*gap,cy-(outer?0:56)]));
 if(!outer)core.set('local',[cx,cy+(hubs.length?58:0)]);
 return {core,seats,home,hubs};
}
denseLocal=function(w,h){
 const {core,seats,home,hubs}=localSeats(peers,fixedSlots,w,h);
 const art=topologyArtwork([],null,{light:!dark(),relayNames});
 const key=selected||preview,active=byId(key),group=relayNames[key]?key:active?.via;
 const targets=[],nodes=localNodes(),ink='var(--wire)',gold='var(--hot)';
 let back='',front='',icons='';
 function line(a,b,color,lit,dash=''){
  const seg=`<path d="M${a.join(' ')}L${b.join(' ')}" fill="none" stroke="${color}" stroke-width="${lit?2.45:1.3}" stroke-dasharray="${dash}" opacity="${lit?1:key&&key!=='local'||filtered() ? .10:.56}"/>`;
  if(lit)front+=seg;else back+=seg;
 }
 function glyph(n,pos,lit,color,metric){
  const [x,y]=pos.point,vertical=pos.vertical;
  const width=vertical?Math.min(x,w-x)+15:Math.min(118,pos.pitch-1);
  const height=vertical?Math.min(pos.pitch-1,35):61;
  targets.push({id:n.id,x:vertical?(pos.side==='left'?x-width+19:x-19):x-width/2,y:y-(vertical?height/2:pos.side==='top'?42:19),width,height});
  icons+=`<g transform="translate(${x} ${y})" opacity="${lit||!filtered()&&!key||key==='local'?1:.54}">`+namedDevice(n,pos,art.miniature,color,lit,true,metric,w);
 }
 const start=home?home.port:core.get('local');
 hubs.filter(id=>!members(id).some(p=>p.pending)).forEach(id=>line(start,core.get(id),gold,group===id,'6 5'));
 for(const p of peers){
  const n=nodes.find(n=>n.id===p.id),pos=seats.get(p.id);
  const lit=key===p.id||key===p.via||filtered()&&matches.includes(p);
  const color=p.via===null?'var(--muted)':p.issue?'var(--bad)':p.via==='direct'?ink:gold;
  if(p.via!==null&&!p.pending)line(p.via==='direct'?start:core.get(p.via),pos.port,color,lit,p.via==='direct'?'':'6 5');
  glyph({...n,name:p.name,duplicate:p.duplicate},pos,lit,color,viaName(p.via));
 }
 if(home)glyph(nodes[0],home,key==='local',ink,'本机');
 for(const [id,[x,y]] of core){
  const local=id==='local',lit=id===key||id===group;
  const unavailable=!local&&members(id).some(p=>p.pending);
  const label=local?'MacBook Pro':relayNames[id];
  const caption=local?'本机 · '+members('direct').filter(p=>!p.pending).length+' 台直连':unavailable?'离线 · 待确认':members(id).length+' 台对端';
  targets.push({id,x:x-54,y:y-52,width:108,height:102});
  icons+=`<g transform="translate(${x} ${y})"><rect x="-54" y="-52" width="108" height="102" rx="17" fill="var(--map)" stroke="${lit?'var(--accent)':'var(--line)'}"/>
  <g transform="translate(0 -7) scale(.60)">${art.device(local?'local':'hop',true)}</g>
  <text text-anchor="middle" y="25" font-size="13.5" font-weight="650" fill="var(--text)">${label}</text>
  <text text-anchor="middle" y="41" font-size="11.5" fill="${unavailable?'var(--bad)':local?ink:gold}">${caption}</text></g>`;
 }
 return {h,targets,svg:`<svg width="${w}" height="${h}" viewBox="0 0 ${w} ${h}">${art.atlasDefs()}<rect width="100%" height="100%" fill="var(--map)"/><rect width="100%" height="100%" fill="url(#at-grid)" opacity=".45"/>${back+front+icons}</svg>`};
};

function namedDevice(node,layout,miniature,color,highlight,linked,metric,canvasW=gridW){
 const {side,pitch,vertical}=layout;
 const sign=side==='left'||side==='top'?-1:1;
 const height=vertical?Math.min(pitch-1,35):36;
 const scale=height/(node.kind==='mobile'?72:86);
 const dx=vertical?sign*23:0,dy=vertical?4.6:sign*29+5;
 const anchor=vertical?sign<0?'end':'start':'middle';
 const max=vertical?Math.min(layout.point[0],canvasW-layout.point[0])-32:Math.min(114,pitch-5);
 const size=canvasW>=860?13.5:12.5;
 const name=node.duplicate?'#'+node.id:fitName(node.name,max*1.25,size);
 measure.font='600 '+size+'px -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif';
 const fit=measure.measureText(name).width>max?`textLength="${max}" lengthAdjust="spacingAndGlyphs"`:'';
 const xx=vertical?sign<0?-max-28:-19:-max/2-2;
 const yy=vertical?-height/2:sign<0?-42:-19;
 const hue=node.offline?'var(--muted)':highlight?'var(--accent)':linked?color:'var(--text)';
 const dot=linked?`<circle r="3.6" fill="${color}" stroke="var(--map)" stroke-width="1.3" cx="${layout.port[0]-layout.point[0]}" cy="${layout.port[1]-layout.point[1]}"/>`:'';
 const lift=({home:34,local:28,nas:24,mini:9,hop:31,mobile:29})[node.kind]||25;
 return `<g class="peerGlyph" data-side="${side}" data-detail="${safe(shortName(node)+' · '+kindName(node)+'\n'+badge(node)+' · '+metric)}">
 <rect class="hitbox" x="${xx}" y="${yy}" rx="6" width="${vertical?max+47:max+4}" height="${vertical?height:61}" fill="${highlight?'var(--tint)':'transparent'}"/>
 <g class="miniArt"><g transform="scale(${scale}) translate(0 ${lift})">
 <ellipse cy="8" rx="54" ry="15" opacity=".58" fill="url(#at-${dark()?'shadow':'cast'})"/>
 ${miniature(node.kind)}</g></g>${dot}
 <text ${fit} text-anchor="${anchor}" x="${dx}" y="${dy}" font-size="${size}" font-weight="${linked||highlight?650:500}" fill="${hue}">${safe(name)}</text>
 </g></g>`;
}

const hint=document.createElement('div');
hint.className='peerHint';hint.hidden=true;
document.body.append(hint);
function peek(e){
 const g=e.target.closest('g[data-observe]');
 const item=g?.querySelector('[data-detail]');
 if(!item||target!==null&&+g.dataset.observe===target&&area.querySelector('.pairInfo')?.offsetWidth){
  hint.hidden=true;return;
 }
 const b=g.getBoundingClientRect();
 hint.textContent=item.dataset.detail;hint.hidden=false;
 const side=item.dataset.side;
 const x=side==='left'?b.right+10:side==='right'?b.left-hint.offsetWidth-10:b.left+(b.width-hint.offsetWidth)/2;
 const y=side==='top'?b.bottom+8:side==='bottom'?b.top-hint.offsetHeight-8:b.top+(b.height-hint.offsetHeight)/2;
 hint.style.left=Math.max(4,Math.min(innerWidth-hint.offsetWidth-4,x))+'px';
 hint.style.top=Math.max(4,Math.min(innerHeight-hint.offsetHeight-4,y))+'px';
}
for(const event of ['pointerover','focusin'])area.addEventListener(event,peek);
for(const event of ['pointerleave','focusout','click','scroll'])area.addEventListener(event,()=>hint.hidden=true,event==='scroll');


// Compare relay reports without deriving any routes from the direct graph.
let compareHubs=false;
const relayIndexes=()=>nodeList().filter(i=>report.nodes[i].relay);
const hasDual=()=>report.nodes.length>20&&relayIndexes().length===2&&!report.link(...relayIndexes());
const dualMap=()=>hasDual()&&!isGrid()&&report.nodes[observer]?.relay;
const hubColor=k=>k?'var(--hubB)':'var(--wire)';
function dualGeometry(ports,w,h){
 const cx=w/2,cy=h/2,rx=Math.max(138,Math.min(158,w*.18)),ry=Math.min(111,h*.19);
 const line=(x,y,k)=>{
  const dx=x-cx,dy=y-cy,d=Math.hypot(dx,dy);
  // Offset both ends perpendicular to the spoke, keeping its two reports distinct.
  const z=k?2.25:-2.25,ox=-z*dy/d,oy=z*dx/d;
  const f=1/Math.hypot(dx/(rx-k*10),dy/(ry-k*9));
  return [cx+dx*f+ox,cy+dy*f+oy,x+ox,y+oy];
 };
 return {rx,ry,links:ports.map(p=>[line(...p,0),line(...p,1)])};
}
function dualGraph(art){
 const {nodes,cell,link,count,state,pairs}=report;
 const hubs=relayIndexes(),devices=nodeList().filter(i=>!nodes[i].relay);
 const w=gridW,h=gridH,cx=w/2,cy=h/2;
 const slots=denseOrbit(devices.length+1,w,h).slice(1);
 const {rx,ry,links}=dualGeometry(slots.map(s=>s.port),w,h);
 const reading=(r,i)=>cell[r][i].listed?cell[r][i].text:link(r,i)?'仅对端上报':state(r,i);
 const on=r=>compareHubs||observer===r;
 const color=(k,i)=>!compareHubs&&cell[hubs[k]][i].v>=100?'var(--hot)':hubColor(k);
 const pair=(r,t,d,width)=>`<path d="${d}" stroke="transparent" stroke-width="${width}" fill="none" data-edge-pair="${r},${t}"><title>${safe(shortName(nodes[r])+' ↔ '+shortName(nodes[t]))}</title></path>`;
 let wires='',icons='',hits='',behind='',rings='',centers='';
 if(showAll)devices.forEach((i,a)=>{
  for(let b=a+1;b<devices.length;b++){
   const j=devices[b],v=link(i,j);
   if(!v)continue;
   const [x,y]=slots[a].port,[u,vv]=slots[b].port;
   const d=`M${x} ${y}Q${(x+u+cx)/3} ${(y+vv+cy)/3} ${u} ${vv}`;
   behind+=`<path d="${d}" stroke="var(--muted)" opacity=".105" fill="none" ${v===1?'stroke-dasharray="5 4"':''}/>`+pair(i,j,d,4);
  }
 });
 hubs.forEach((r,k)=>{
  const ink=hubColor(k),active=on(r);
  rings+=`<ellipse cx="${cx}" cy="${cy}" rx="${rx-k*10}" ry="${ry-k*9}" fill="${k?'none':'var(--map)'}" stroke="${ink}" stroke-opacity="${active ? .53 : .1}" stroke-width="1.3"/>`;
  const title=safe(shortName(nodes[r])),mutual=count(r,2);
  centers+=`<g data-observe="${r}" data-key="node${r}" role="button" tabindex="0" aria-label="聚焦 ${title}，${mutual} 台双向直连" transform="translate(${cx+(k?1:-1)*rx*.38} ${cy})" opacity="${active?1:.44}">
   <rect class="hitbox" x="-51" y="-66" width="102" height="132" rx="14" fill="transparent"/>
   <g transform="translate(0 -12) scale(${Math.min(.76,ry/143)})">${art.device('hop',active,k)}</g>
   <text text-anchor="middle" y="35" font-size="16" font-weight="670" fill="${ink}">${title}</text>
   <text text-anchor="middle" y="55" font-size="12.5" fill="var(--text)">${mutual} 台互报</text></g>`;
 });
 devices.forEach((i,a)=>{
  const n=nodes[i],pos=slots[a],[x,y]=pos.point;
  const lit=(target===null||target===i)&&(!query()||matchesNode(n)||hubs.some(r=>matchesNode(nodes[r])));
  const marked=target===i||query()&&matchesNode(n);
  const metric=hubs.filter(on).map(r=>nodes[r].name+'  '+reading(r,i)).join('  ·  ');
  let bundle='';
  hubs.forEach((r,k)=>{
   const strength=link(r,i);
   if(!strength||!on(r)&&!showAll)return;
   const [sx,sy,ex,ey]=links[a][k],ink=color(k,i);
   const d=`M${sx} ${sy}L${ex} ${ey}`;
   const alpha=lit&&on(r) ? (marked?1:compareHubs ? .66 : .8) : .1;
   bundle+=`<g opacity="${alpha}" fill="${ink}"><path d="${d}" stroke="${ink}" stroke-width="${marked?2.8:compareHubs?1.35:1.65}" ${strength===1?'stroke-dasharray="6 4"':''}/><circle cx="${sx}" cy="${sy}" r="1.9"/><circle cx="${ex}" cy="${ey}" r="2.25"/></g>`;
   hits+=pair(r,i,d,compareHubs?4.4:7);
  });
  wires+=`<g data-bundle="${i}">${bundle}</g>`;
  const name=safe(shortName(n)),type=kindName(n);
  const connected=hubs.filter(r=>on(r)&&link(r,i));
  const hue=connected.length===1?color(hubs.indexOf(connected[0]),i):connected.length?'var(--text)':'var(--muted)';
  icons+=`<g data-observe="${i}" data-key="node${i}" tabindex="0" role="button" aria-label="${compareHubs?'对照':'观察'} ${name}，${type}，${safe(metric)}" opacity="${lit?1:.4}" transform="translate(${x} ${y})">`+namedDevice(n,pos,art.miniature,hue,marked,false,metric);
 });
 const shared=relayGroups(report,hubs,devices);
 const legend=hubs.map((r,k)=>on(r)?`<span><i class="wire" style="border-color:${hubColor(k)}"></i>${nodes[r].name}</span>`:'').join('');
 return `<section class="nstage named dualStage"><div class="drawing"><svg viewBox="0 0 ${w} ${h}" role="group" aria-label="中继直连对比">${art.atlasDefs()}<rect width="100%" height="100%" fill="url(#at-grid)" opacity=".43"/>${behind}${rings}${wires}${hits}${icons}${centers}</svg></div>
 <div class="nkey">${legend}${compareHubs?'<span>共同直连 '+shared.both+' 台</span>':''}${compareHubs?'':'<span><i class="wire elevated"></i>≥ 100 ms</span>'}${pairs[1]?'<span><i class="wire reported"></i>单侧上报</span>':''}<span>${compareHubs?'点终端对照延迟，点中继单独查看':'点设备切换观察点'}</span></div></section>`;
}
function relayGroups({link,rows,nodes},hubs,list){
 const stats={both:0,a:0,b:0,none:0,pending:0,offline:0};
 for(const i of list){
  const [a,b]=hubs.map(r=>link(r,i));
  const key=nodes[i].offline?'offline':[...hubs,i].some(j=>!rows.has(nodes[j].id))||a===1||b===1?'pending':
   a&&b?'both':a?'a':b?'b':'none';
  stats[key]++;
 }
 return stats;
}
function compareSidebar(){
 const {nodes,link,cell,state}=report,hubs=relayIndexes();
 const list=nodeList().filter(i=>!nodes[i].relay);
 const stats=relayGroups(report,hubs,list);
 const both=stats.both;
 const split=[['a','仅 '+nodes[hubs[0]].name],['b','仅 '+nodes[hubs[1]].name],['none','均未列出'],['pending','待确认'],['offline','离线']].filter(([k])=>stats[k]).map(([k,v])=>v+' '+stats[k]).join(' · ');
 const metric=(r,i)=>cell[r][i].listed?cell[r][i].text+(link(r,i)===1?'＊':''):link(r,i)?'仅对端':state(r,i);
 const head=`<div class="nintro"><div class="nrow"><b>双中继对照</b><small>${list.length} 台终端</small></div><p><b class="good">${both} 台</b>与两个中继均双向直连</p>${split?'<p class="splitCounts">'+safe(split)+'</p>':''}<p>延迟取各中继上报的 RTT。直连记录无法确认业务转发。</p></div>`;
 if(target!==null){
  const i=target;
  return `<aside class="nside">${head}<div class="pairInfo"><div class="nrow detail"><strong>${safe(shortName(nodes[i]))}</strong><button data-net="clearDevice" aria-label="取消终端对照">✕</button></div>
   <small>${safe(badge(nodes[i]))}</small>
   ${hubs.map((r,k)=>`<button class="dualReading" title="在矩阵中对照" data-relay-pair="${r},${i}"><b style="color:${hubColor(k)}">${nodes[r].name} ↗</b><span>中继上报 <strong>${metric(r,i)}</strong></span><span>终端上报 <strong>${metric(i,r)}</strong></span></button>`).join('')}
   <button class="njump" data-single="${i}">以此终端为观察点</button></div></aside>`;
 }
 const rows=list.filter(i=>!query()||matchesNode(nodes[i])||hubs.some(r=>matchesNode(nodes[r]))).map(i=>`<button data-compare="${i}" data-key="p${i}" class="doubleLine"><span>${safe(shortName(nodes[i]))}</span>${hubs.map(r=>`<span class="${cell[r][i].v>=100?'warn':''}">${metric(r,i).replace(' ms','').replace('未见直连','—').replace('缺报，无法确认','缺报')}</span>`).join('')}</button>`).join('');
 return `<aside class="nside">${head}<div class="doubleLine doubleHeader"><span>终端 · ms</span>${hubs.map((r,k)=>`<button style="color:${hubColor(k)}" data-single="${r}">${nodes[r].name}</button>`).join('')}</div><div class="nlist">${rows||'<p>未找到匹配节点</p>'}</div><div class="nhint">— 未见直连　＊ 单侧上报。点一行对照两端。</div></aside>`;
}
function compareDevice(i,key=''){
 if(compareHubs&&dualMap()&&!report.nodes[i].relay){
  target=target===i&& !query()?null:i;pointer=[observer,target??observer];search.value='';
  area.classList.toggle('showPanel',target!==null);render(key,true);
 }else{area.classList.remove('showPanel');select(i,null,key)}
}
function highlightBundle(i){
 const stage=area.querySelector('.dualStage');
 if(!stage)return;
 const hit=i==null?null:stage.querySelector('[data-bundle="'+i+'"]');
 stage.classList.toggle('looking',!!hit);
 stage.querySelector('.chosen')?.classList.remove('chosen');
 hit?.classList.add('chosen');
}
for(const event of ['pointerover','focusin'])area.addEventListener(event,e=>{
 const item=e.target.closest('[data-observe],[data-compare]');
 highlightBundle(item?.dataset.observe??item?.dataset.compare);
});
for(const event of ['pointerleave','focusout'])area.addEventListener(event,()=>highlightBundle(null));


function graph(){
 if(dualMap())return dualGraph(topologyArtwork([],null,{light:!dark(),relayNames}));
 const {nodes,link,cell,count,state}=report,n=nodes.length;
 const dense=n>20,medium=n>8;
 const {atlasDefs,device,miniature}=topologyArtwork([],null,{light:!dark(),relayNames});
 const w=dense?gridW:920,h=dense?gridH:650,cx=w/2,cy=h/2;
 const pts=Array(n);pts[observer]=[cx,n===3?cy+92:cy];
 const arc=dense?denseOrbit(n,w,h):null;
 for(let k=1;k<n;k++){
  if(dense){pts[slotOrder[k]]=arc[k].point;continue}
  if(n===3){pts[slotOrder[k]]=[k===1?720:200,211];continue}
  if(medium){
   const split=Math.ceil((n-1)/2),right=k<=split,rows=right?split:n-1-split;
   const row=right?k-1:n-1-k;
   const t=(row/(rows-1)*2-1)*.925;
   pts[slotOrder[k]]=[cx+(right?1:-1)*286*Math.sqrt(1-t*t),cy+t*288+7];
   continue;
  }
  const a=-Math.PI/2+2*Math.PI*(k-1)/(n-1);
  pts[slotOrder[k]]=[cx+320*Math.cos(a),cy+(Math.sin(a)<0?198:222)*Math.sin(a)];
 }
 const sockets=dense?pts.map((p,i)=>i===observer?p:arc[slotOrder.indexOf(i)].port):pts;
 // High-degree observers use the perimeter of the central disk as separate
 // connection points. The spokes never enter the label or share a trunk.
 const fan=dense&&count(observer,2)+count(observer,1)>20;
 const radius=Math.min(106,Math.max(90,h*.17));
 const highlighted=i=>target===null||i===target||i===observer;
 const found=i=>!query()||matchesNode(nodes[i]);
 const otherEnd=(i,j)=>i===observer?j:i;
 let back='',front='',icons='',edges='',ports='',focusEdges='';
 for(let i=0;i<n;i++)for(let j=i+1;j<n;j++){
  const strength=link(i,j),near=i===observer||j===observer;
  if(!strength||(!near&&!showAll))continue;
  const t=otherEnd(i,j),lit=near&&highlighted(t)&&(found(t)||found(observer));
  const color=strength===1?'var(--focus)':near&&cell[observer][t].v>=100?'var(--hot)':'var(--wire)';
  const [x,y]=sockets[i],[u,v]=sockets[j];
  const bend=near&&!dense&&n!==3&&pts[t][1]>cy+(medium?96:145);
  const dx=pts[t][0]-cx,dy=pts[t][1]-cy;
  const guideX=medium?dx*.4+Math.sign(dx)*115:(Math.sign(dx)||1)*181;
  const [endX,endY]=sockets[t];
  const curve=dense&&near&&endY>cy+42;
  const hand=(Math.sign(endX-cx)||1)*139;
  let d=curve?`M${cx} ${cy} C${cx+hand} ${cy+15} ${cx+hand+(endX-cx)*.44} ${cy+Math.min(108,(endY-cy)*.7)} ${endX} ${endY}`:bend?`M${cx} ${cy}Q${cx+guideX} ${cy+(medium?dy*.2:85)} ${pts[t].join(' ')}`:near?`M${x} ${y}L${u} ${v}`:`M${x} ${y}Q${(x+u+cx)/3} ${(y+v+cy)/3} ${u} ${v}`;
  if(fan&&near){
   const ratio=radius/Math.hypot(endX-cx,endY-cy);
   const sx=cx+(endX-cx)*ratio,sy=cy+(endY-cy)*ratio;
   d=`M${sx} ${sy}L${endX} ${endY}`;
   ports+=`<circle cx="${sx}" cy="${sy}" r="${target===t?4:2.4}" fill="${color}" fill-opacity="${lit?1:.18}" stroke="var(--map)" stroke-width="1"/>`;
  }
  const width=lit?(target===t?4:fan?1.55:2.4):fan?1.2:1.65;
  const alpha=lit ? (fan&&target===null ? .74 : .91) : near ? .15 : dense ? (fan ? .08 : .11) : .23;
  const line=`<path d="${d}" fill="none" stroke="${color}" stroke-width="${width}" stroke-opacity="${alpha}" ${strength===1?'stroke-dasharray="7 5"':''}/>`;
  if(lit)front+=line;else back+=line;
  const from=near?observer:i,to=near?t:j;
  const hit=`<path d="${d}" stroke="transparent" stroke-width="${dense?6:12}" fill="none" data-edge-pair="${from},${to}"><title>${safe(shortName(nodes[from])+' ↔ '+shortName(nodes[to]))}</title></path>`;
  if(near)focusEdges+=hit;else edges+=hit;
 }
 for(const i of slotOrder.slice(1).concat(observer)){
  const node=nodes[i],[x,y]=pts[i],center=i===observer,active=i===target;
  const highlight=center||active||query()&&found(i),dim=!center&&(!highlighted(i)||query()&&!found(i)&&!found(observer));
  const row=cell[observer][i],single=link(observer,i)===1;
  const metric=center&&node.offline?'已离线':center?'观察节点 · '+count(i,2)+' 台互报':node.offline?'离线':nodes[observer].offline?'观察点离线':single?(row.listed?row.text+' · 单侧':'仅对端上报'):row.listed?row.text:state(observer,i);
  const color=single?'var(--focus)':row.v>=100?'var(--warn)':row.listed||center?'var(--accent)':'var(--muted)';
  const label=shortName(node),type=kindName(node),id=`data-observe="${i}" data-key="node${i}" tabindex="0" role="button" aria-label="观察 ${safe(label)}，${dense?type+"，":""}${safe(metric)}"`;
  const title=dense?'':`<title>${safe(label)} · ${safe(badge(node))} · ${safe(metric)}</title>`;
  const marker=`<g ${id} opacity="${dim ? .34 :1}" transform="translate(${x} ${y})">${title}`;
  if(dense&&!center){
   const layout=arc[slotOrder.indexOf(i)];
   icons+=marker+namedDevice(node,layout,miniature,color,highlight,!!link(observer,i),metric);
   continue;
  }
  if(fan&&center){
   const peers=count(i,2),partial=count(i,1);
   icons+=marker+`<circle class="hitbox" r="${radius-1}" fill="var(--map)" stroke="var(--line)" stroke-width="1.5"/>
    <g transform="translate(0 -17) scale(${radius/112})">${device(node.kind,true)}</g>
    <text text-anchor="middle" y="${radius*.39}" fill="var(--text)" font-size="18" font-weight="650">${safe(fitName(label,1.64*radius,18))}</text>
    <text text-anchor="middle" y="${radius*.62}" fill="var(--accent)" font-size="13" font-weight="600">${peers} 台双向直连${partial?' · '+partial+' 单侧':''}</text></g>`;
   continue;
  }
  const scale=center?(dense?1.02:1.29):medium ? Math.min(.78,11/n) :.92;
  const anchor=medium&&!center?(x<cx?'end':'start'):'middle';
  const lx=anchor==='middle'?0:anchor==='end'?-48:48;
  const ly=center?(dense?66:83):anchor!=='middle'?-5:y<cy?-scale*79-22:scale*40+15;
  const name=dense?label:node.duplicate?"#"+node.id:medium&&!center&&label.length>12?node.short:label;
  const value=dense&&center?type+' · '+metric:medium&&!center&&single&&!row.listed?'对端单报':metric;
  const tw=center?202:medium?146:180;
  const tx=anchor==='middle'?-tw/2:anchor==='start'?lx-5:lx-tw+5;
  icons+=marker+`<g transform="scale(${scale})">${device(node.kind,highlight)}</g>
   <rect class="hitbox" x="${-64*scale}" y="${-73*scale}" width="${128*scale}" height="${114*scale}" rx="14" fill="transparent"/>
   <rect x="${tx}" y="${ly-19}" width="${tw}" height="52" rx="10" fill="var(--label)" opacity=".94"/>
   <text text-anchor="${anchor}" x="${lx}" y="${ly}" font-size="${center?(dense?19:23):medium?16.5:19}" font-weight="640" fill="var(--text)">${safe(name)}</text>
   <text text-anchor="${anchor}" x="${lx}" y="${ly+24}" font-size="${dense?14:medium&&!center?15.5:17}" font-weight="550" fill="${color}">${safe(value)}</text></g>`;
 }
 return `<section class="nstage${dense?' named':''}"><div class="drawing"><svg viewBox="0 0 ${w} ${h}" role="group" aria-label="全网直连，观察节点 ${safe(nodes[observer].name)}">${atlasDefs()}<rect width="100%" height="100%" fill="url(#at-grid)" opacity=".52"/>${back}${front}${edges}${focusEdges}${icons}${ports?`<g pointer-events="none">${ports}</g>`:''}</svg></div>
 <div class="nkey"><span><i class="wire"></i>双向直连</span><span><i class="wire elevated"></i>≥ 100 ms</span>${report.pairs[1]?'<span><i class="wire reported"></i>单侧上报</span>':''}<span>${dense?'悬停查看类型和延迟 · 点击切换观察点':'延迟取观察节点上报的 RTT'}</span></div></section>`;
}

function matrix(){
 const {nodes,cell,link}=report;
 const n=nodes.length;
 const header=(i,row)=>{
  const node=nodes[i],title=safe(shortName(node)+' · '+badge(node));
  const label=(node.duplicate?'#'+node.id:row||n>20?node.name:node.short)+(node.offline?' · 离线':'');
  return `<th scope="${row?'row':'col'}" class="${i===(row?observer:target)?'active':''}"><button data-observe="${i}" data-key="${row?'row':'col'}${i}" title="${title}" aria-label="观察 ${title}">${safe(label)}</button></th>`;
 };
 const hits=nodes.map(matchesNode);
 const body=nodes.map((a,i)=>'<tr>'+header(i,true)+nodes.map((b,j)=>{
  const selected=i===observer&&j===target,reverse=j===observer&&i===target;
  const v=cell[i][j],one=link(i,j)===1&&v.listed;
  const tip=safe(shortName(a)+' 上报至 '+shortName(b)+'，'+v.text+(i!==j?'，反向 '+cell[j][i].text:'')+(one?'，单侧上报':''));
  const cls=[i===j?'self':level(v.v),selected?'primary':reverse?'reverse':'',!hits[i]&&!hits[j]?'faded':''].join(' ');
  return `<td><button class="${cls}" data-cell="${i},${j}" data-key="c${i}-${j}" tabindex="${i===pointer[0]&&j===pointer[1]?0:-1}" aria-label="${tip}" title="${tip}" aria-pressed="${selected}">${v.mark}${one?'<sup>＊</sup>':''}</button></td>`;
 }).join('')+'</tr>').join('');
 return `<section class="nmatrix"><div class="mscroll"><table style="min-width:${120+(n<=8?55:n>20?90:66)*n}px" aria-label="各节点上报的往返延迟，单位毫秒"><thead><tr><th>上报方 ↓　对端 →</th>${nodes.map((_,i)=>header(i,false)).join('')}</tr></thead><tbody>${body}</tbody></table></div>
 <div class="nkey"><strong>RTT · ms</strong><span><i class="low"></i>＜15</span><span><i class="mid"></i>15–99</span><span><i class="high"></i>≥100</span><span>· 自身</span><span>— 未列出</span><span>··· 缺报</span><span>＊ 单侧</span><span>缺值 = 已列出但无 RTT</span></div></section>`;
}
function sidebar(){
 if(compareHubs&&dualMap())return compareSidebar();
 const {nodes,cell,count,link,state}=report;
 const a=nodes[observer],b=nodes[target];
 const displayName=p=>safe(shortName(p));
 const observations=[count(observer,2)+' 台互报',count(observer,1)+' 台单侧'];
 const next=dataset.value==='live'?peers.filter(p=>p.via===a.id):[];
 const relayText=a.relay?(dataset.value==='live'?a.offline?next.length+' 条本机路由待确认，记录为上次读取':'本机经此中继的路由 · '+next.length+' 台':'此样例无本机路由记录')+'。无法据此确认业务转发。':'';
 const intro=`<div class="nintro"><div class="nrow"><label for="observer">观察节点</label><small>${a.offline?'已离线':a.relay?'中继节点':observer?'对端':'本机'}</small></div>
 <select id="observer" data-key="observer">${nodes.map((p,i)=>`<option value="${i}" ${i===observer?'selected':''}>${displayName(p)}</option>`).join('')}</select>
 <small>${safe(badge(a))}</small><p>${observations.join('　·　')}</p>
 ${relayText?'<p>'+safe(relayText)+'</p>':''}</div>`;
 if(b){
  const reading=(i,j)=>`<div class="nreading"><div class="nrow"><strong>${displayName(nodes[i])}</strong><b class="${cell[i][j].v==null?'':cell[i][j].v>=100?'warn':'good'}">${cell[i][j].text}</b></div><small>${safe(badge(nodes[i]))}</small></div>`;
  const k=link(observer,target);
  const endpoint=dataset.value==='live'?(observer===0?b:target===0?a:null):null;
  const localRoute=endpoint&&byId(endpoint.id)?.pending?'上次路径待确认':endpoint?.via==='direct'?'本机路径 · P2P 直连':endpoint?.via===null?'本机路径 · 下一跳未知':endpoint?.via?'本机下一跳 · '+relayNames[endpoint.via]:'';
  const note=k===2?'两端各自上报往返延迟，数值独立。':k===1?'仅一端列出对方，双向状态待确认。':'直连记录不包含实际转发路径。';
  return `<aside class="nside">${intro}<div class="pairInfo" role="status"><div class="nrow detail"><strong>${state(observer,target)}</strong><button data-net="close" aria-label="关闭节点对">✕</button></div>
   ${reading(observer,target)}${reading(target,observer)}
   <small>${localRoute?safe(localRoute)+"<br>":""}${note}${isGrid()?'实框为选中格，虚框为反向格。':''}</small>
   <button class="njump" data-net="jump">${isGrid()?'在拓扑中定位':'在矩阵中对照'} ↗</button>
   <button class="njump" data-net="swap">交换观察方向 ⇄</button></div></aside>`;
 }
 const choices=nodeList().filter(i=>i!==observer&&(!query()||matchesNode(nodes[i])||matchesNode(a)));
 choices.sort((x,y)=>link(observer,y)-link(observer,x)||x-y);
 const list=choices.map(i=>{
  const v=cell[observer][i],k=link(observer,i);
  const metric=a.offline?'观察点离线':v.listed?v.text:k===1?'仅对端上报':state(observer,i);
  return `<button data-compare="${i}" data-key="p${i}" title="${safe(badge(nodes[i]))}"><span>${displayName(nodes[i])}${next.some(p=>p.id===nodes[i].id)?'<small>'+(a.offline||nodes[i].offline?'上次路由 · 待确认':'本机经此中继')+'</small>':''}</span><span class="${v.v==null?'':v.v>=100?'warn':k===2?'good':''}">${metric}${k===1&&v.listed?' ＊':''}</span></button>`;
 }).join('');
 return `<aside class="nside">${intro}<div class="nrow nlistHead"><span>对端</span><small>观察节点上报</small></div><div class="nlist">${list||'<p>未找到匹配节点</p>'}</div><div class="nhint">${isGrid()?'点格子对照两端 RTT。方向键移动，回车选中。':'点图标切换观察点，点清单对照两端。观察不会改变路由。'}</div></aside>`;
}
// The scrollable drawing is larger than the narrow viewport. Keep the selected
// device visible and include the centre of the graph when it fits.
function frameSelection(drawing){
 if(!drawing?.clientWidth||innerWidth>780)return;
 const selected=target!==null&&drawing.querySelector('[data-observe="'+target+'"]');
 const b=drawing.getBoundingClientRect(),r=selected&&selected.getBoundingClientRect();
 function start(length,visible,centre,half){
  if(!r)return (length-visible)/2;
  return Math.max(centre+half-visible,Math.min(centre-half,length/2-visible/2));
 }
 drawing.scrollLeft=start(drawing.scrollWidth,b.width,r?(r.left+r.right)/2-b.left+drawing.scrollLeft:0,r?r.width/2+4:0);
 drawing.scrollTop=start(drawing.scrollHeight,b.height,r?(r.top+r.bottom)/2-b.top+drawing.scrollTop:0,r?r.height/2+4:0);
}
function reveal(el){
 if(!el)return;
 const box=el.closest('.mscroll');
 if(!box){el.scrollIntoView({block:'nearest',inline:'nearest'});return}
 const b=box.getBoundingClientRect(),r=el.getBoundingClientRect().toJSON();
 const left=b.left+box.querySelector('th').offsetWidth+20,top=b.top+box.querySelector('th').offsetHeight+8;
 const reverse=el.matches('.primary')&&box.querySelector('.reverse');
 if(reverse){
  const t=reverse.getBoundingClientRect();
  for(const [min,max,start] of [['left','right',left],['top','bottom',top]]){
   const lo=Math.min(t[min],r[min]),hi=Math.max(t[max],r[max]);
   if(hi-lo<=b[max]-12-start){r[min]=lo;r[max]=hi}
  }
 }
 if(r.left<left)box.scrollLeft+=r.left-left;
 else if(r.right>b.right-12)box.scrollLeft+=r.right-b.right+12;
 if(r.top<top)box.scrollTop+=r.top-top;
 else if(r.bottom>b.bottom-12)box.scrollTop+=r.bottom-b.bottom+12;
}
function focusKey(key){
 const el=area.querySelector('[data-key="'+key+'"]');
 if(el){el.focus({preventScroll:true});reveal(el)}
}
function render(focus='',locatePair=false){
 hint.hidden=true;
 if(netScope()==='local')return;
 const {nodes,pairs}=report;
 const mode=status.value;
 const notices={partial:report.rows.size+' / '+nodes.length+' 个节点上报。缺报不能证明离线。',stale:'数据已过期 · 仅展示上次快照，当前连接状态未知。',offline:(nodes.find(n=>n.offline)?.name||'节点')+' 已离线 · 保留位置，停止展示旧连接。',edge:'模拟零值与缺值 · 0 ms 是有效读数，缺值代表已列出直连但没有 RTT。',conflict:'模拟同名同地址 · 请按节点 ID 区分。'};
 const empty={empty:['暂无组网节点','本次查询返回空结果。'],error:['全网查询失败','没有可用的全网快照。本机路径仍可查看。'],old:['当前版本不支持全网查询','请使用支持 peer-center 的版本。本机路径仍可查看。']};
 const largeMap=!isGrid()&&nodes.length>20;
 const prevCanvas=area.querySelector('.drawing');
 const canvasOffset=prevCanvas&&[prevCanvas.scrollLeft,prevCanvas.scrollTop];
 const grids=area.querySelector('.mscroll'),list=area.querySelector('.nlist');
 const remember=priorMode===netScope()&&!locatePair;
 const scrollX=grids?.scrollLeft,scrollY=grids?.scrollTop,sideY=list?.scrollTop;
 const sideScroll=area.querySelector('.nside')?.scrollTop||0;
 priorMode=netScope();
 search.disabled=unavailable();
 sizeWatch.disconnect();
 if(unavailable()){
  area.innerHTML=`<div class="nblank" role="status"><h2>${empty[mode][0]}</h2><p>${empty[mode][1]}</p><p>上次成功读取 · ${mode==='empty'?'16:24:41':'暂无'}</p><button data-net="retry" class="nact">${mode==='empty'?'重新读取':'重试'}</button><button class="nact" data-net="local">${dataset.value==="live"?"查看本机路径":"切换到当前组网查看本机路径"}</button></div>`;return;
 }
 const stamp=clock||'16:24:41';
 const sample=dataset.value==='capture'&&mode==='ok'?'快照':'模拟';
 const alert=[notices[mode],query()&&!nodes.some(matchesNode)?'没有匹配的名称、IP 或 ID':''].filter(Boolean).join('　');
 area.innerHTML=`<div class="nbar"><div class="ncounts" role="status">
 <span><b>${nodes.length}</b>节点</span><span class="highlight"><b>${pairs[2]}</b>对双向直连</span><span><b>${pairs[1]}</b>对单侧上报</span></div>
 <span class="time">${sample} · 上次读取 ${stamp}</span><button class="nact" data-net="retry" title="模拟读取，不访问网络">${mode==='stale'?'重试':'刷新'}</button>
 ${largeMap&&hasDual()?`<button class="dualToggle" data-net="dual" aria-pressed="${compareHubs}">双中继</button>`:''}
 ${isGrid()?'':`<button data-net="lines" aria-pressed="${showAll}">${showAll?(compareHubs?'仅看中继':'聚焦节点'):'全部连线'}</button>`}${largeMap?`<button class="panelToggle" data-net="panel" aria-expanded="${area.classList.contains('showPanel')}">${target===null?'设备清单':'连接详情'}</button>`:''}</div>
 ${alert?'<div class="nstate" role="status">'+alert+'</div>':''}
 <div class="nbody${largeMap?' denseBody':''}">${isGrid()?matrix():graph()}${sidebar()}</div>`;
 if(largeMap){
  const drawing=area.querySelector('.drawing');
  sizeWatch.observe(drawing);
  if(remember&&canvasOffset){drawing.scrollLeft=canvasOffset[0];drawing.scrollTop=canvasOffset[1]}
  else frameSelection(drawing);
 }
 if(remember&&grids&&$('.mscroll')){$('.mscroll').scrollLeft=scrollX;$('.mscroll').scrollTop=scrollY}
 if(remember&&list&&$('.nlist'))$('.nlist').scrollTop=sideY;
 if(remember&&$('.nside'))$('.nside').scrollTop=sideScroll;
 if(locatePair&&isGrid())reveal(area.querySelector('[data-cell="'+pointer.join(',')+'"]'));
 if(focus)focusKey(focus);
 if(largeMap&&innerWidth<=780&&target!==null&&locatePair&&area.classList.contains('showPanel')){
  frameSelection(area.querySelector('.drawing'));
  if(!standalone)parent.postMessage({type:'mesh-detail'},'*');
 }
}

function reset(){
 area.classList.remove('showPanel');
 search.value='';showAll=false;slotOrder=nodeList();
 select(0);
}
$('#scopes').onclick=e=>{if(e.target.dataset.view)showView(e.target.dataset.view)};
$('#netReset').onclick=reset;
$('#useRoutes').onclick=()=>{
 area.classList.remove('showPanel');
 selected='';filter='all';$('#query').value='';
 dataset.value='live';status.value=liveStatus;load(true);localSelection='';
 showView('local');
};
status.onchange=()=>{clock='';revision=0;load();render('',true)};
dataset.onchange=()=>{area.classList.remove('showPanel');reportScope();status.value=dataset.value==='live'?liveStatus:'ok';load(true);render('',true)};
area.onchange=e=>{if(e.target.id==='observer')select(+e.target.value,null,'observer')};
search.oninput=()=>{
 area.classList.remove('showPanel');
 target=null;pointer=[observer,observer];render();
 if(query()&&isGrid()){
  const hit=report.nodes.findIndex(matchesNode);
  if(hit>=0)reveal(area.querySelector('[data-cell="'+hit+','+hit+'"]'));
 }
};
area.onclick=e=>{
 const single=e.target.closest('[data-single]');
 if(single){area.classList.remove('showPanel');select(+single.dataset.single);return}
 const relayPair=e.target.closest('[data-relay-pair]');
 if(relayPair){const [i,j]=relayPair.dataset.relayPair.split(',').map(Number);select(i,j);showView('matrix',true);return}
 const edge=e.target.closest('[data-edge-pair]');
 if(edge){area.classList.add('showPanel');const [i,j]=edge.dataset.edgePair.split(',').map(Number);select(i,j);return}
 const el=e.target.closest('[data-observe],[data-compare],[data-cell],[data-net]');
 if(!el)return;
 const {observe,compare,cell,net,key}=el.dataset;
 if(net==='dual'){
  area.classList.remove('showPanel');
  if(compareHubs)select(observer,target);
  else{
   const hubs=relayIndexes(),device=hubs.includes(observer)?target:observer;
   select(hubs.includes(observer)?observer:hubs[0],hubs.includes(device)?null:device);
   compareHubs=true;render();
  }
  return;
 }
 if(net==='clearDevice'){compareDevice(target);return}
 if(observe!==undefined)compareDevice(+observe,key);
 if(compare!==undefined&&compareHubs&&dualMap()){compareDevice(+compare);area.querySelector('[data-relay-pair]')?.focus({preventScroll:true});return}
 if(compare!==undefined){select(observer,+compare);area.querySelector('[data-net="jump"]')?.focus({preventScroll:true})}
 if(cell){const [i,j]=cell.split(',').map(Number);select(i,j,key)}
 if(net==='panel'){area.classList.toggle('showPanel');el.setAttribute('aria-expanded',String(area.classList.contains('showPanel')));return}
 if(net==='lines'){showAll=!showAll;render();area.querySelector('[data-net=lines]').focus({preventScroll:true})}
 if(net==='jump'&&isGrid())area.classList.add('showPanel');
 if(net==='jump')showView(isGrid()?'global':'matrix',true);
 if(net==='swap')select(target,observer,isGrid()?'c'+target+'-'+observer:'node'+observer);
 if(net==='close'){area.classList.remove('showPanel');select(observer)}
 if(net==='local'){if(dataset.value==='live')showView('local');else $('#useRoutes').click()}
 if(net==='retry'){
  if(unavailable()||status.value==='stale')status.value='ok';
  revision++;clock=new Date().toTimeString().slice(0,8)+' · 模拟重读';load();render();area.querySelector('[data-net=retry]')?.focus({preventScroll:true});
 }
};
document.addEventListener('keydown',e=>{
 if(netScope()==='local'||unavailable()||e.isComposing||e.metaKey||e.ctrlKey||e.altKey)return;
 const key=e.key;
 if(key==='/'&&e.target!==search){e.preventDefault();search.focus();return}
 if(key==='Escape'){e.preventDefault();if(area.classList.contains('showPanel')&&area.querySelector('.panelToggle')?.offsetWidth){area.querySelector('.panelToggle').click();return}if(compareHubs&&dualMap()){target=null;search.value='';pointer=[observer,observer];render()}else if(query()||target!==null)select(observer);else reset();return}
 if(e.target===search&&key==='Enter'){
  const idx=report.nodes.findIndex(matchesNode);
  if(idx>=0&&compareHubs&&dualMap()){compareDevice(idx,'node'+idx);return}
  if(idx>=0)select(idx,null,isGrid()?'c'+idx+'-'+idx:'node'+idx);
  return;
 }
 if(e.target.matches('g[data-observe]')&&['Enter',' '].includes(key)){
  e.preventDefault();const i=+e.target.dataset.observe;compareDevice(i,'node'+i);
 }
 if(e.target.dataset.cell&&key.startsWith('Arrow')){
  e.preventDefault();
  const [i,j]=e.target.dataset.cell.split(',').map(Number);
  const clamp=v=>Math.min(report.nodes.length-1,Math.max(0,v));
  pointer=[clamp(i+(key==='ArrowDown')-(key==='ArrowUp')),clamp(j+(key==='ArrowRight')-(key==='ArrowLeft'))];
  e.target.tabIndex=-1;
  area.querySelector('[data-cell="'+pointer.join(',')+'"]').tabIndex=0;
  focusKey('c'+pointer.join('-'));
 }
});
window.addEventListener('peerchange',()=>{
 if(report&&dataset.value==='live'){load();render()}
});
new MutationObserver(()=>render()).observe(root,{attributes:true,attributeFilter:['class']});
window.addEventListener('message',e=>{
 if(e.source!==parent||standalone)return;
 if(e.data?.type==='resume'){
  if(netScope()==='local'){draw();locate()}
  else if(isGrid())reveal(area.querySelector('[data-cell="'+pointer.join(',')+'"]'));
  return;
 }
 if(e.data?.type==='currentRoutes'){
  if(dataset.value!=='live')$('#useRoutes').click();
  else showView('local');
  return;
 }
 if(e.data?.type==='view'&&['local','global','matrix'].includes(e.data.view)){
  if(e.data.example){
   area.classList.remove('showPanel');
   localSelection=selected;
   dataset.value='capture';status.value='ok';load(true);
   if(e.data.view==='matrix'){target=5;pointer=[0,5]}
  }
  if(e.data.routes){
   selected='';filter='all';$('#query').value='';
   area.classList.remove('showPanel');
   dataset.value='live';status.value='ok';load(true);localSelection='';
  }
  showView(e.data.view);
 }
});
function initial(){
 const name=location.hash.slice(1);
 if(name==='dual50'||name==='split50'){dataset.value=name;load(true);showView('global');return}
 if(name==='50'||name==='50-40'){dataset.value=name==='50'?'large':'relay40';load(true);showView('global');return}
 const example=['global','matrix'].includes(name);
 dataset.value=example?'capture':'live';
 load(true);
 if(name==='matrix'){target=5;pointer=[0,5]}
 showView(example?name:'local');
}
window.addEventListener('hashchange',initial);
initial();
})();
