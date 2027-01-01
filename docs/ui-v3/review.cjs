// Offline checks for the design prototype only. Run with node review.cjs.
const assert=require('node:assert/strict');
const fs=require('node:fs'),vm=require('node:vm');
const read=file=>fs.readFileSync(__dirname+'/'+file,'utf8');
const logic=read('topology-dense.html');
const block=(start,end)=>logic.slice(logic.indexOf(start),logic.indexOf(end,logic.indexOf(start)));
for(const file of ['index.html','topology-dense.html','topology-studio.html']){
 for(const [,script] of read(file).matchAll(/<script>([\s\S]*?)<\/script>/g))new vm.Script(script);
}
new vm.Script(read('network.js'));
const {sampleRelayNumber,topologyArtwork,orbitSlots,orbitPlan,peerSnapshot,samplePeers,relayNames}=vm.runInNewContext([
 read('network-data.js'),read('topology-art.js'),block('const relayNames=','let routePeers=samplePeers'),
 '({sampleRelayNumber,topologyArtwork,orbitSlots,orbitPlan,peerSnapshot,samplePeers,relayNames})'].join('\n'));
const snapshot=(mode='ok')=>peerSnapshot.build('capture',mode);
const ok=snapshot();
assert.equal(ok.pairs[2],22);
assert.equal(ok.count(7,2),7);
assert.equal(ok.count(0,2),6);
assert.equal(ok.link(0,6),0);
assert.equal(ok.cell[0][5].v,708);assert.equal(ok.cell[5][0].v,478);
assert(!ok.nodes[3].ip&&!ok.nodes[3].relay);
const partial=snapshot('partial');
assert.equal(partial.pairs[2],19);assert.equal(partial.pairs[1],3);
assert.equal(partial.cell[6][0].mark,'···');
assert.equal(partial.cell[6][6].mark,'·');
assert.equal(partial.cell[0][6].mark,'—');
assert.equal(partial.state(6,0),'缺报，无法确认');
assert.equal(snapshot('offline').state(6,0),'节点离线');
const edge=snapshot('edge');
assert.equal(edge.cell[0][1].v,0);assert.equal(edge.cell[1][0].mark,'缺值');
assert.equal(edge.link(0,1),2);
const dup=snapshot('conflict').nodes;
assert(dup[1].name===dup[2].name&&dup[1].ip===dup[2].ip&&dup[1].id!==dup[2].id);
let cells=0,layouts=0;
for(const [name,n] of [['three',3],['capture',8],['medium',16],['large',50]]){
 for(const mode of ['ok','partial','edge','conflict','offline']){
  const report=peerSnapshot.build(name,mode);
  assert.equal(report.nodes.length,n);
  assert.equal(new Set(report.nodes.map(v=>v.id)).size,n);
  assert.equal(report.pairs.reduce((s,v)=>s+v,0),n*(n-1)/2);
  for(let i=0;i<n;i++)for(let j=0;j<n;j++){
   assert.equal(report.link(i,j),report.link(j,i));
   assert(report.cell[i][j].text);
   if(i===j)assert.equal(report.link(i,j),0);
   cells++;
  }
 }
}
const cases={'':[4,3,1],'direct-one':[12,1,0],direct:[12,2,0],'relay-one':[4,1,0],'all-direct':[16,0,0],center:[0,1,0],dual:[0,2,0],triple:[0,3,0]};
for(const n of [3,8,16])for(const width of [1280,1336,1600,1740]){
 const base=samplePeers.filter(p=>Number(p.id.slice(1))<=n+1);
 const slots=orbitSlots(base),reference=new Map();
 for(const [name,expected] of Object.entries(cases)){
  if(n!==16&&name)continue;
  const peers=name?base.map(p=>{
   const relay=sampleRelayNumber(name,p.id);
   return {...p,via:relay?'r'+relay:'direct',issue:p.via===null?'':p.issue};
  }):base;
  const plan=orbitPlan(peers,width,slots);
  if(n===16)assert.deepEqual([peers.filter(p=>p.via==='direct').length,plan.hubs.size,peers.filter(p=>p.via===null).length],expected);
  if(plan.outer)assert.equal(plan.local[1],plan.cy+plan.ry);
  if(name==='all-direct')assert.equal(plan.local[1],plan.cy);
  if(plan.mixed)assert(plan.local[1]>plan.cy&&plan.local[1]<plan.cy+plan.ry);
  const ids=['',...peers.map(p=>p.id),...Array.from(plan.hubs.keys(),id=>'grp'+id.slice(1))];
  for(const light of [true,false])for(const id of ids){
   const data=light?peers:[...peers].reverse().map(p=>({...p,ms:p.ms+1}));
   const art=topologyArtwork(data,id,{native:true,light,relayNames,slots,width,typeScale:1.23});
   const svg=art.layouts[3]();
   assert(!/NaN|Infinity|undefined/.test(svg));
   assert.equal(art.targets.length,n+plan.hubs.size+1);
   const positions=art.targets.filter(t=>t.id.startsWith('p')).sort((a,b)=>a.id.localeCompare(b.id));
   if(!reference.has(plan.outer))reference.set(plan.outer,positions);
   assert.deepEqual(positions,reference.get(plan.outer));
   for(const [i,a] of art.targets.entries()){
    assert(a.x>=0&&a.y>=0&&a.x+a.width<=width&&a.y+a.height<=768,'bounds '+[n,width,name,a.id]);
    for(const b of art.targets.slice(i+1)){
     const overlap=(p,s)=>Math.min(a[p]+a[s],b[p]+b[s])-Math.max(a[p],b[p]);
     assert(overlap('x','width')<=0||overlap('y','height')<=0,'overlap '+[n,width,name,a.id,b.id]);
    }
   }
   layouts++;
  }
 }
}
console.log(layouts+' local layout checks, '+cells+' matrix entries, captured and edge cases passed');

// Dense preview uses the same node IDs and angular slots after an RTT refresh.
const network=read('network.js');
const denseOrbit=vm.runInNewContext(network.slice(network.indexOf('function denseOrbit('),network.indexOf('const kindName='))+'\ndenseOrbit');
const large=peerSnapshot.build('large','ok');
assert.equal(large.pairs[2],208);
assert.equal(new Set(large.nodes.map(p=>p.name)).size,50);
assert.equal(new Set(large.nodes.map(p=>p.kind)).size,6);
assert.deepEqual(large.nodes,peerSnapshot.build('large','ok',[],1).nodes);
for(const [w,h] of [[788,486],[817,526],[886,668],[1100,780]]){
 const slots=denseOrbit(50,w,h).slice(1);
 assert.equal(slots.length,49);
 for(const [i,{point:[x,y],port:[px,py]}] of slots.entries()){
  assert(Math.hypot(px-w/2,py-h/2)<Math.hypot(x-w/2,y-h/2));
  for(const {point:[u,v]} of slots.slice(i+1))assert(Math.hypot(u-x,v-y)>20);
 }
}
console.log('50 named nodes, six types, 208 reciprocal pairs and four perimeter sizes passed');

const crowd=peerSnapshot.build('relay40','ok');
assert.deepEqual(crowd.nodes,large.nodes);
const hub=crowd.nodes.findIndex(p=>p.relay);
assert.equal(crowd.count(hub,2),40);
assert.equal(crowd.count(hub,1),0);
assert.equal(crowd.pairs[2],238);
assert.equal(crowd.cell[hub].filter(reading=>reading.v>=100).length,14);
for(let i=0;i<50;i++)for(let j=0;j<50;j++){
 if(large.link(i,j)||i!==hub&&j!==hub)assert.deepEqual(crowd.cell[i][j],large.cell[i][j]);
}
console.log('Relay 01 has 40 mutual peers. All 208 previous pairs kept their RTTs.');

// Fifty terminals, each reporting both relays. The comparison uses two
// independent addresses on the concentric ellipses for each terminal.
const dual=peerSnapshot.build('dual50','ok');
const hubIDs=dual.nodes.map((p,i)=>p.relay?i:-1).filter(i=>i>=0);
assert.equal(dual.nodes.length,52);
assert.equal(hubIDs.length,2);
assert.equal(dual.link(...hubIDs),0);
assert.equal(dual.pairs[2],308);
for(const r of hubIDs){
 assert.equal(dual.count(r,2),50);
 for(let i=0;i<52;i++)if(!dual.nodes[i].relay)assert.equal(dual.link(i,r),2);
 assert.equal(peerSnapshot.build('dual50','partial').count(r,1),1);
 assert.equal(peerSnapshot.build('dual50','offline').count(r,2),49);
}
const geometry=vm.runInNewContext(network.slice(network.indexOf('function dualGeometry('),network.indexOf('function dualGraph('))+'\ndualGeometry');
const opposite=([x,y,u,v],[a,b,c,d])=>((u-x)*(b-y)-(v-y)*(a-x))*((u-x)*(d-y)-(v-y)*(c-x))<0;
for(const [w,h] of [[788,486],[817,526],[886,668],[1100,780]]){
 const ports=denseOrbit(51,w,h).slice(1).map(s=>s.port);
 const lines=geometry(ports,w,h).links.flat();
 assert.equal(lines.length,100);
 for(const [i,line] of lines.entries()){
  assert(line.every(Number.isFinite));
  for(const other of lines.slice(i+1))assert(!(opposite(line,other)&&opposite(other,line)));
 }
}
console.log('Dual relay preview: 52 nodes, 100 relay links with no crossings at 4 sizes, 308 total pairs.');

// Exercise the actual dense renderer, including its click boxes.
const routeAPI=vm.runInNewContext([
 network.slice(network.indexOf('function routeProjection('),network.indexOf('function syncRoutes(')),
 network.slice(network.indexOf('function relayGroups('),network.indexOf('function compareSidebar(')),
 '({routeProjection,relayGroups})'
].join('\n'));
const split=peerSnapshot.build('split50','ok');
const terminals=split.nodes.map((p,i)=>p.relay?-1:i).filter(i=>i>=0);
const groups=r=>routeAPI.relayGroups(r,hubIDs,terminals);
assert.equal(split.pairs[2],286);
assert.deepEqual({...groups(split)},{both:30,a:12,b:6,none:2,pending:0,offline:0});
assert.equal(groups(peerSnapshot.build('split50','partial')).pending,1);
assert.equal(groups(peerSnapshot.build('split50','offline')).offline,1);
assert.equal(groups(dual).both,50);
const live=[{id:'local',name:'MacBook Pro',ip:'10.20.0.1'},...samplePeers,...Object.entries(relayNames).map(([id,name])=>({id,name,relay:true}))];
const projection=mode=>routeAPI.routeProjection(samplePeers,peerSnapshot.build('live',mode,live).nodes);
assert.equal(projection('offline').filter(p=>p.pending).length,3);
assert.equal(projection('partial').filter(p=>p.pending).length,0);
const conflict=projection('conflict').find(p=>p.id==='p3');
assert.equal(conflict.name,'Home PC #p3');
assert.equal(conflict.ip,'10.20.0.2');
assert.equal(projection('ok').find(p=>p.id==='p3').name,'Studio NAS');
const fifty=samplePeers.concat(peerSnapshot.extras),fixedSlots=orbitSlots(fifty);
assert.equal(fifty.length,50);
assert.equal(new Set(fifty.map(p=>p.name)).size,50);
let denseChecks=0;
for(const shape of ['','all-direct','center','dual']){
 const peers=fifty.map(p=>shape?{...p,via:shape==='all-direct'?'direct':'r'+sampleRelayNumber(shape,p.id)}:p);
 const draw=vm.runInNewContext(network.slice(network.indexOf('function localSeats('),network.indexOf('function namedDevice('))+'\ndenseLocal',{
  topologyArtwork,relayNames,denseOrbit,dark:()=>false,selected:'',preview:'',byId:()=>null,
  localNodes:()=>[{id:'local'},...peers],filtered:()=>false,namedDevice:()=>'',viaName:String,
  peers,fixedSlots,members:id=>peers.filter(p=>p.via===id)
 });
 for(const [w,h] of [[788,448],[816,520],[920,530],[1184,678],[1280,768],[1600,768],[1740,768]]){
  const {targets,svg}=draw(w,h);
  assert.equal(targets.length,51+new Set(peers.map(p=>p.via).filter(v=>v&&v!=='direct')).size);
  assert(!/NaN|Infinity|undefined/.test(svg));
  for(const [i,a] of targets.entries()){
   assert(a.x>=0&&a.y>=0&&a.x+a.width<=w+.001&&a.y+a.height<=h+.001);
   for(const b of targets.slice(i+1)){
    const ov=(p,s)=>Math.min(a[p]+a[s],b[p]+b[s])-Math.max(a[p],b[p]);
    assert(ov('x','width')<=0||ov('y','height')<=0,'overlap '+[w,h,shape,a.id,b.id]);
   }
  }
  denseChecks++;
 }
}
console.log(denseChecks+' local 50-peer layouts without overlapping targets, split relays and identity/state checks passed.');

// v3.9. Device rows must follow the projected ID even if either list is reordered.
const desktop=read('index.html');
const part=(a,b)=>desktop.slice(desktop.indexOf(a),desktop.indexOf(b,desktop.indexOf(a)));
const rowsFor=vm.runInNewContext([
 part('const devices=[','const nodes='),
 part('function peersInView()','function routeNotice()'),
 part('function baseRows()','function networkMap()'),
 'devices.reverse(); (rows)=>{ livePeers=new Map(rows.map(p=>[p.id,p]));return peersInView() }'
].join('\n'),{esc:String,sampleSize:16,relayLayout:'',livePeers:new Map()});
const pendingRows=rowsFor(projection('offline')).filter(d=>d.pending);
assert.equal(pendingRows.length,3);
assert.equal(pendingRows.map(d=>d[8]).sort().join(','),'p14,p15,p16');
assert.equal(rowsFor(projection('offline')).filter(d=>d[7]).length,5);
for(const mode of ['ok','partial']){
 const rows=rowsFor(projection(mode));
 assert(!rows.some(d=>d.pending));
 assert.equal(rows.filter(d=>d[7]).length,2);
}
assert.equal(rowsFor(projection('conflict')).find(d=>d[8]==='p3')[0],'Home PC #p3');
for(const width of [564,572,606,616,617,686]){
 for(const height of [390,486]){
  const ports=denseOrbit(51,width,height).slice(1).map(s=>s.port);
  const {rx,links}=geometry(ports,width,height);
  assert(2*.38*rx>=102,'relay hit areas overlap');
  const lines=links.flat();
  for(const [i,line] of lines.entries()){
   assert(line.every(Number.isFinite));
   for(const other of lines.slice(i+1))assert(!(opposite(line,other)&&opposite(other,line)));
  }
 }
}
console.log('v3.9: reordered device IDs, offline, recovery, partial, conflicts and 12 compact geometry checks passed.');
