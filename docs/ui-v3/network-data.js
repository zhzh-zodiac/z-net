// Offline UI fixtures. All IDs are strings local to one sample instance.
// The ordered RTT values below are from the supplied, anonymized 8-node sample.
const peerSnapshot=(()=>{
 const capture=[
  [null,7,4,6,31,708,null,21],[7,null,9,2,null,592,null,24],
  [3,10,null,7,29,426,null,23],[5,1,8,null,29,438,null,21],
  [31,null,29,29,null,400,null,25],[478,444,485,437,362,null,514,327],
  [null,null,null,null,null,526,null,30],[21,22,24,21,25,327,30,null]
 ];
 const base=[
  ['MacBook Pro','本机',1,'local'],['Studio PC','Studio',2,'home'],
  ['Dev PC','Dev',3,'home'],['Home NAS','NAS',0,'nas'],
  ['Build Server','Build',4,'nas'],['SG Linux','SG',5,'mini'],
  ['Travel PC','Travel',6,'local'],['Relay 01','Relay',0,'hop']
 ].map(([name,short,ip,kind],i)=>({id:String(7001+i),name,short,ip:ip?'10.20.0.'+ip:'',kind,relay:kind==='hop'}));

 // Names and types are example metadata, independent of peer-center reports.
 const workstations=[
  ['剪辑台','home'],['青竹 NAS','nas'],['小米 14','mobile'],['前台电脑','home'],
  ['测试主机','mini'],['相册备份','nas'],['ThinkPad','local'],['客厅主机','mini'],
  ['Pixel 9','mobile'],['构建节点','nas'],['研发一组','home'],['Mac mini','mini'],
  ['会议室','home'],['财务电脑','home'],['移动测试','mobile'],['存储池 A','nas'],
  ['小林的 Air','local'],['渲染机 A','home'],['上海 NAS','nas'],['渲染机 B','home'],
  ['工作室','mini'],['出差电脑','local'],['iPhone 15','mobile'],['设计工位','home'],
  ['资料库','nas'],['NUC 02','mini'],['家庭影院','mini'],['小周的手机','mobile'],
  ['备份节点','nas'],['Surface','local'],['研发二组','home'],['实验室','mini'],
  ['M2 Air','local'],['素材盘','nas'],['直播台','home'],['调试手机','mobile'],
  ['采集主机','mini'],['随身本','local'],['文档服务器','nas']
 ];
 function devices(dataset,current){
  if(dataset==='live')return current.map(n=>({...n}));
  if(dataset==='three')return [base[0],base[1],base[7]].map(n=>({...n}));
  const nodes=base.map(n=>({...n}));
  const n=dataset==='large'?50:dataset==='medium'?16:8;
  for(let i=8;i<n;i++){
   const tag=String(i+1).padStart(2,'0');
   const [name,kind]=dataset==='large'&&workstations[i-8]||['Office '+tag,['local','home','nas','mini'][i%4]];
   nodes.push({id:String(7001+i),name,short:dataset==='large'?name:tag,ip:'10.20.0.'+(i+1),kind});
  }
  return nodes;
 }
 function build(dataset,status,current=[],revision=0){
  const crowded=dataset==='relay40';
  const dual=['dual50','split50'].includes(dataset);
  const nodes=devices(crowded||dual?'large':dataset,current);
  if(dual)nodes.push(
   {id:'7051',name:'Studio Air',short:'Air',ip:'10.20.0.51',kind:'local'},
   {id:'7052',name:'Relay 02',short:'R2',ip:'',kind:'hop',relay:true}
  );
  const n=nodes.length;
  const terminals=nodes.filter(node=>!node.relay);
  const hubs=nodes.filter(node=>node.relay);
  // Keep the previous 208 edges intact. These nine peers stay outside Relay 01's neighborhood.
  const outside=new Set(['7002','7007','7011','7019','7024','7030','7038','7044','7049']);
  const rows=new Map(nodes.map(p=>[p.id,new Map()]));
  const put=(i,j,v)=>rows.get(nodes[i].id).set(nodes[j].id,v);
  if(dataset==='capture'){
   capture.forEach((row,i)=>row.forEach((v,j)=>{if(v!==null)put(i,j,v)}));
  }else{
   // Synthetic reporter rows and local routes are separate facts.
   for(let i=0;i<n;i++)for(let j=i+1;j<n;j++){
    const a=nodes[i],b=nodes[j];
    const linked=dataset==='three'?true:dataset==='live'&&!i ? b.relay||b.via==='direct' :
      (a.relay&&b.via===a.id)||(b.relay&&a.via===b.id)||
      ((i+1)*31+(j+1)*17+i*j)%11 < (n>24?2:6);
    const extra=crowded&&(a.relay||b.relay)&&!outside.has(a.relay?b.id:a.id);
    // Both relays have an independent record for every terminal, no inter-relay edge.
    if(dual&&(a.relay||b.relay)){
     if(a.relay&&b.relay)continue;
     const t=terminals.indexOf(a.relay?b:a),r=hubs.indexOf(a.relay?a:b);
     if(dataset==='split50'&&t>=30&&!(r===0?t<42:t>=42&&t<48))continue;
    }
    else if(!linked&&!extra)continue;
    put(i,j,(i*29+j*11+revision*3)%161+1);
    put(j,i,(i*23+j*13+revision*5)%183+1);
   }
  }
  const missing=['capture','split50'].includes(dataset)?6:dual?n-2:n-1;
  if(status==='partial'){
   rows.delete(nodes[missing].id);
   if(n>=5)rows.get(nodes[4].id).delete(nodes[0].id);
  }
  if(status==='offline'){
   nodes[missing].offline=true;
   rows.delete(nodes[missing].id);
   for(const row of rows.values())row.delete(nodes[missing].id);
  }
  if(status==='edge'){put(0,1,0);put(1,0,null)}
  if(status==='conflict'){
   const target=nodes[2];
   target.name=nodes[1].name;target.ip=nodes[1].ip;
   for(const k of [1,2]){nodes[k].duplicate=true;nodes[k].short='#'+nodes[k].id}
  }
  for(const a of nodes)a.duplicate=nodes.some(b=>a.id!==b.id&&(a.name===b.name||a.ip&&a.ip===b.ip));
  // Membership and latency are independent. Zero is a measurement.
  function read(i,j){
   const a=nodes[i],b=nodes[j],row=rows.get(a.id);
   if(i===j)return {mark:'·',text:'自身'};
   if(!row)return {mark:'···',text:'整行缺报'};
   if(!row.has(b.id))return {mark:'—',text:'未列出'};
   const v=row.get(b.id);
   return Number.isFinite(v)&&v>=0?{listed:true,v,mark:String(v),text:v+' ms'}:{listed:true,mark:'缺值',text:'直连，RTT 缺值'};
  }
  const cell=nodes.map((_,i)=>nodes.map((_,j)=>read(i,j)));
  const link=(i,j)=>Number(!!cell[i][j].listed)+Number(!!cell[j][i].listed);
  const count=(i,k)=>nodes.filter((_,j)=>link(i,j)===k).length;
  const pairs=[0,0,0];
  for(let i=0;i<n;i++)for(let j=i+1;j<n;j++)pairs[link(i,j)]++;
  const state=(i,j)=>nodes[i].offline||nodes[j].offline?'节点离线':link(i,j)===2?'双向直连':link(i,j)===1?'单侧上报':
   !rows.has(nodes[i].id)||!rows.has(nodes[j].id)?'缺报，无法确认':'未见直连';
  return {nodes,rows,cell,link,count,pairs,state};
 }
 // Extra endpoints for the local route sample, shared by the two documents.
 const extras=workstations.filter(([name])=>!['Mac mini','ThinkPad','Pixel 9'].includes(name)).slice(0,34).map(([name,kind],i)=>{
  const n=i+18,via=i<16?'direct':i<23?'r1':i<30?'r2':'r3';
  const os={mini:'Linux',home:'Windows',local:'macOS',nas:'Linux',mobile:'Android'}[kind];
  return {id:'p'+n,name,kind,ip:'10.20.0.'+n,via,ms:via==='direct'?4+i:37+i*7%101,loss:0,os};
 });
 return {build,extras};
})();
