// Offline SVG artwork shared by the layout study and the full mesh page.
// The desktop view uses native buttons, positioned from the same coordinates.
// Keep the preview's routes identical in the device table, diagnostics and map.
// These are fixture IDs, independent of the editable virtual IP addresses.
function sampleRelayNumber(layout,id){
 // Zero indicates a P2P endpoint, not a relay node.
 if(layout==='all-direct')return 0;
 if(layout==='relay-one')return ['p4','p7','p8','p9'].includes(id)?0:1;
 if(layout==='direct'||layout==='direct-one'){
  if(['p10','p11'].includes(id))return 1;
  if(['p12','p13'].includes(id))return layout==='direct-one'?1:2;
  return 0;
 }
 if(layout==='triple'&&['p2','p3','p16','p17'].includes(id))return 3;
 if(layout==='dual'||layout==='triple')return Number(id.slice(1))<10?1:2;
 return 1;
}

// Assign angles once per population. Reuse by identity, never by name, IP,
// measured latency, array index or the currently selected route.
function orbitSlots(snapshot){
 const rank=p=>p.via==='direct'?0:p.via===null?Infinity:Number(p.via.slice(1));
 const order=[...snapshot].sort((a,b)=>rank(a)-rank(b)||a.id.localeCompare(b.id,'en',{numeric:true}));
 const step=2*Math.PI/Math.max(1,order.length);
 const start=Math.PI/2-step*order.filter(p=>p.via==='direct').length/2;
 return new Map(order.map((p,j)=>[p.id,start+step*(j+.5)]));
}

// Derive the layout from the visible topology, independently of the sample
// picker. Only a network with *all* next hops known and relayed moves the Mac
// to the perimeter. Unknown next hops have no inferred relay.
function orbitPlan(peers,width,slots=orbitSlots(peers)){
 const n=peers.length;
 const direct=peers.filter(p=>p.via==='direct');
 const relays=[...new Set(peers.map(p=>p.via).filter(v=>v&&v!=='direct'))].sort();
 const outer=relays.length>0&&peers.every(p=>relays.includes(p.via));
 const cx=width/2,cy=outer?384:390,rx=cx-(n===3?226:202),ry=outer?259:265;
 const angles=new Map(slots);
 if(outer){
  // Reserve six o'clock for the Mac. The exterior frame is identical for
  // one, two and three relays, even when their memberships change.
  const rows=[-.983,-.88,-.59,-.30,.035,.36,.65,.94];
  const sorted=[...peers].sort((a,b)=>a.id.localeCompare(b.id,'en',{numeric:true}));
  sorted.forEach((p,i)=>{
   const j=Math.min(i,n-1-i);
   const a=n===16?Math.asin(rows[j]):-Math.PI/2+(j+.5)*Math.PI/(n/2+.5);
   angles.set(p.id,i<n/2?a:Math.PI-a);
  });
 }
 const meanX=group=>group.reduce((sum,p)=>sum+Math.cos(angles.get(p.id)),0)/Math.max(1,group.length);
 const mixed=relays.length>0&&!outer;
 const flank=mixed&&relays.length===1&&Math.abs(meanX(direct))>.7?Math.sign(meanX(direct)):0;
 const local=[cx+rx*.37*flank,cy+(outer?ry:flank?47:mixed?60:0)];
 const hubs=new Map();
 // Match relay positions to the side occupied by their endpoints.
 const sideOf=id=>meanX(peers.filter(p=>p.via===id));
 const sorted=[...relays].sort((a,b)=>sideOf(a)-sideOf(b));
 sorted.forEach((id,i)=>{
  let dx=0,dy=0;
  if(sorted.length===1){
   if(mixed){dx=-.17*flank;dy=flank?-94:-124}
  }else if(sorted.length===2){
   dx=(i?1:-1)*(outer ? .46:.31);dy=outer?0:-115;
  }else{
   dx=(i-1)*(outer ? .46:.53);dy=i===1?(outer?-102:-124):(outer?43:-10);
  }
  hubs.set(id,[cx+rx*dx,cy+dy]);
 });
 return {cx,cy,rx,ry,local,hubs,angles,outer,mixed,flank};
}


function topologyArtwork(peers,selected,options={}){
 const byId=id=>peers.find(p=>p.id===id);
 const members=via=>peers.filter(p=>p.via===via);
 const viaName=via=>via===null?'下一跳未知':via==='direct'?'P2P 直连':options.relayNames[via];
 const targets=[];
const light=options.light===true;
const atlasPalette=['#47ecc7','#76baff','#ffc470'];
function atlasDefs(){
 const grad=(id,col,dir='x2="0" y2="1"')=>`<linearGradient id="at-${id}" ${dir}>${col.map((v,i)=>`<stop offset="${i/(col.length-1)}" stop-color="${v}"/>`).join('')}</linearGradient>`;
 const radial=(id,c,opacity)=>`<radialGradient id="at-${id}"><stop stop-color="${c}" stop-opacity="${opacity}"/><stop offset="1" stop-color="${c}" stop-opacity="0"/></radialGradient>`;
 return `<defs>
 ${light?grad('porcelain',['#ffffff','#e5eff4'],'x2=".25" y2="1"')+
   grad('bevel',['#c0d4df','#f5f9fb','#9ab2c5'],'x2="1" y2=".08"')+
   radial('cast','#264a61',.32)+radial('daylight','#daf4ee',.62):''}
 ${grad('metal',['#ebf5fb','#91aec4','#4d6d8c'],'x2="1" y2=".5"')}
 ${grad('edge',['#61819b','#293f59','#658198'],'x2=".9" y2=".5"')}
 ${grad('glass',['#183b53','#102b40','#0e5362'],'x2=".75" y2="1"')}
 ${grad('deck',['#274e61','#152b3d'])}
 ${grad('disk',['#b3c8d6','#4a6881','#7d99ac','#496379'],'x2="1" y2="0"')}
 ${grad('tower',light?['#ffd895','#dd871b','#91511e']:['#ffe19c','#ed9c3a','#7a4a2b'])}
 ${radial('fog','#156567',.38)}${radial('blue','#204b71',.45)}${radial('shadow','#020910',.95)}
 ${atlasPalette.map((c,i)=>radial('light'+i,c,.35)).join('')}
 <pattern id="at-grid" x="0" y="0" width="88" height="44" patternUnits="userSpaceOnUse">
 <path d="M0 22 44 0 88 22 44 44Z" fill="none" stroke="${light?'#7392a4':'#77c2d9'}" stroke-opacity=".095"  stroke-width=".8"/>
 <g fill="${light?'#7392a4':'#89d4ed'}" opacity=".24" ><circle cx="44" cy="0" r="1.4"/><circle cx="44" cy="44" r="1.4"/><circle cx="0" cy="22" r="1.4"/><circle cx="88" cy="22" r="1.4"/></g></pattern>
 <filter id="at-soft" x="-80%" y="-100%" width="260%" height="300%" color-interpolation-filters="sRGB"><feGaussianBlur stdDeviation="3"/></filter>
 </defs>`
}
function atlasBase(variant,selected){
 const c=atlasPalette[variant];
 const tile='M-57 -4 -8 -29Q0 -33 8 -29L57 -4Q64 0 57 4L8 29Q0 33 -8 29L-57 4Q-64 0 -57 -4Z';
 if(light){
  const accent=['#0c9581','#7494b0','#c77d23'][variant];
  return `<ellipse cy="12" rx="86" ry="39" fill="url(#at-cast)"/>
  ${selected?`<path d="${tile}" transform="scale(1.22)" fill="${accent}" fill-opacity=".08" stroke="${accent}" stroke-opacity=".45"/>`:''}
  <path d="${tile}" transform="translate(0 8)" fill="url(#at-bevel)" stroke="#8eaab9" stroke-width=".8"/>
  <path d="${tile}" transform="translate(0 5)" fill="${accent}" stroke="${accent}" opacity="${selected?1:.7}"/>
  <path d="${tile}" transform="translate(0 3)" fill="url(#at-bevel)" stroke="#e0edf4" stroke-width=".8"/>
  <path d="${tile}" fill="url(#at-porcelain)" stroke="${selected?accent:'#aec2cd'}" stroke-width="${selected?1.6:1}"/>
  <path d="${tile}" transform="scale(.91)" fill="${accent}" fill-opacity="${selected ? .12 : .04}" stroke="#fff" stroke-width="1.6"/>
  <ellipse cy="3" rx="46" ry="18" fill="url(#at-cast)"/>`;
 }
 return `<ellipse cy="12"  rx="98" ry="49" fill="url(#at-shadow)"/>
 <ellipse rx="108" ry="62" fill="url(#at-light${variant})" opacity="${selected?1:.62}"/>
 <path d="${tile}" fill="none" transform="scale(1.23)" stroke="${c}" opacity="${selected?.8:.3}" stroke-width="1"/>
 ${selected?`<path d="${tile}" fill="none" transform="scale(1.4)" stroke="${c}" stroke-opacity=".4" stroke-dasharray="3 4"/>`:''}
 <path d="${tile}" transform="translate(0 9)" stroke="#295468" fill="#071c2d"/>
 <path d="${tile}" transform="translate(0 6)" stroke="${c}" fill="#153e50" opacity=".92"/>
 <path d="${tile}" transform="translate(0 3)" stroke="#25495a" stroke-width="2" fill="#0a1928"/>
 <path d="${tile}" fill="url(#at-deck)" stroke="${c}" stroke-opacity=".85"/>
 <path d="${tile}" transform="scale(.9)" fill="none" stroke="${c}" stroke-opacity=".24"/>
 <ellipse cy="-2" rx="41" ry="17" fill="url(#at-shadow)"/>`
}
function atlasComputer(laptop){
 const keys=Array.from({length:4},(_,i)=>`<path d="M-22 ${i*3.6}h46" stroke="#1c3549" stroke-width="2.6" stroke-dasharray="3.8 .8"/>`).join('');
 return `<g transform="translate(0 -7)">
 ${laptop?`<path d="m-41 -2 23-12 59 17v3L18 19-41 1Z" fill="url(#at-edge)"/>
 <path d="m-41 -2 24-14L41 3 18 16Z" fill="url(#at-metal)" stroke="#d8f3ff" stroke-width=".7"/>
 <g transform="matrix(1 .31 -.84 .5 3 -8)">${keys}<rect x="-6" y="14" width="13" height="6" rx="1" fill="#6385a0" stroke="#d2deea" stroke-width=".5"/></g>`:`<path d="M-20 1 0-8 22-1 3 9Z" fill="url(#at-metal)"/><path d="M-6-13 6-10 7 3-6 0Z" fill="url(#at-edge)"/>`}
 <g transform="translate(${laptop?'-18 -16':'-33 -23'}) skewY(17)">
 <rect x="-2" y="-44" width="64" height="45" rx="3.5" fill="url(#at-metal)"/>
 <rect y="-43" width="64" height="45" rx="3.5" fill="#071524" stroke="#7796ac" stroke-width="1"/>
 <rect x="3" y="-40" width="58" height="37" rx="2" fill="url(#at-glass)"/>
 <path d="M3-5Q18-36 31-21T61-32M3-10Q18-31 31-17T61-29" fill="none" stroke="#48eccf" stroke-opacity=".4"/>
 <path d="M4-34 38-40 5-10Z" fill="#ace2f8" opacity=".1"/>
 <path d="M23-29h12M30-15h12" stroke="#e8feff" stroke-width="3.7"/>
 <path d="m25-15 15-14" stroke="#48eccb" stroke-width="3.5"/>
 <g stroke="#48eccb" stroke-width="2" fill="#102935"><circle cx="25" cy="-15" r="3"/><circle cx="40" cy="-29" r="3"/></g>
 </g></g>`
}

function atlasHardware(kind){
 if(kind==='local'||kind==='home')return atlasComputer(kind==='local');
 if(kind==='nas')return [0,1,2].map(i=>`<g transform="translate(0 ${-i*15-4})">
 <path d="M-37-12 0 2 36-13V-1L0 14-37 0Z" fill="url(#at-edge)" stroke="#142638"/>
 <path d="M0 2 36-13V-1L0 14Z" fill="#1a3046"/>
 <path d="M-37-12 -2-27 36-13 0 2Z" fill="url(#at-metal)" stroke="#b2cddd" stroke-width=".6"/>
 <g transform="translate(5 3) skewY(-23)"><rect width="26" height="6" rx="1" fill="#0b1b2b"/><circle cx="4" cy="3" r="1.4" fill="#45ffca"/><path d="M9 3h13" stroke="#739cb4" stroke-width="2" stroke-dasharray="1 2"/></g></g>`).join('');
 if(kind==='mini')return `<path d="M-38-15H38V-3Q38 1 32 3L6 14Q0 16-6 14L-33 3Q-38 1-38-3Z" fill="url(#at-disk)"/>
 <path d="M-34-18-6-30Q0-33 6-30L34-18Q42-15 34-12L6 0Q0 3-6 0L-34-12Q-42-15-34-18" fill="url(#at-metal)" stroke="#d3e7f5"/>
 <path d="m-7-16 7-3 8 3-8 3Z" fill="#55758f"/><circle cx="28" cy="-3" r="1.4" fill="#85ffda"/>`;
 if(kind==='unknown')return `<circle cy="-29" r="24" stroke="#fdbf65" stroke-dasharray="4 5" fill="#242d35"/><text y="-20" text-anchor="middle" fill="#ffd393" font-size="26">?</text>`;
 return `<ellipse cy="-5" rx="23" ry="10" fill="#7e5b38" stroke="#fac879"/>
 <ellipse cy="-8" rx="23" ry="10" fill="#24333e" stroke="#ffd791"/><ellipse cy="-8" rx="15" ry="6" fill="#faac47"/>
 <path d="M-12 -9 0-49 12-9 0-22Z" fill="url(#at-tower)" stroke="${light?'#ac620b':'#f8d395'}" />
 <circle cy="-50" r="23" fill="url(#at-light2)"/><circle cy="-50" r="5" fill="${light?'#d3831d':'#ffe49b'}" />
 <path d="M-11-61Q-22-50-11-39 M11-61Q22-50 11-39 M-18-68Q-36-50-18-32 M18-68Q36-50 18-32" stroke="${light?'#b4690f':'#ffbc62'}" stroke-width="2.5"  stroke-linecap="round" fill="none"/>`
}

const W=1160,H=600;
const font='PingFang SC, Helvetica Neue, Arial, sans-serif';
const inks=['#097e72','#4656c0','#c85031','#1678ac','#927146'];
const labels=['直连','Relay 01','Relay 02','Relay 03','下一跳未知'];
const vias=['direct','r1','r2','r3',null];
const group=p=>vias.indexOf(p.via);
const root='MacBook Pro';
const px=v=>+v.toFixed(2);
const tx=(x,y,s,c='#1a3142',z=15,b=500,a='middle',attrs='')=>`<text x="${x}" y="${y}" font-size="${z}" fill="${c}" text-anchor="${a}" font-weight="${b}" ${attrs}>${s}</text>`;
const dot=(x,y,r,c,st='none',sw=1)=>`<circle cx="${x}" cy="${y}" r="${r}" fill="${c}" stroke="${st}" stroke-width="${sw}"/>`;
const rect=(x,y,w,h,r,c,st='none',sw=1)=>`<rect x="${x}" y="${y}" width="${w}" height="${h}" rx="${r}" fill="${c}" stroke="${st}" stroke-width="${sw}"/>`;
const path=(d,c,sw=1,dash='',f='none',o=1)=>`<path d="${d}" fill="${f}" stroke="${c}" stroke-width="${sw}" stroke-linecap="round" stroke-linejoin="round" opacity="${o}" ${dash?'stroke-dasharray="'+dash+'"':''}/>`;
const g=(x,y,s=1)=>`<g transform="translate(${x} ${y}) scale(${s})">`;
function svg(body,bg){return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${W} ${H}" width="${W}" height="${H}" font-family="${font}" role="group" aria-label="从本机到对端的连接路径">${rect(0,0,W,H,0,bg)}${body}</svg>`}
const type=id=>({p2:'pc',p3:'nas',p4:'mini',p5:'pc',p6:'mobile',p7:'pc',p8:'nas',p9:'laptop',p10:'nas',p11:'nas',p12:'nas',p13:'laptop',p14:'mobile',p15:'mini',p16:'mobile',p17:'laptop'}[id]||'laptop');
const symbols={
 pc:'M2 4h20v13H2z M12 17v3m-5 1h10',
 laptop:'M4 5h16v12H4z M1 20h22',
 nas:'M3 3h18v7H3z M3 14h18v7H3z M7 6.5h1m-1 11h1',
 mini:'M2 8l4-4h12l4 4v10H2z M2 9h20m-6 5h2',
 mobile:'M6 2h12v20H6z M11 19h2',
 relay:'M2 14h20v7H2z M5 14V9m14 5V9m-3 8.5h1M9 9q3-3 6 0M6 6q6-6 12 0',
 unknown:'M8 8c0-6 9-6 9 0 0 4-5 4-5 7m0 4v1'
};
const icon=(kind,x,y,c,scale=1)=>g(x-12*scale,y-12*scale,scale)+path(symbols[kind],c,1.7)+'</g>';
const value=p=>p.pending?p.issue:p.issue==='地址冲突'?p.issue:p.via===null?'下一跳未知':p.issue?p.ms+' ms · 丢包':p.ms+' ms'+(p.exit?' · 出口':'');
const selectedPeer=()=>byId(selected);
const chosen=i=>selected&&((selectedPeer()&&group(selectedPeer())===i)||selected==='grp'+i);
const onPath=p=>!selected||p.id===selected||selected==='grp'+group(p);
const fade=p=>options.matches&&!options.matches.includes(p) ? (light ? .32 : .22) : onPath(p) ? 1 : options.matches ? .86 : (light ? .52 : .37);
const opacity=i=>!selected||chosen(i) ? 1 : (light ? .5 : .32);
function node(id,body,x,y,w,h,label,c='#148477'){
 if(options.native){
  targets.push({id:id.startsWith('grp')?vias[+id.slice(3)]:id,x,y,width:w,height:h});
  return body;
 }
 return `<g data-key="${id}" tabindex="0" role="button" aria-pressed="${id===selected}" aria-label="${label}"><title>${label}</title>${body}<rect class="hit" x="${x}" y="${y}" width="${w}" height="${h}" rx="10" fill="transparent" stroke="none" style="--focus:${c}"/></g>`
}
const caption=p=>p.name+'，'+p.ip+'，'+viaName(p.via)+'，'+p.ms+' 毫秒';
const pick=(p,body,x,y,w,h,c)=>`<g opacity="${fade(p)}">`+node(p.id,body,x,y,w,h,caption(p),c)+'</g>';
const activeGroups=()=>vias.map((via,i)=>({i,items:members(via)})).filter(q=>q.items.length);
function isoDevice(k){
 if(k==='mobile')return '<g transform="skewY(15)">'+rect(-15,-58,30,61,4,'#b8d4eb')+rect(-13,-56,26,57,3,'#092034')+rect(-11,-52,22,47,2,'url(#at-glass)')+path('M-7 -16L5 -35M-4 -16L8 -35','#5fe6ce',2)+'</g>';
 return atlasHardware(k==='pc'?'home':k==='laptop'?'local':k)
}
function islands(){
 const all=activeGroups(),n=all.length,dense=n>3;
 const step=(dense?570:424)/n, sy=H/2,source=134;
 const bg=atlasDefs()+rect(0,0,W,H,0,'url(#at-grid)')+
  '<ellipse cx="142" cy="300" rx="460" ry="400" fill="url(#at-fog)"/><ellipse cx="870" cy="300" rx="580" ry="460" fill="url(#at-blue)" opacity=".62"/>';
 let links='',stations='';
 const dim='#a9c7d8',white='#f6fbff';
 const hardware=(x,y,size,k,v,lit=false)=>g(x,y,size)+atlasBase(v,lit)+isoDevice(k)+'</g>';
 for(const [pos,{i,items}] of all.entries()){
  const mid=sy+(pos-(n-1)/2)*step;
  const c=i===0?'#4ee1c5':i===4?'#c8c2b9':'#ffc371',t=i===0?0:2;
  const x0=464, band=674, dx=band/items.length;
  const y=mid+(dense?-9:0),start=source+62,lead=x0-62;
  const relay=i>0&&i<4;
  const hubX=345;
  const d=`M${start} ${sy} C${start+74} ${sy} ${start+46} ${y} ${hubX} ${y} H${lead}`;
  links+=path(d,c,chosen(i)?3:1.9,i===4?'3 8':relay?'8 6':'','none',opacity(i));
  const plate=`M${x0-60} ${y}l68 -${dense?43:64}H${W-90}l64 ${dense?43:64} -70 ${dense?62:96}H${x0+10}Z`;
  links+=path(plate,c,1,i===4?'5 6':'','#103044',opacity(i)*.45);
  let mark='';
  if(relay||i===4){
   mark=hardware(hubX,y,dense?.68:.94,i===4?'unknown':'hop',t,selected==='grp'+i);
  }else{
   mark=rect(hubX-38,y-14,76,28,14,'#0c3439','#338877')+tx(hubX,y+5,'P2P',c,15,650);
  }
  mark+=tx(hubX,y+(dense?41:55),i===4?'中继未知':labels[i],white,15,600);
  stations+=`<g opacity="${opacity(i)}">`+node('grp'+i,mark,hubX-55,y-(dense?52:74),110,dense?101:138,labels[i]+'，'+items.length+' 台',c)+'</g>';
  for(const [j,p] of items.entries()){
   const x=x0+dx*(j+.5)-6, k=type(p.id),z=dense?.64:items.length>3?.92:1.24;
   const titleY=y+(dense?34:items.length>3?47:63),color=p.issue?(i===4?'#ffc371':'#ff968b'):c;
   let content=hardware(x,y,z,k,t,selected===p.id)+tx(x,titleY,p.name,white,dense?14.5:17,630)+tx(x,titleY+18,value(p),color,13);
   stations+=pick(p,content,x-Math.min(77,dx/2-2),y-(dense?54:97),Math.min(154,dx-4),dense?112:186,c);
  }
 }
 const local=hardware(source,sy,1.39,'local',0)+tx(source,sy+79,root,white,20,620)+tx(source,sy+103,'本机 · 10.20.0.1',dim,14);
 return svg(bg+links+stations+local,'#0a1f2d')
}


function orbit(){
 const cx=580,cy=300,rx=395,ry=230,groups=activeGroups(),n=peers.length;
 const point=(a,f=1)=>[px(cx+rx*Math.cos(a)*f),px(cy+ry*Math.sin(a)*f)];
 const arc=(a,b,f)=>`M${point(a,f)} A${rx*f} ${ry*f} 0 ${+(b-a>Math.PI)} 1 ${point(b,f)}`;
 const navy='#1b2852',gray='#596483',base='#f8f9ff';
 let circle='',links='',icons='',start=-Math.PI/2;
 for(const f of [.47,.77])circle+=path(arc(0,Math.PI,f)+arc(Math.PI,2*Math.PI,f),'#d6dceb',1,f===1?'':'2 5');
 for(let k=0;k<112;k++)circle+=path(`M${point(k*Math.PI/56,.80)} L${point(k*Math.PI/56,k%7?.812:.826)}`,'#c5cee2',1);
 for(const {i,items} of groups){
  const c=inks[i],step=Math.PI*2/n,end=start+items.length*step,a=(start+end)/2;
  const [hx,hy]=point(a,.51),relay=i>0&&i<4;
  circle+=path(arc(start+.045,end-.045,.852),c,4,i===4?'2 6':'','none',opacity(i));
  if(relay){
   links+=path(`M${cx} ${cy} L${hx} ${hy}`,c,chosen(i)?3.3:2.35,'','none',opacity(i));
   const hub=rect(hx-55,hy-18,110,36,18,selected==='grp'+i?c:'white',c,1.5)+icon('relay',hx-33,hy,selected==='grp'+i?'white':c,.8)+tx(hx+12,hy+5,labels[i],selected==='grp'+i?'white':c,15,620);
   icons+=`<g opacity="${opacity(i)}">`+node('grp'+i,hub,hx-56,hy-19,112,38,labels[i]+'，'+items.length+' 台',c)+'</g>';
  }
  for(const [j,p] of items.entries()){
   const angle=start+step*(j+.5),[x,y]=point(angle),right=Math.cos(angle)>=0;
   const edge=right?1:-1,align=right?'start':'end';
   const co=p.issue&&i!==4?'#c13d47':c;
   const d=relay?`M${hx} ${hy} Q${point(angle,.69)} ${x} ${y}`:`M${cx} ${cy} L${x} ${y}`;
   links+=path(d,co,selected===p.id?3.1:1.75,i===4?'4 6':'','none',onPath(p)?.88:.13);
   const r=n>8?19:25,lx=x+(r+11)*edge;
   let mark=dot(x,y,r+5,base)+dot(x,y,r,selected===p.id?co:'#fff',co,1.65)+icon(type(p.id),x,y,selected===p.id?'#fff':co,r/24);
   mark+=tx(lx,y-1,p.name,navy,16,650,align)+tx(lx,y+18,value(p),p.issue?co:gray,13.5,500,align);
   icons+=pick(p,mark,right?x-r-5:x-r-97,y-r-3,2*r+102,2*r+6,co);
  }
  start=end
 }
 const local=dot(cx,cy,69,'#e6eafb')+dot(cx,cy,63,navy,'white',3)+icon('laptop',cx,cy-19,'#a9f6e1',1.25)+tx(cx,cy+12,root,'#fff',14.5,630)+tx(cx,cy+32,'本机','#c7d2ee',12);
 return svg(circle+links+icons+local,base)
}
function transitMap(){
 const paper='#fcf8f0',ink='#22262d',muted='#736e68',colors=['#007968','#3e58ad','#cf4728','#83649f','#8a8173'];
 const groups=activeGroups(),count=groups.length,step=520/count,y0=300,x0=125;
 let rail='',stops='',names='';
 for(const [row,{i,items}] of groups.entries()){
  const c=colors[i],y=y0+(row-(count-1)/2)*step+14;
  const x1=323,dx=740/items.length,terminal=410+(items.length-.5)*dx;
  const delta=y-y0,sign=Math.sign(delta),elbow=Math.min(32,Math.abs(delta)/2);
  const branch=185+Math.max(0,2-Math.abs(row-(count-1)/2))*32;
  const d=`M${x0} ${y0} H${branch-elbow} q${elbow} 0 ${elbow} ${sign*elbow} V${y-sign*elbow} q0 ${sign*elbow} ${elbow} ${sign*elbow} H${terminal-18}`;
  rail+=path(d,c,chosen(i)?8:6,i===4?'2 10':'','none',opacity(i));
  const badge=rect(x1-58,y-17,116,34,5,i===4?paper:c,c,1.5)+tx(x1,y+5,i===0?'P2P 直连':labels[i],i===4?c:'white',15,680);
  stops+=`<g opacity="${opacity(i)}">`+node('grp'+i,badge,x1-60,y-20,120,40,labels[i]+'，'+items.length+' 台',c)+'</g>';
  for(const [j,p] of items.entries()){
   const x=410+(j+.5)*dx,sy=y-26,hit=selected===p.id;
   const co=p.issue&&i!==4?'#bd3528':c;
   rail+=path(`M${x-22} ${y}q22 0 22 -22v-4`,c,hit?7:5,i===4?'3 7':'','none',onPath(p)?1:.18);
   let body=dot(x,sy,10,paper,co,4)+(hit||p.issue?dot(x,sy,5,co):'');
   body+=tx(x,sy-19,p.name,ink,17,650)+tx(x,y+26,value(p),p.issue?co:muted,14,550);
   if(narrowStops())body+=tx(x,y+49,p.ip,muted,13);
   names+=pick(p,body,x-83,y-66,166,narrowStops()?125:99,c);
  }
 }
 function narrowStops(){return count<4}
 const local=rect(43,254,128,92,14,ink)+icon('laptop',107,278,paper,1.1)+tx(107,310,root,paper,15,620)+tx(107,330,'本机','#d6d1c6',13);
 const head=tx(35,34,'家庭网络',ink,18,680,'start')+tx(133,33,'/   连接线路',muted,14,550,'start')+
  tx(1125,33,'端点表示并行设备，线路仅表示共同路径',muted,13,500,'end');
 return svg(head+rail+stops+names+local,paper)
}



function reliefOrbit(){
 const height=768,width=options.width||1280,typeScale=options.typeScale||1;
 const plan=orbitPlan(peers,width,options.slots);
 const {cx,cy,rx,ry,local:[localX,localY],hubs:hubsById,angles,outer}=plan;
 const groups=activeGroups(),n=peers.length;
 const scale=outer ? .72 : n>8 ? .78 : n>3 ? .98 : 1.13;
 const pt=a=>[px(cx+rx*Math.cos(a)),px(cy+ry*Math.sin(a))];
 const palette=light?{
  direct:'#008574',relay:'#ba721e',guide:'#638998',text:'#142e3f',secondary:'#4e6879',
  directText:'#006e5d',relayText:'#91500e',issue:'#ba3038',hub:'#fff5e3',legend:'#465f70'
 }:{
  direct:'#50e5c6',relay:'#ffc472',guide:'#91c7eb',text:'#f2f9ff',secondary:'#abc4d5',
  directText:'#50e5c6',relayText:'#ffc472',issue:'#ff8b83',hub:'#102634',legend:'#c3d8e4'
 };
 const {direct:mint,relay:amber,guide:ice,text,secondary:gray,issue:alert}=palette;
 const surface=light
  ? rect(0,0,width,height,0,'#f7fafc')+`<ellipse cx="${cx}" cy="${cy}" rx="${rx}" ry="350" fill="url(#at-daylight)"/>`
  : rect(0,0,width,height,0,'#091d2a')+
    `<ellipse cx="780" cy="350" rx="790" ry="520" fill="url(#at-blue)"/><ellipse cx="510" cy="325" rx="510" ry="435" fill="url(#at-fog)"/>`;
 const body=atlasDefs()+surface+`<g opacity="${light ? .54 : .61}">${rect(0,0,width,height,0,'url(#at-grid)')}</g>`;
 const hardware=(x,y,z,k,t,lit)=>g(x,y,z)+atlasBase(t,lit)+isoDevice(k)+'</g>';
 let edges='',hubs='',devices='';
 function connect(d,color,pattern,lit,dim){
  return path(d,color,lit?8:4,pattern,'none',dim ? .01 : lit ? .13 : .058)+
   path(d,color,lit?3:1.95,pattern,'none',dim ? .13 : lit ? 1 : .85);
 }
 function linkToPeer(p,x,y,relay,count){
  const [sx,sy]=relay?hubsById.get(p.via):plan.local;
  const rise=sy-y,dx=x-sx,side=Math.sign(dx);
  const end=`${x} ${y}`;
  // Leave the antenna and its waves clear.
  if(relay&&rise>90&&Math.abs(dx)<rise*.83){
   const trim=Math.min(73/rise,34/Math.abs(dx));
   return `M${px(sx+dx*trim)} ${px(sy-rise*trim)} L${end}`;
  }
  if(relay&&plan.flank&&y>cy+ry*.7){
   // Use the space below the label and route around the local caption.
   const u=(x-cx)/rx;
   return `M${sx+u*115} ${sy+61} C${sx+u*146} ${cy+106} ${sx+u*145} ${cy+157} ${end}`;
  }
  if(relay&&count>8&&rise< -90&&!outer){
   const low=y>cy+ry*.4;
   return low?`M${sx+side*32} ${sy+16} Q${sx+side*151} ${sy+50} ${end}`:
    `M${sx+side*42} ${sy+5} L${end}`;
  }
  if(!relay&&rise< -90){
   if(Math.abs(dx)<170)return `M${sx+side*41} ${sy+19} C${sx+side*116} ${sy+52} ${sx+side*108} ${sy+105} ${end}`;
   return `M${sx+side*60} ${sy+12} L${end}`;
  }
  return `M${sx} ${sy} L${end}`;
 }
 for(const {i,items} of groups){
  const relay=i>0&&i<4,unknown=i===4;
  const color=unknown?gray:relay?amber:mint;
  const lit=!!chosen(i);
  if(relay){
   const [hx,hy]=hubsById.get(vias[i]);
   if(!items.some(p=>p.pending))edges+=connect(`M${localX} ${localY} L${hx} ${hy}`,amber,'7 6',true,selected&&!lit);
   const size=outer?(hubsById.size===1?1.15:1.05):1,titleY=hy+size*39+13;
   const hub=hardware(hx,hy,size,'hop',2,true)+
    rect(hx-82,titleY-19,164,28,14,palette.hub)+tx(hx,titleY+1,labels[i]+' · '+(items.some(p=>p.pending)?'离线':items.length+' 台'),palette.relayText,16.5*typeScale,630);
   hubs+=`<g opacity="${opacity(i)}">`+node('grp'+i,hub,hx-84,hy-75*size,168,114*size+23,labels[i]+'，'+items.length+' 台对端',amber)+'</g>';
  }
  for(const p of items){
   const angle=angles.get(p.id),[x,y]=pt(angle);
   const picked=selected===p.id,edgeActive=!!selected&&onPath(p);
   const warning=p.issue&&!unknown,ink=warning?alert:color;
   const captionInk=warning?alert:unknown?gray:relay?palette.relayText:palette.directText;
   const bottom=Math.sin(angle)>.86,vertical=Math.abs(Math.cos(angle))<.28;
   const d=linkToPeer(p,x,y,relay,items.length);
   if(!p.pending)edges+=connect(d,ink,unknown?'2 8':relay?'7 6':'',edgeActive,!onPath(p)||options.matches&&!options.matches.includes(p));

   const top=y<cy,side=x>cx?1:-1;
   const align=vertical?'middle':side===1?'start':'end';
   const lx=vertical?x:x+side*(scale*65+(options.native?19:9));
   const upperShoulder=top&&Math.abs(Math.cos(angle))<.7;
   let titleY=y-(upperShoulder?(outer?26:21):8);
   if(vertical)titleY=top?y-89:y+scale*41+22;
   else if(outer&&bottom)titleY=y+9;
   const face=hardware(x,y,scale,type(p.id),relay||unknown?1:0,picked);
   const extra=value(p);
   const mark=face+tx(lx,titleY,p.name,text,18*typeScale,620,align)+tx(lx,titleY+22,extra,captionInk,15*typeScale,520,align);
   const half=scale*64,bh=scale*75;
   const left=vertical?x-71:side===1?x-half:lx-117;
   const up=vertical&&top?titleY-20:y-(n===16?46:bh);
   const down=vertical&&!top?titleY+29:outer&&bottom?titleY+29:y+(n===16?24:scale*40);
   devices+=pick(p,mark,left,up,vertical?142:half*2+(options.native?136:126),down-up,ink);
  }
 }
 let x=34;
 const key=(label,c,dash,w)=>{
  const item=path(`M${x} 36h31`,c,2,dash)+tx(x+42,41,label,palette.legend,15,500,'start');
  x+=w;return item;
 };
 const legend=g(0,0,typeScale)+
  (members('direct').length?key('直连',mint,'',99):'')+
  (hubsById.size?key('经中继',amber,'6 5',115):'')+
  (members(null).length?key('下一跳未知',gray,'2 6',148):'')+
  (outer?key('异常路径',alert,'6 5',125):'')+'</g>';
 if(options.native)targets.push({id:'local',x:localX-95,y:localY-102,width:190,height:223});
 const local=hardware(localX,localY,1.18,'local',0,true)+
  tx(localX,localY+(outer?71:79),root,palette.directText,(outer?20:19)*typeScale,650)+
  tx(localX,localY+(outer?95:103),'本机 · 10.20.0.1',gray,15*typeScale,550);
 return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${width} ${height}" width="${width}" height="${height}" font-family="${font}" role="group" class="relief" aria-label="立体环形拓扑">${body}${edges}${hubs}${devices}${local}${legend}</svg>`;
}



 return {layouts:[islands,orbit,transitMap,reliefOrbit],targets,atlasDefs,
  miniature:isoDevice,
  device:(kind,focused,base=kind==='hop'?2:focused?0:1)=>atlasBase(base,focused)+isoDevice(kind)};
}
