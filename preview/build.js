// UI preview with sample data (not shipped with the app).
const fs = require('fs'), path = require('path'), http = require('http');
const ui = path.join(__dirname, '..', 'app', 'src', 'ui');
const mock = `
const handlers = {};
const apps = [['OBS Studio','obs64','direct'],['Twitch Studio','twitch','direct'],['Discord','Discord','v1'],['Google Chrome','chrome','v1'],['Spotify','Spotify','v1'],['Steam','steam','o1'],['Valorant','valorant','o1'],['Updater','upd','block']]
 .map(([name,f,route],i)=>({id:'a'+i,name,path:'C:\\\\\\\\Apps\\\\\\\\'+f+'.exe',icon:'',match:'name',route,enabled:true}));
const st = { profiles:[{id:'v1',name:'آلمان Reality',type:'vless',color:'#ff6b4a',server:'x',transport:'',security:'reality'},{id:'o1',name:'office-vpn',type:'openvpn',color:'#4c9dff',transport:'udp',security:'',needsAuth:true},{id:'v2',name:'هلند WS',type:'vmess',color:'#f2c230',transport:'ws',security:'tls',subId:'s'}],
 subs:[{id:'s',name:'اشتراک من',count:1,updated:Date.now()-4e6,usage:{used:22e9,total:5e10,expire:1803000000}}],apps,lanes:['v1','o1'],defaultRoute:'direct',settings:{fakeIp:true,directDns:'auto',remoteDns:'https://1.1.1.1/dns-query',hideFromCapture:true,closeToTray:true},status:'on',since:Date.now()-754000,isAdmin:true,pending:true,update:{phase:'available',current:'1.0.0',version:'1.1.0'},logs:['INFO sing-box started']};
if (location.search==='?empty') Object.assign(st,{profiles:[],subs:[],apps:[],lanes:[],status:'off',isAdmin:false,pending:false});
window.gozar={call:async(n,...a)=>{ if(n==='get')return st; if(n==='listApps')return apps.map(x=>({...x,path:x.path+'2.exe',running:true})); if(n==='setApp')Object.assign(apps.find(x=>x.id===a[0]),a[1]); if(n==='setDefault')st.defaultRoute=a[0]; handlers.state?.(st);},on:(e,f)=>handlers[e]=f};
if(st.status==='on')setInterval(()=>handlers.live?.({up:810000,down:5400000,conns:apps.map((x,i)=>({id:i,path:x.path,host:'host'+i+'.example.com',port:443,tag:x.route.length>2?x.route:'p-'+x.route,upRate:i*30000,downRate:i*410000,up:1e6*i,down:3e7*i}))}),1000);
`;
http.createServer((q, r) => {
  const f = q.url.split('?')[0];
  if (f === '/mock.js') { r.setHeader('content-type', 'text/javascript'); return r.end(mock.replace(/\\\\\\\\/g, '\\\\')); }
  const p = path.join(ui, f === '/' ? 'index.html' : path.basename(f));
  if (!fs.existsSync(p)) { r.statusCode = 404; return r.end(); }
  let b = fs.readFileSync(p);
  if (f === '/') b = b.toString().replace('<script src="app.js">', '<script src="mock.js"></script><script src="app.js">');
  r.setHeader('content-type', { '.html': 'text/html', '.css': 'text/css', '.js': 'text/javascript', '.png': 'image/png', '.woff2': 'font/woff2' }[path.extname(p)] || 'text/plain');
  r.end(b);
}).listen(4817, '127.0.0.1');
