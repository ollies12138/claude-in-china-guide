// Offline only. Never consume a real subscription, key or user configuration.
const fs=require('node:fs'), path=require('node:path'), vm=require('node:vm');
const assert=require('node:assert/strict');
const read=f=>fs.readFileSync(path.resolve(__dirname,'..',f),'utf8');
const code=read('windows/profile.js');
const marker='/* LOCAL */ null';
assert.equal(code.split(marker).length,2);
const labels=Array.from({length:8},(_,i)=>'Test '+i);
const settings={nic:'Test',host:'fixed.invalid',port:443,tls:true,key:'a'.repeat(64),
  relays:labels,user:'example',password:'example'};
const node=name=>({name,type:'http',server:'hop.invalid',port:443,tls:true,udp:true});
function render(proxies,local=settings) {
  const input={proxies,'proxy-groups':[{name:'Old',proxies:['DIRECT']}],rules:['MATCH,DIRECT'],
    'proxy-providers':{old:{}},listeners:[{name:'old'}]};
  const source=local?code.replace(marker,()=>JSON.stringify(local)):code;
  return JSON.parse(vm.runInNewContext(source+'\nJSON.stringify(main(input))',{input},{timeout:2000}));
}
for(let mask=0;mask<256;mask++){
  const present=labels.filter((_,i)=>mask & (1<<i));
  const cfg=render(['Other',...present].reverse().map(node));
  const [pick,global]=cfg['proxy-groups'];
  assert.equal(cfg['allow-lan'],false);
  assert.equal(cfg.rules[4],'PROCESS-NAME,cowork-svc.exe,Home');
  assert.deepEqual(cfg.rules.slice(5,8),['c.pki.goog','i.pki.goog','crl.pki.goog'].map(h=>
    'AND,((DOMAIN,'+h+'),(DST-PORT,80),(NETWORK,TCP)),CertFetch'));
  assert.deepEqual(cfg.proxies.at(-1),{name:'CertFetch',type:'http',server:'127.0.0.1',port:18749,udp:false});
  assert.equal(cfg.mode,'rule');
  assert.equal(cfg.ipv6,false);
  assert.equal(cfg.dns.ipv6,false);
  assert.equal(cfg.dns['default-nameserver'].length,2);
  assert.deepEqual(cfg.dns['proxy-server-nameserver'],[cfg.dns['default-nameserver'][0]]);
  assert.deepEqual(cfg.dns['nameserver-policy']['+.cn'],cfg.dns['default-nameserver']);
  assert.deepEqual(global.proxies,['Home']);
  assert.equal(cfg['proxy-providers'],undefined);
  assert.equal(cfg.rules[0],'NETWORK,UDP,REJECT');
  assert.equal(cfg.rules.at(-1),'MATCH,Home');
  assert(cfg.rules.indexOf('DOMAIN-SUFFIX,claude.ai,Home')>0);
  assert(cfg.rules.indexOf('DOMAIN-SUFFIX,claude.ai,Home')<cfg.rules.indexOf('GEOIP,CN,DIRECT'));
  assert(cfg.dns.nameserver.every(s=>s.endsWith('#Home')));
  assert.deepEqual(cfg.dns.fallback,[]);
  assert.equal(pick.proxies[0],'REJECT');
  assert.equal(cfg.listeners.length,present.length);
  assert.equal(cfg.proxies.length,1+present.length*2+(mask?1:0));
  assert(cfg.proxies.every(p=>p.udp===false));
  if(!mask){assert.equal(pick.name,'Home');assert.deepEqual(pick.proxies,['REJECT']);continue;}
  assert.equal(pick.name,'Home-Pick');
  assert.equal(pick.type,'select');
  for(const opt of ['url','interval','lazy','tolerance','expected-status']) assert(!(opt in pick));
  assert.equal(pick.proxies.length,present.length+1);
  assert.equal(cfg.proxies.at(-2).server,'127.0.0.1');
  assert.equal(cfg.proxies.at(-2).port,18740);
  cfg.listeners.forEach((l,i)=>{
    assert.equal(l.proxy,'Path-'+(i+1));
    assert.equal(l.proxy,pick.proxies[i+1]);
    assert.equal(l.listen,'127.0.0.1');
    assert.equal(l.port,18741+i);
    assert.equal(l.users[0].password,settings.key);
    const exit=cfg.proxies.find(p=>p.name===l.proxy);
    assert.equal(exit.server,settings.host);
    assert.equal(exit.tls,true);
    assert.equal(exit['dialer-proxy'],'Hop-'+(i+1));
  });
}
for(const cfg of [render(labels.map(node),null),render(labels.map(node),{...settings,key:''}),
  render([node(labels[0]),node(labels[0])]), render([{...node(labels[1]),'skip-cert-verify':true}]),
  render([{...node(labels[0]),'dialer-proxy':'DIRECT'}]),render([{...node(labels[0]),type:'direct'}])]){
  assert.deepEqual(cfg['proxy-groups'][0].proxies,['REJECT']);
  assert.equal(cfg.listeners.length,0);
}
const strictNodes=labels.map((name,i)=>({...node(name),type:'trojan',sni:`strict-${i}.invalid`,'skip-cert-verify':true}));
const strict=render(strictNodes.slice().reverse(),{...settings,suspendedRelays:[labels[1],labels[4]]});
assert.equal(strict.listeners.length,6);
for(const p of strict.proxies.filter(x=>x.type==='trojan')){
  assert.equal(p['skip-cert-verify'],false);
}
assert.deepEqual(strict.proxies.filter(x=>x.type==='trojan').map(p=>p.sni),
  [0,2,3,5,6,7].map(i=>`strict-${i}.invalid`));
for(const held of [labels,'bad value',[null]]){
  const cfg=render(strictNodes,{...settings,suspendedRelays:held});
  assert.deepEqual(cfg['proxy-groups'][0].proxies,['REJECT']);
  assert.equal(cfg.listeners.length,0);
}
const ios=read('examples/iphone.conf').split(/\r?\n/).filter(l=>l&&!l.startsWith('#'));
assert.equal(ios.at(-1),'FINAL,HOME');
assert(ios.includes('udp-policy-not-supported-behaviour = REJECT'));
assert(ios.indexOf('DOMAIN-SUFFIX,claude.ai,HOME')>0);
assert(ios.indexOf('DOMAIN-SUFFIX,claude.ai,HOME')<ios.indexOf('GEOIP,CN,DIRECT'));
assert(!ios.some(l=>l.startsWith('FINAL,DIRECT')));
if(process.argv[2]==='--fixture') process.stdout.write(JSON.stringify(render(labels.map(node))));
else console.log('PASS: 256 relay subsets, strict Trojan, held relays, deny cases, iPhone text checks. No network requests.');

// A paused TUN must never require a machine-wide recovery step.
const scopeRoot=path.resolve(__dirname,'..');
const scopeRead=name=>fs.readFileSync(path.join(scopeRoot,name),'utf8');
assert.equal(fs.existsSync(path.join(scopeRoot,'RouteTask.ps1')),false);
assert.doesNotMatch(scopeRead('windows/HomeCheck.cs'),/schtasks|TASK_ACTIVATION|LOCAL_ACTIVATION|ResidentialRouteProtection/i);
assert.doesNotMatch(scopeRead('TunFence.cs'),/MachineRules|LockKey|FWP_MATCH_NOT_EQUAL|mode=="Arm"/);
assert.match(scopeRead('TunFence.cs'),/ProgramId\(desktop\),ProgramId\(worker\)/);
assert.doesNotMatch(scopeRead('Protection.ps1'),/Write-Mode|Invoke-FenceBinary|Set-NetFirewallProfile/);
console.log('PASS no machine lock or activation task, application filters retained');
