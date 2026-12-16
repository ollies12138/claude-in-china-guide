// Windows subscription enhancement. Keep the generated copy private.
function main(config) {
  const settings = /* LOCAL */ null;
  const input = Array.isArray(config.proxies) ? config.proxies : [];
  const nodes = [], paths = [], listeners = [];
  // Use exact local labels. Omit this optional list when no relays are on hold.
  const suspended = settings && settings.suspendedRelays;
  const ready = settings && settings.host && settings.port &&
    /^[a-f0-9]{64}$/.test(settings.key) && settings.nic &&
    (suspended === undefined || (Array.isArray(suspended) && suspended.every(x => typeof x === "string"))) &&
    Array.isArray(settings.relays) && settings.relays.length <= 8;
  if (ready) {
    config["interface-name"] = settings.nic;
    for (const label of settings.relays) {
      if (suspended && suspended.includes(label)) continue;
      const matches = input.filter(p => p && p.name === label);
      if (matches.length !== 1) continue;
      const source = matches[0];
      if (!source.server || !source.port || !["trojan","ss","vmess","vless","http","socks5"].includes(source.type)
          || (source["skip-cert-verify"] && source.type !== "trojan") || source["dialer-proxy"] || source.detour
          || source["interface-name"] || source["routing-mark"]) continue;
      const i = paths.length;
      const hop = "Hop-" + (i+1);
      const route = "Path-" + (i+1);
      const relay = Object.assign({}, source, {name:hop, udp:false});
      if (relay.type === "trojan") relay["skip-cert-verify"] = false;
      nodes.push(relay);
      const out = {name:route, type:"http", server:settings.host, port:settings.port,
        tls:settings.tls, "skip-cert-verify":false, udp:false, "dialer-proxy":hop};
      if (settings.user) { out.username=settings.user; out.password=settings.password; }
      nodes.push(out);
      listeners.push({name:"private-"+i, type:"http", listen:"127.0.0.1",
        port:18741+i, users:[{username:"gate",password:settings.key}], proxy:route});
      paths.push(route);
    }
  }
  config.mode="rule";
  config.ipv6=false;
  config["allow-lan"]=false;
  config["find-process-mode"]="strict";
  config["proxy-groups"]=[];
  config.proxies=nodes;
  config.listeners=listeners;
  // Remove old alternate outbound paths and rule sources.
  for (const key of ["proxy-providers","rule-providers","sub-rules","tunnels","hosts","script"])
    delete config[key];
  if (paths.length) {
    // The local worker probes one complete route at a time. No group health timer.
    config["proxy-groups"].push({name:"Home-Pick",type:"select",proxies:["REJECT"].concat(paths),
      "disable-udp":true});
    nodes.push({name:"Home",type:"http",server:"127.0.0.1",port:18740,
      username:"gate",password:settings.key,udp:false});
  } else {
    config["proxy-groups"].push({name:"Home",type:"select",proxies:["REJECT"],"disable-udp":true});
  }
  config["proxy-groups"].push({name:"GLOBAL",type:"select",proxies:["Home"],hidden:true,"disable-udp":true});
  const protectedDomains=["claude.ai","claude.com","anthropic.com","anthropic.ai","anthropic.auth0.com",
    "claudeusercontent.com","claudeassets.com","claudecontent.com","claudemcpcontent.com",
    "claude.site","claudeplugins.com","clau.de","claude.design","www.cloudflare.com"];
  config.rules=["NETWORK,UDP,REJECT","PROCESS-NAME,claude.exe,Home","PROCESS-NAME,claude-code.exe,Home",
    "PROCESS-NAME,claude_desktop.exe,Home"].concat(protectedDomains.map(d=>"DOMAIN-SUFFIX,"+d+",Home"))
    .concat(["GEOSITE,private,DIRECT","DOMAIN-SUFFIX,cn,DIRECT","GEOSITE,cn,DIRECT",
      "GEOIP,private,DIRECT,no-resolve","GEOIP,CN,DIRECT","MATCH,Home"]);
  const local=["https://223.5.5.5/dns-query","https://120.53.53.53/dns-query"];
  const remote=["https://1.1.1.1/dns-query#Home","https://1.0.0.1/dns-query#Home"];
  const policy={"+.cn":local,"geosite:cn":local,"geosite:private":local};
  for (const d of protectedDomains) policy["+."+d]=remote;
  // Use one tested bootstrap resolver for relay hosts, separate from overseas DoH.
  config.dns={enable:true,ipv6:false,"enhanced-mode":"fake-ip","fake-ip-range":"198.18.0.1/16",
    "default-nameserver":local,"proxy-server-nameserver":[local[0]],nameserver:remote,
    "nameserver-policy":policy,fallback:[]};
  config.sniffer={enable:true,"force-dns-mapping":true,"parse-pure-ip":true,"override-destination":true,
    sniff:{HTTP:{ports:[80,"8080-8880"]},TLS:{ports:[443,8443]}}};
  // Only CA metadata on port 80 goes to the local, probe-scoped fetcher.
  nodes.push({name:"CertFetch",type:"http",server:"127.0.0.1",port:18749,udp:false});
  const caRules=["c.pki.goog","i.pki.goog","crl.pki.goog"].map(host=>
    "AND,((DOMAIN,"+host+"),(DST-PORT,80),(NETWORK,TCP)),CertFetch");
  config.rules.splice(4,0,"PROCESS-NAME,cowork-svc.exe,Home",...caRules);
  config["allow-lan"]=false;
  for (const unsafe of ["tunnels","rule-providers","hosts","script","sub-rules"]) delete config[unsafe];
  return config;
}
