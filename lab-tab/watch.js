/* ---------- threat watch ---------- */
const TW_DEMO=__TW_DEMO__;
const TW_SCHEMA="ssvc-dr-threat-watch/1",TW_KEY="ssvcdr-tw-url";
const tw={feed:TW_DEMO,filter:"all",sel:null,tried:false};
const twOk=u=>/^https?:\/\//i.test(u||"")||/^[\w.\/-]+$/.test(u||""),TW_SAME="feed/threat-watch.json";
const twD=s=>{const d=new Date(s);return s&&!isNaN(d)?d:null};
const twDate=s=>{const d=twD(s);return d?d.toLocaleDateString("en-GB",{day:"numeric",month:"short",year:"numeric",timeZone:"UTC"}):"–"};
const twTime=s=>{const d=twD(s);return d?twDate(s)+" "+d.toISOString().slice(11,16)+" UTC":"–"};
const TW_EX={none:["None","p-mut"],"public poc":["Public PoC","p-warn"],active:["Active","p-bad"]};
const TW_URG={Immediate:"p-bad","Out-of-cycle":"p-urg",Scheduled:"p-ins",Defer:"p-mut"};
const TW_PT={exploitation:"Exploitation",exposure:"System Exposure",automatable:"Automatable",human_impact:"Human Impact"};
const twCap=s=>String(s||"").replace(/^./,c=>c.toUpperCase());
function twRec(it){try{const rs=au.recs||[];for(let i=rs.length-1;i>=0;i--){const r=rs[i];if(r.ext&&String(r.ext.patch||"").includes(it.cve))return r}}catch(e){}return null}
function twStatus(it){const r=twRec(it);
if(r)return'<span class="pill p-ok">Decision #'+esc(r.seq)+'</span><span class="t">'+esc(r.final)+"</span>";
if(it.state==="zero-day")return'<span class="pill p-bad">Mitigate now</span><span class="t">No patch to assess yet</span>';
if(it.state==="needs-evidence")return'<span class="pill p-warn">Needs staging evidence</span>';
if(it.state==="advisory")return'<span class="pill p-mut">Advisory only</span>';
return'<span class="pill p-mut">Watching</span>'}
function twLink(h){return twOk(h.url)?'<a href="'+esc(h.url)+'" target="_blank" rel="noopener">'+esc(h.ref)+"</a>":esc(h.ref)}
function twPatch(it){const f=(it.patch.hits||[]).filter(h=>h.kind==="fix");
if(f.length)return f.map(twLink).join(", ")+'<span class="t">'+esc(f[0].source)+"</span>";
return"No fix yet"+'<span class="t">Next check '+esc(twTime(it.patch.next_check))+"</span>"}
function twExp(it){const e=TW_EX[it.ssvc.exploitation.value]||[it.ssvc.exploitation.value,"p-mut"];
return'<span class="pill '+e[1]+'">'+esc(e[0])+"</span>"+(it.kev?' <span class="pill p-bad">KEV</span>':"")}
function twShown(){const f=tw.filter;return(tw.feed.items||[]).filter(i=>f==="all"||i.state===f||(f==="watching"&&i.state==="advisory"))}
function renderWatch(){
if(!tw.tried){tw.tried=true;const u=LS.get(TW_KEY);if(u){$("twUrl").value=u;twFetch(u,true)}else if(/^https?:$/.test(location.protocol))fetch(TW_SAME,{cache:"no-store"}).then(r=>r.ok?r.json():null).then(j=>{if(j&&j.schema===TW_SCHEMA){$("twUrl").value=TW_SAME;twLoad(j,"this server")}}).catch(()=>{})}
const f=tw.feed||{};$("twDemo").hidden=!f.demo;
$("twHost").textContent=(f.opencti&&f.opencti.host)||"–";$("twLabel").textContent=(f.opencti&&f.opencti.watch_label)||"–";
$("twGen").textContent="generated "+twTime(f.generated_at);
$("twSrc").innerHTML=(f.sources||[]).map(s=>'<span class="pill '+(s.status==="ok"?"p-ok":"p-bad")+'" title="'+esc(s.detail)+'">'+esc(s.name)+": "+esc(s.status==="ok"?"OK":"error")+"</span>").join("");
const c=f.counts||{};$("twKz").textContent=c.zero_day||0;$("twKn").textContent=c.needs_evidence||0;$("twKw").textContent=c.watching||0;$("twKa").textContent=c.apps||0;
document.querySelectorAll("#twFilt button").forEach(b=>b.setAttribute("aria-pressed",b.dataset.f===tw.filter));
const rows=twShown();
$("twRows").innerHTML=rows.length?rows.map(it=>{const s=it.software||{};
return'<tr data-id="'+esc(it.id)+'"'+(tw.sel===it.id?' class="sel"':"")+"><td><span class=\"cve\">"+esc(it.cve)+"</span>"+(it.synthetic?' <span class="pill p-mut">Synthetic</span>':"")+'<span class="t">'+esc(it.title)+"</span></td>"+
"<td>"+esc(s.name)+" "+esc(s.version)+'<span class="t">'+esc(s.host)+(s.platform?" · "+esc(s.platform):"")+"</span></td>"+
'<td class="num">'+esc(it.cvss==null?"–":Number(it.cvss).toFixed(1))+"</td><td>"+twExp(it)+"</td><td>"+twPatch(it)+"</td>"+
'<td><span class="pill '+(TW_URG[it.ssvc.urgency]||"p-mut")+'">'+esc(it.ssvc.urgency)+'</span><span class="t">CERT/CC row '+esc(it.ssvc.cert_row)+"</span></td><td>"+twStatus(it)+
'</td><td><button type="button" data-tw="'+esc(it.id)+'">Details</button></td></tr>'}).join(""):'<tr><td colspan="8" class="mut">Nothing in this view.</td></tr>';
$("twApps").innerHTML=(f.software||[]).map(a=>"<tr><td>"+esc(a.name)+'<span class="t" style="display:block;font-size:12px;color:var(--mut)">'+esc(a.vendor)+"</span></td><td>"+esc(a.version)+"</td><td>"+esc(a.host||"–")+"</td><td>"+esc(a.platform||"–")+'</td><td class="num">'+(a.open?'<span class="pill p-warn">'+esc(a.open)+"</span>":"0")+" / "+esc(a.total)+"</td><td>"+esc(twTime(a.last_check))+"</td><td>"+esc(twTime(a.next_check))+"</td></tr>").join("")||'<tr><td colspan="7" class="mut">No applications carry the watch label yet.</td></tr>';
twDetail()}
function twDetail(){const it=(tw.feed.items||[]).find(i=>i.id===tw.sel),p=$("twDet");if(!it){p.hidden=true;return}p.hidden=false;
const s=it.software||{};$("twDetH").textContent=it.cve+" · "+s.name+" "+s.version;
$("twDetSub").textContent=[s.host,s.platform,it.cvss!=null?"CVSS "+it.cvss:"",it.epss!=null?"EPSS "+(it.epss*100).toFixed(2)+"%":"",it.kev?"KEV due "+it.kev.dueDate:""].filter(Boolean).join(" · ");
$("twIn").innerHTML=Object.keys(TW_PT).map(k=>{const v=it.ssvc[k],why=Array.isArray(v.why)?v.why.join("; "):v.why;
return"<tr><td>"+esc(TW_PT[k])+"</td><td><b>"+esc(twCap(v.value))+"</b>"+(v.confirm?' <span class="pill p-warn">Confirm</span>':"")+'</td><td class="mut">'+esc(why)+"</td></tr>"}).join("")+
'<tr><td>Urgency</td><td><b>'+esc(it.ssvc.urgency)+'</b></td><td class="mut">CERT/CC Deployer table, row '+esc(it.ssvc.cert_row)+"</td></tr>";
const hits=it.patch.hits||[];
$("twHits").innerHTML=hits.length?hits.map(h=>'<div class="twhit"><span class="pill '+(h.kind==="fix"?"p-ok":"p-mut")+'">'+(h.kind==="fix"?"Fix":"Advisory")+"</span> "+twLink(h)+" · "+esc(h.source)+(h.detail?'<span class="t" style="display:block;color:var(--mut)">'+esc(h.detail)+"</span>":"")+(h.published?'<span class="t" style="display:block;color:var(--mut)">Released '+esc(twDate(h.published))+"</span>":"")+"</div>").join(""):'<p class="mut small" style="margin:0">No source lists a fix for this asset yet.</p>';
$("twChk").textContent="Last checked "+twTime(it.patch.last_check)+". Next check "+twTime(it.patch.next_check)+".";
$("twTl").innerHTML=(it.timeline||[]).map(t=>"<li><time>"+esc(twDate(t.ts))+"</time><span>"+esc(t.what)+"</span></li>").join("");
$("twPost").innerHTML=(it.post_deploy||[]).map(x=>"<li>"+esc(x)+"</li>").join("");
$("twOpen").disabled=it.state==="zero-day";
$("twOpen").textContent=it.state==="zero-day"?"No patch to open yet":"Open in Lab with these inputs"}
function twOpenLab(){const it=(tw.feed.items||[]).find(i=>i.id===tw.sel);if(!it)return;const c=it.lab_case;
cur=Object.assign({},cur,{ex:c.ex,sx:c.sx,au:c.au,hi:c.hi,S:c.S,F:c.F,D:c.D,ai:c.ai,int:c.int,reg:c.reg,miss:c.miss});delete cur.readerHash;preset="";
toInputs();markPresets();renderLab();try{$("auPatch").value=c.patch;$("auSys").value=c.system}catch(e){}
location.hash="#lab";$("caseNote").textContent="From Threat watch: "+it.cve+" on "+c.system+". Missing critical evidence holds the update until you enter the staging results for S, F and D, then clear that box."}
function twLoad(obj,src){if(!obj||obj.schema!==TW_SCHEMA||!Array.isArray(obj.items))throw new Error("This is not a threat-watch feed ("+TW_SCHEMA+").");
tw.feed=obj;tw.sel=null;renderWatch();$("twMsg").className="msg okm";$("twMsg").textContent="Loaded "+obj.items.length+" items from "+src+"."}
async function twFetch(u,quiet){const m=$("twMsg");if(!twOk(u)){m.className="msg err";m.textContent="Enter an http(s) address or a path on this server.";return}
try{const r=await fetch(u,{cache:"no-store"});if(!r.ok)throw new Error("HTTP "+r.status);twLoad(await r.json(),u);LS.set(TW_KEY,u)}
catch(e){m.className="msg err";m.textContent=(quiet?"Saved feed address not reachable, showing the demo. ":"")+"Could not load the feed: "+e.message}}
$("twFileBtn").addEventListener("click",()=>$("twFile").click());
$("twFile").addEventListener("change",e=>{const f=e.target.files[0];if(!f)return;const rd=new FileReader();
rd.onload=()=>{try{twLoad(JSON.parse(rd.result),f.name)}catch(err){$("twMsg").className="msg err";$("twMsg").textContent=err.message}};rd.readAsText(f);e.target.value=""});
$("twUrlBtn").addEventListener("click",()=>twFetch($("twUrl").value.trim()));
$("twFilt").addEventListener("click",e=>{const b=e.target.closest("button[data-f]");if(b){tw.filter=b.dataset.f;renderWatch()}});
$("twRows").addEventListener("click",e=>{const b=e.target.closest("button[data-tw]");if(b){tw.sel=tw.sel===b.dataset.tw?null:b.dataset.tw;renderWatch();if(tw.sel)$("twDet").scrollIntoView({behavior:"smooth",block:"nearest"})}});
$("twOpen").addEventListener("click",twOpenLab);
