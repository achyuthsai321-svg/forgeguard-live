const el = id => document.getElementById(id);
const esc = x => String(x??"").replace(/[&<>"']/g,c=>"&#"+c.charCodeAt(0)+";");
const tag = s => '<span class="tag '+esc(s)+'">'+esc(s).toUpperCase()+'</span>';
let socket,csrf="",selected,rows=[],role="",count=0,closing=false;
async function api(path,options={}) {
  if(options.method) options.headers={"Content-Type":"application/json","X-CSRF-Token":csrf};
  const r=await fetch("/api/v1/"+path,options);
  if(r.status===401) location.href="/login";
  if(!r.ok) throw Error("Request failed ("+r.status+")");
  return r.json();
}
function render(){
  const row=rows.find(r=>r.id===selected)||rows[0];
  selected=row?.id;
  el("incidents").innerHTML=rows.map(r=>'<button class="item '+(r.id===selected?'active':'')+'">'+tag(r.severity)+'<strong>'+esc(r.title)+'</strong><span class="hits">'+r.event_count+' hit'+(r.event_count===1?'':'s')+' · '+esc(r.status)+'</span></button>').join('')||'<div class="empty">No incidents recorded.</div>';
  document.querySelectorAll(".item").forEach((b,i)=>b.onclick=()=>{selected=rows[i].id;render()});
  el("detail").hidden=!row;
  if(!row)return;
  el("detail").innerHTML='<small>'+esc(row.rule_id)+'</small><p>'+esc(row.description)+'</p><div class="meta">Last observed '+new Date(row.last_event_at).toISOString().slice(11,19)+' UTC · Endpoint '+esc(row.agent_id.slice(0,8))+'</div>';
  if(["admin","analyst"].includes(role))for(const status of ["investigating","resolved","false_positive"]){
    if(status===row.status)continue;
    const b=document.createElement("button");
    b.textContent={investigating:"Investigate",resolved:"Resolve",false_positive:"Flag false positive"}[status];
    b.onclick=async()=>{try{await api("incidents/"+row.id,{method:"PATCH",body:JSON.stringify({status})});await refresh()}catch(e){el("notice").textContent=e.message}};
    el("detail").append(b);
  }
}
async function refresh(){
  try{
    const [me,agents,incidents]=await Promise.all(["auth/me","agents","incidents"].map(p=>api(p)));
    csrf=me.csrf;role=me.role;rows=incidents;
    el("role").textContent=me.email+" · "+role;
    el("agents").textContent=agents.length;
    el("healthy").textContent=agents.filter(a=>a.status==="healthy").length;
    el("incidents-count").textContent=rows.length;
    el("clock").textContent="Updated "+new Date().toISOString().slice(11,19)+" UTC";
    el("notice").textContent="";render();
  }catch(e){el("notice").textContent=e.message}
}
function connect(){
  socket=new WebSocket((location.protocol==="https:"?"wss://":"ws://")+location.host+"/ws/events");
  socket.onopen=()=>{el("socket").textContent="Live";el("socket").className="live";socket.send("ready");refresh()};
  socket.onmessage=e=>{
    const d=JSON.parse(e.data);
    if(d.kind==="event")el("events-count").textContent=++count;
    el("feed").insertAdjacentHTML("afterbegin",'<div class="event">'+tag(d.severity||"info")+'<div>'+esc(d.title||d.message||d.event_type)+'<div class="meta">'+esc(d.hostname)+' · '+esc(d.kind)+'</div></div><time>'+new Date().toISOString().slice(11,19)+'</time></div>');
    while(el("feed").children.length>500)el("feed").lastElementChild.remove();
    if(d.kind==="detection")refresh();
  };
  socket.onclose=e=>{el("socket").textContent="Disconnected";el("socket").className="";if(e.code===4401)location.href="/login";else if(!closing)setTimeout(connect,2000)};
}
el("logout").onclick=async()=>{await api("auth/logout",{method:"POST"});closing=true;socket.close();location.href="/login"};
connect();setInterval(refresh,10000);
setInterval(()=>{if(socket?.readyState===WebSocket.OPEN)socket.send("ready")},15000);
