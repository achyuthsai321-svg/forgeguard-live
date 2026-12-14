const esc=value=>String(value).replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;", "'":"&#39;"}[c]));
let count=0, socket, csrf="";
async function api(path,options={}) {
     if(options.method && options.method!=="GET") options.headers={...options.headers,"X-CSRF-Token":csrf};
     const response=await fetch(path,options);
     if(response.status===401){location.href="/login";throw new Error("auth")}
     if(!response.ok)throw new Error(await response.text());
     return response.json();
}
async function refresh(){
     const [me,agents,incidents]=await Promise.all([api("/api/v1/auth/me"),api("/api/v1/agents"),api("/api/v1/incidents")]);
     csrf=me.csrf;
     role.textContent=`${me.email} (${me.role})`;
     document.querySelector("#agents").textContent=agents.length;
     healthy.textContent=agents.filter(a=>a.status==="healthy").length;
     document.querySelector("#incidents-count").textContent=incidents.length;
     document.querySelector("#incidents").innerHTML=incidents.slice(0,50).map(i=>`<tr><td class="${esc(i.severity)}">${esc(i.severity)}
</td><td>${esc(i.title)}</td><td>${i.event_count}</td><td>${esc(i.status)}</td></tr>`).join("");
}
function connect(){
     socket=new WebSocket(`${location.protocol==="https:"?"wss":"ws"}://${location.host}/ws/events`);
     socket.onopen=()=>
{document.querySelector("#socket").textContent="Live";document.querySelector("#socket").className="live";socket.send("ready")};
     socket.onmessage=e=>{const d=JSON.parse(e.data);count++;document.querySelector("#events-count").textContent=count;feed.insertAdjacentHTML("afterbegin",`<div class="event"><span
class="${esc(d.severity||"info")}">${esc((d.severity||"info").toUpperCase())}</span> ${esc(d.hostname||"")}
${esc(d.title||d.message||d.event_type||"")}</div>`);while(feed.children.length>500)feed.lastElementChild.remove();if(d.kind==="detection")refresh()};
     socket.onclose=e=>
{document.querySelector("#socket").textContent=e.code===4401?"Unauthorised":"Reconnecting";if(e.code===4401)location.href="/login";else setTimeout(connect,2000)};
}
document.querySelector("#logout").onclick=async()=>{await api("/api/v1/auth/logout",{method:"POST"});location.href="/login"};
refresh();connect();setInterval(refresh,30000);
setInterval(()=>{if(socket?.readyState===WebSocket.OPEN)socket.send("ready")},15000);
