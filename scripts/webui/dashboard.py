"""Dashboard HTML/JS del panel web local (Fase 5 ARTEX).

Pagina unica en vanilla JS: lista de tareas con acciones (run/pause/cancel),
detalle con grafo de exploracion, findings con evidencia, aprobaciones,
assets y trafico. Progreso en vivo via polling cada 3 segundos.
"""

DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="utf-8">
<title>Security Advisor — Panel local</title>
<style>
body{font-family:sans-serif;margin:2rem}
table{border-collapse:collapse;margin-bottom:1rem}
td,th{border:1px solid #ccc;padding:4px 8px;text-align:left}
button{margin:2px}
.status-running{color:#b58900}.status-completed{color:#268bd2}
.status-paused{color:#cb4b16}.status-cancelled{color:#dc322f}
</style>
</head>
<body>
<h1>Security Advisor — Panel local</h1>
<label>Token API <input id="token" type="password"></label>
<button onclick="loadTasks()">Actualizar</button>
<h2>Tareas</h2>
<table id="tasks"><tr><th>ID</th><th>Nombre</th><th>Estado</th><th>Acciones</th></tr></table>
<h2>Métricas</h2>
<table id="metrics"><tr><th>Métrica</th><th>Valor</th></tr></table>
<h2>Detalle de tarea</h2>
<div id="detail"></div>
<h2>Assets</h2>
<table id="assets"><tr><th>Tipo</th><th>Valor</th></tr></table>
<h2>Tráfico</h2>
<table id="traffic"><tr><th>Método</th><th>URL</th><th>Status</th></tr></table>
<script>
let currentTask = null;
function token(){return localStorage.getItem('api_token')||'';}
document.getElementById('token').value = token();
document.getElementById('token').onchange = e => localStorage.setItem('api_token', e.target.value);
async function api(path, options){
  options = options || {};
  const res = await fetch(path, {
    method: options.method || 'GET',
    headers: {'Authorization':'Bearer '+token(), 'Content-Type':'application/json'},
    body: options.body ? JSON.stringify(options.body) : null
  });
  if(res.status===401){alert('Token inválido'); throw new Error('unauthorized');}
  return res.json();
}
async function loadTasks(){
  const tasks = await api('/api/tasks');
  const table = document.getElementById('tasks');
  table.innerHTML = '<tr><th>ID</th><th>Nombre</th><th>Estado</th><th>Acciones</th></tr>';
  for(const t of tasks){
    const row = table.insertRow();
    row.innerHTML = '<td>'+t.id+'</td><td>'+t.name+'</td><td class="status-'+t.status+'">'+t.status+'</td>';
    const actions = row.insertCell();
    actions.innerHTML = '<button onclick="showDetail(\''+t.id+'\')">Ver</button> '+
      '<button onclick="post(\'run\',\''+t.id+'\')">Run</button> '+
      '<button onclick="post(\'pause\',\''+t.id+'\')">Pause</button> '+
      '<button onclick="post(\'cancel\',\''+t.id+'\')">Cancel</button>';
  }
  loadAssets();
  loadMetrics();
}
async function loadMetrics(){
  const m = await api('/api/metrics');
  const table = document.getElementById('metrics');
  table.innerHTML = '<tr><th>Métrica</th><th>Valor</th></tr>';
  const rows = [
    ['Tareas', m.tasks_total + ' ' + JSON.stringify(m.tasks_by_status)],
    ['Findings', m.findings_total + ' ' + JSON.stringify(m.findings_by_severity)],
    ['Cobertura', JSON.stringify(m.coverage)],
    ['Assets', m.assets_total],
    ['Tráfico', m.traffic_total],
    ['Decisiones', m.decisions_total]
  ];
  for(const r of rows){ const row=table.insertRow(); row.innerHTML='<td>'+r[0]+'</td><td>'+r[1]+'</td>'; }
}
async function post(action, taskId, body){
  await api('/api/tasks/'+taskId+'/'+action, {method:'POST', body: body||{}});
  loadTasks();
}
async function showDetail(taskId){
  currentTask = taskId;
  const data = await api('/api/tasks/'+taskId);
  const findings = await api('/api/tasks/'+taskId+'/findings');
  const decisions = await api('/api/decisions?task='+taskId);
  let html = '<h3>'+data.task.name+' — '+data.task.status+'</h3>'+
    '<p>Coverage: '+JSON.stringify(data.coverage.counts)+'</p>';
  html += '<h4>Grafo de exploración</h4><ul>';
  for(const n of data.nodes){ html += '<li>['+n.type+'] '+n.id+' '+JSON.stringify(n.content).slice(0,120)+'</li>'; }
  html += '</ul><h4>Aristas</h4><ul>';
  for(const e of data.edges){ html += '<li>'+e.source_id+' --'+e.type+'--> '+e.target_id+'</li>'; }
  html += '</ul><h4>Findings</h4><ul>';
  for(const f of findings){ html += '<li>['+(f.content.severity||'')+'] '+(f.content.name||'')+' '+(f.external_id||'')+' evidencia:'+f.evidence_ok+'</li>'; }
  html += '</ul><h4>Aprobaciones</h4><ul>';
  for(const d of decisions){ html += '<li>'+d.decision+' por '+d.decided_by+' ('+d.source+') '+(d.reason||'')+'</li>'; }
  html += '</ul><h4>Aprobar intents</h4>';
  for(const n of data.nodes.filter(n=>n.type==='intent')){
    html += '<button onclick="approve(\''+n.id+'\',\'allow\')">Allow '+n.id+'</button> '+
            '<button onclick="approve(\''+n.id+'\',\'deny\')">Deny</button> ';
  }
  document.getElementById('detail').innerHTML = html;
  loadTraffic();
}
async function approve(intentId, decision){
  await post('approve', currentTask, {intent_id: intentId, decision: decision, actor: 'web-user'});
  showDetail(currentTask);
}
async function loadAssets(){
  const assets = await api('/api/assets');
  const table = document.getElementById('assets');
  table.innerHTML = '<tr><th>Tipo</th><th>Valor</th></tr>';
  for(const a of assets){ const row=table.insertRow(); row.innerHTML='<td>'+a.type+'</td><td>'+a.value+'</td>'; }
}
async function loadTraffic(){
  const items = await api('/api/traffic'+(currentTask?'?task='+currentTask:''));
  const table = document.getElementById('traffic');
  table.innerHTML = '<tr><th>Método</th><th>URL</th><th>Status</th></tr>';
  for(const ex of items){ const row=table.insertRow(); row.innerHTML='<td>'+ex.method+'</td><td>'+ex.url+'</td><td>'+ex.status_code+'</td>'; }
}
loadTasks();
setInterval(loadTasks, 3000);
</script>
</body>
</html>
"""
