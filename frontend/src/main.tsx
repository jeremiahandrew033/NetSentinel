import React, {useEffect, useState} from 'react';
import {createRoot} from 'react-dom/client';
import './style.css';

type Port = {port:number;service:string;review:string|null};
type Host = {address:string;name:string;ports:Port[]};
type Report = {id:string;created:string;mode:'demo'|'local';hosts:Host[];summary:{hosts:number;ports:number;services:number;review:number}};
async function request<T>(url:string, options?:RequestInit):Promise<T>{
  const response=await fetch(url,options);
  const data=await response.json();
  if(!response.ok) throw new Error(typeof data.detail==='string'?data.detail:'Request failed');
  return data as T;
}

function App(){
 const [history,setHistory]=useState<Report[]>([]);
 const [report,setReport]=useState<Report|null>(null);
 const [mode,setMode]=useState<'demo'|'local'>('demo');
 const [authorized,setAuthorized]=useState(false);
 const [busy,setBusy]=useState(false);
 const [error,setError]=useState('');
 const [online,setOnline]=useState(false);
 useEffect(()=>{let active=true; request<Report[]>('/api/scans').then(items=>{if(active){setHistory(items);setReport(items[0]??null);setOnline(true)}}).catch(()=>{if(active)setError('Backend unavailable. Start FastAPI on port 8000.')});return()=>{active=false}},[]);
 async function scan(){
   setBusy(true);setError('');
   try{const result=await request<Report>('/api/scans',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({mode,authorized})});
     setReport(result);setHistory(old=>[result,...old].slice(0,25));setOnline(true);
   }catch(e){setError(e instanceof Error?e.message:'Scan failed')}finally{setBusy(false)}
 }
 const stats=[['Discovered hosts',report?.summary.hosts],['Open ports',report?.summary.ports],['Service labels',report?.summary.services],['Review indicators',report?.summary.review]] as const;
 return <main>
  <header><div><span className="eyebrow">SECURITY / LOCAL LAB</span><h1>◈ NetSentinel</h1><p>Network service inventory & security review</p></div><span className={'status '+(online?'online':'')}>{online?'● API connected':'○ API unavailable'}</span></header>
  <section className="panel controls"><div><h2>New scan</h2><p>Demo data or your own loopback interface only.</p></div><div className="controlrow"><label>Mode<select value={mode} disabled={busy} onChange={e=>{setMode(e.target.value as 'demo'|'local');setAuthorized(false)}}><option value="demo">Simulated demo</option><option value="local">Local machine (127.0.0.1)</option></select></label><button disabled={busy||(mode==='local'&&!authorized)} onClick={scan}>{busy?'Scanning…':'Run scan'}</button></div>{mode==='local'&&<label className="check"><input type="checkbox" checked={authorized} disabled={busy} onChange={e=>setAuthorized(e.target.checked)}/>I am authorized to inspect this local machine.</label>}{error&&<p className="error" role="alert">{error}</p>}</section>
  <div className="stats">{stats.map(([name,value])=><article className="panel" key={name}><p>{name}</p><strong>{value??'—'}</strong></article>)}</div>
  <div className="columns">
   <section className="panel"><div className="sectionhead"><div><h2>Discovered hosts</h2><p>{report?report.mode==='demo'?'Simulated records — not a real scan':'Loopback service inventory':'Run a scan to populate results.'}</p></div>{report&&<a className="download" href={'/api/scans/'+report.id+'/report'}>Export JSON</a>}</div>
   {report?.hosts.map(host=><article className="host" key={host.address}><div className="hosthead"><span className="node">▣</span><div><b>{host.name}</b><p>{host.address}</p></div></div><div className="tablewrap"><table><thead><tr><th>Port</th><th>Service</th><th>Review</th></tr></thead><tbody>{host.ports.map(port=><tr key={port.port}><td>{port.port}/tcp</td><td>{port.service}</td><td className={port.review?'warning':'muted'}>{port.review??'No rule triggered'}</td></tr>)}</tbody></table></div>{host.ports.length===0&&<p>No selected ports open.</p>}</article>)}
   {report&&report.hosts.length===0&&<p>No host returned.</p>}
   </section>
   <aside className="panel"><h2>Scan history</h2><p>Last 25 reports</p>{history.map(item=><button className={'history '+(item.id===report?.id?'selected':'')} key={item.id} onClick={()=>setReport(item)}><b>{item.mode==='demo'?'Demo scan':'Local scan'}</b><span>{new Date(item.created).toLocaleString()}</span><small>{item.summary.ports} open ports</small></button>)}{!history.length&&<p>No scans yet.</p>}</aside>
  </div>
  <footer>Review indicators are heuristic, not verified vulnerabilities. Local educational prototype · v0.1</footer>
 </main>
}
createRoot(document.getElementById('root')!).render(<React.StrictMode><App/></React.StrictMode>);
