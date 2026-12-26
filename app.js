const $=s=>document.querySelector(s),main=$('main'),pages=['Overview','Analysis','Evidence','Reports'],files=['index.html','analysis.html','evidence.html','reports.html'],page=Math.max(0,files.indexOf(location.pathname.split('/').pop().replace(/^(analysis|reports|evidence)$/,'$1.html'))),icon=p=>'<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.55" stroke-linecap="round" stroke-linejoin="round"><path d="'+p+'"/></svg>'
$('nav').innerHTML=pages.map((n,i)=>'<a href="'+files[i]+'" '+(i===page?'class=on aria-current=page':'')+'>'+n+'</a>').join('')
document.title=pages[page]+' · FIRM-TRACE'
let light=localStorage.ftMode==='light',release=sessionStorage.ftRelease||'',rows=D.findings.filter(r=>!release||r.firmware_release===release),samples=D.static.samples.filter(s=>!release||s.release===release),reviews=rows.filter(r=>r.mandatory_review_updated).length
function mode(){
 document.body.classList.toggle('light',light)
 $('#theme').innerHTML=icon(light?'M21 14A9 9 0 0 1 10 3a9 9 0 1 0 11 11Z':'M17 12a5 5 0 1 1-10 0 5 5 0 1 1 10 0 M12 1v2m0 18v2M1 12h2m18 0h2M4 4l1.5 1.5m13 13L20 20M4 20l1.5-1.5m13-13L20 4')
 $('#theme').title='Switch to '+(light?'dark':'light')+' mode'
 let v=$('video');if(v){let t=v.currentTime,go=!v.paused,src=light?'light':'dark';v.poster=src+'.jpg';v.src=src+'.mp4';v.onloadedmetadata=()=>{v.currentTime=t;if(go)v.play()}}
}
$('#theme').onclick=()=>{light=!light;localStorage.ftMode=light?'light':'dark';mode()}
function modal(html){$('article').innerHTML=html;$('dialog').showModal()}
function options(){return '<option value="">Both releases</option>'+D.summary.map(r=>'<option '+(release===r.firmware_release?'selected':'')+'>'+r.firmware_release+'</option>').join('')}
function choose(){modal('<h2>Open recorded assessment</h2><p>Review an existing TP-Link Archer C2 v3 assessment. This workspace uses recorded results and cannot scan new firmware.</p><label>Firmware release <select id=pick>'+options()+'</select></label><div class=row><button class=cta onclick="sessionStorage.ftRelease=document.getElementById(\'pick\').value;location.href=\'analysis.html\'">Open analysis</button></div>')}
const stats=()=>'<div class="panel grid">'+[[samples.length,'Verified releases'],[samples.reduce((n,r)=>n+r.filesystem_entries,0).toLocaleString('en-US'),'Filesystem entries'],[rows.length,'CVE candidate records'],[reviews,'High or critical records']].map(([v,l])=>'<div class=stat><strong>'+v+'</strong>'+l+'</div>').join('')+'</div>'
const chapters=[
['Firmware','Verify integrity','M5 5h14v14H5z M9 9h6v6H9z M9 2v3m6-3v3M9 19v3m6-3v3M2 9h3m-3 6h3m14-6h3m-3 6h3','SHA-256 checks verified the original firmware images before the team inspected their contents.'],
['Inventory','Identify components','M2 7l10-5 10 5-10 5z M2 12l10 5 10-5 M2 17l10 5 10-5','The software inventory records BusyBox 1.35.0 in the earlier release and 1.36.1 in the later one.'],
['CVE matching','Connect the evidence','M18 10A8 8 0 1 1 2 10a8 8 0 1 1 16 0M16 16l6 6','All 14 candidate records matched the reference dataset. A match still needs an applicability check.'],
['Risk review','Prioritise findings','M12 2l9 4v6q0 6-9 10-9-4-9-10V6z M8 12l3 3 5-6','Four high or critical records require review regardless of their model scores.']]
if(!page){
 main.innerHTML='<section class=hero><div class=eyebrow>Round 1 · Recorded assessment</div><h1>Firmware evidence<br><em>in context.</em></h1><p id=caption>Compare two OpenWrt releases and follow each BusyBox candidate from inventory to review.</p><video muted playsinline preload=auto aria-label="Firmware walkthrough"></video><div class=controls><button id=play class=round></button><b id=label>Play walkthrough</b><input type=range min=0 max=24 step=.1 value=0 aria-label="Seek walkthrough"><span id=time>0:00 / 0:24</span></div></section><div class=wrap><div class=grid>'+chapters.map(([a,b,c],i)=>'<button class=chapter onclick="jump('+i+')">'+icon(c)+'<span><b>'+a+'</b><i>'+b+'</i></span></button>').join('')+'</div><div class=title><h2>TP-Link Archer C2 v3</h2><a href="analysis.html">View analysis</a></div>'+stats()+'<p>Recorded assessment · '+(release||'Both releases')+' · EPSS snapshot 22 December 2026</p></div>'
 const v=$('video'),seek=$('input'),play=$('#play');let started=false
 function update(){let t=v.currentTime,i=Math.min(3,Math.floor(t/6));seek.value=t;$('#time').textContent='0:'+String(Math.floor(t)).padStart(2,'0')+' / 0:24';play.innerHTML=v.paused?'▶':'Ⅱ';play.title=v.paused?'Play walkthrough':'Pause walkthrough';if(started){$('#caption').textContent=chapters[i][3];$('#label').textContent=v.ended?'Replay':chapters[i][0]}document.querySelectorAll('.chapter').forEach((e,j)=>{e.classList.toggle('active',started&&i===j);e.style.setProperty('--progress',Math.min(100,Math.max(0,(t-j*6)/6*100))+'%')})}
 window.jump=i=>{started=true;v.currentTime=i*6;v.play();update()}
 play.onclick=()=>{started=true;v.paused?v.play():v.pause()};seek.oninput=()=>{started=true;v.currentTime=Number(seek.value);update()};v.onplay=v.onpause=v.ontimeupdate=v.onended=update;update()
}else{
 main.className='page';main.innerHTML='<div class=eyebrow>TP-Link Archer C2 v3</div><div class=title style="border:0;padding:0"><h1>'+['','Release analysis','Evidence explorer','Assessment report'][page]+'</h1><select aria-label="Firmware release" onchange="sessionStorage.ftRelease=this.value;location.reload()">'+options()+'</select></div>'+stats()
}
mode()
const panel=(title,body)=>'<section class=panel><h3>'+title+'</h3>'+body+'</section>'
if(page===1||page===3){
 main.innerHTML+='<div class=pair>'+samples.map(s=>{let r=D.summary.find(x=>x.firmware_release===s.release);return panel('Release '+s.release,'<p>BusyBox '+r.component_version+' · '+r.candidate_rows+' candidates · '+r.mandatory_review+' high or critical</p><div class=bar><div style="width:'+100*r.mandatory_review/r.candidate_rows+'%"></div></div><p>'+s.archive_regular_files_byte_matching+' of '+s.regular_files+' regular files matched the archive byte for byte.</p><details><summary>Firmware SHA-256</summary>'+s.firmware_sha256+'</details>')}).join('')+'</div>'+(!release?'<p>Four candidate IDs appear in both releases. Two appear only in the earlier scan and four only in the later scan. Counts alone cannot establish which release is safer.</p>':'')+'<div class=title><h2>Static screening</h2><a href=evidence.html>Review evidence</a></div>'+panel('24 checks per release','Each image raised one authentication review flag consistent with its first-boot warning. Verify the configuration after provisioning. Static screening did not confirm a backdoor.')+'<div class=title><h2>Model evaluation</h2></div>'+tabularResults()+panel('Separate text experiment · 2026 holdout · 121,330 records','<p>The text model ranks CVEs against an EPSS-derived label. Its score is not an exploitation probability.</p>'+D.metrics.slice(0,2).map((r,i)=>(i?'CVSS baseline':'Text logistic regression')+' · Average precision '+r.AP.toFixed(4)+'<div class=bar><div style="width:'+r.AP*100+'%"></div></div>').join('')+'<p>ROC AUC 0.8986 · Recall 26.93%. Low recall makes automatic exclusion unreliable.</p><details><summary>Compare all models</summary><div class=scroll><table><tr><th>Task</th><th>Model</th><th>AP</th><th>ROC AUC</th></tr>'+D.metrics.map(r=>'<tr><td>'+r.task+'</td><td>'+r.model+'</td><td>'+r.AP.toFixed(4)+'</td><td>'+r.ROC_AUC.toFixed(4)+'</td></tr>').join('')+'</table></div></details>')
}
let filtered=rows
function csv(){let keys=Object.keys(rows[0]),a=document.createElement('a');a.href=URL.createObjectURL(new Blob([[keys.join(','),...filtered.map(r=>keys.map(k=>JSON.stringify(String(r[k])).replaceAll(String.fromCharCode(92,34),'""')).join(','))].join('\r\n')],{type:'text/csv'}));a.download='FIRM-TRACE.csv';a.click();setTimeout(()=>URL.revokeObjectURL(a.href),1500)}
function detail(i){let r=filtered[i];modal('<h2>'+r.cve_id+'</h2><p>'+r.firmware_release+' · '+r.severity+' · CVSS '+r.CVSS+'</p><h3>Inventory evidence</h3><p>'+r.evidence+'</p><p>EPSS snapshot '+r.dataset_b_epss_score+' · KEV '+r.dataset_b_kev_catalog_status+'</p><p>EPSS model score '+r.epss_proxy_score.toFixed(4)+' · KEV + EPSS model score '+r.kev_nvd_plus_epss_score.toFixed(4)+'</p><h3>'+(r.mandatory_review_updated?'Mandatory review':'Applicability review')+'</h3><p>'+r.applicability+'</p>')}
function render(){filtered=rows.filter(r=>(!$("#tier").value||$("#tier").value===(r.CVSS>=7?"Mandatory":"Standard"))&&(!$('#sev').value||r.severity===$('#sev').value)&&(r.cve_id+' '+r.evidence).toLowerCase().includes($('#query').value.trim().toLowerCase())).sort((a,b)=>b[$('#sort').value]-a[$('#sort').value]);$('#count').textContent=filtered.length+' of '+rows.length+' candidates'
 $('#results').innerHTML=filtered.length?'<table><tr><th>Candidate</th><th>Release</th><th>BusyBox</th><th>Severity</th><th>CVSS</th><th>EPSS</th><th>Review</th></tr>'+filtered.map((r,i)=>'<tr><td><button onclick="detail('+i+')">'+r.cve_id+'</button></td><td>'+r.firmware_release+'</td><td>'+r.component_version+'</td><td>'+r.severity+'</td><td>'+r.CVSS+'</td><td>'+r.dataset_b_epss_score+'</td><td>'+(r.mandatory_review_updated?'Mandatory':'Standard')+'</td></tr>').join('')+'</table>':'No matching candidates. Clear your search or change severity.';$('#csv').disabled=!filtered.length}
if(page===2){
 main.innerHTML+='<p>Select a candidate to inspect its inventory record and ranking scores. CVSS 7.0 and above requires mandatory review. Applicability is pending for every candidate.</p><div class=row><input id=query placeholder="Search CVE or component" aria-label=Search oninput="render()"><select id=tier aria-label="Review tier" onchange="render()"><option value="">All review tiers</option><option>Mandatory</option><option>Standard</option></select><select id=sev aria-label=Severity onchange="render()"><option value="">All severities</option>'+[...new Set(rows.map(r=>r.severity))].map(x=>'<option>'+x+'</option>').join('')+'</select><select id=sort aria-label=Sort onchange="render()"><option value=CVSS>Highest CVSS</option><option value=dataset_b_epss_score>Highest EPSS</option><option value=epss_proxy_score>Highest model score</option></select><button id=csv onclick="csv()">Export CSV</button></div><p id=count role=status></p><div class=scroll id=results></div><div class=title><h2>Static indicators</h2></div>'+D.static_events.filter(r=>!release||release===r.release).map(r=>'<details><summary>'+r.release+' · '+r.category+' · '+r.disposition+'</summary>'+r.indicator+'<p>'+r.evidence+'</p></details>').join('');render()
}
if(page===3){main.insertAdjacentHTML('afterbegin','<div class=row><button class=cta onclick="window.print()">Print / Save PDF</button><button onclick="csv()">Export candidates</button></div>');main.innerHTML+='<h2>Candidate register</h2><p>EPSS snapshot 22 December 2026 · Scanner candidates remain subject to verification.</p>'+rows.map(r=>'<p>'+r.firmware_release+' · '+r.cve_id+' · '+r.severity+' · CVSS '+r.CVSS+'</p>').join('')}


function tabularResults() {
  // Recorded test split from models/metrics/metrics_summary.json
  const scores = [
    ['ROC AUC', '0.8361'], ['Average precision', '0.1916'],
    ['Precision', '19.92%'], ['Recall', '37.06%'],
    ['F1', '0.2592'], ['Accuracy', '92.13%']
  ]
  return panel('Track B · XGBoost · 7,704 test CVEs', `
    <p>Selected by validation average precision. The model uses CVSS, age and weakness
    to identify CVEs in the top EPSS decile.</p>
    <div class="scores">${scores.map(([label, value]) =>
      `<span>${label}<b>${value}</b></span>`).join('')}</div>
    <p>Of 286 positives, the model flagged 106 and missed 180. Keep mandatory reviews
    even when the model score is low.</p>
    <details><summary>Inspect classification counts</summary>
      <div class="scroll"><table>
      <thead><tr><th>Actual group</th><th>Below threshold</th><th>Flagged</th></tr></thead>
      <tbody><tr><td>Other CVEs</td><td>6,992</td><td>426</td></tr>
      <tr><td>Top decile</td><td>180</td><td>106</td></tr></tbody></table></div>
      <p>Threshold 0.727677 · 21 December 2026 snapshot · Separate from the release scores.</p>
    </details>`)
}
