'use strict';
const $=s=>document.querySelector(s),uid=()=>crypto.randomUUID(),enc=new TextEncoder(),dec=new TextDecoder();
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const nz=s=>[...String(s||'').normalize('NFC')].map(c=>c.normalize('NFD').replace(/[\u0300-\u036f]/g,'')).join('').toLowerCase();
const today=()=>{const d=new Date();return d.getFullYear()+'-'+String(d.getMonth()+1).padStart(2,'0')+'-'+String(d.getDate()).padStart(2,'0')};
const days=d=>Math.round((new Date(d+'T12:00:00')-new Date(today()+'T12:00:00'))/864e5);
const fr=d=>d?new Date(d+'T12:00:00').toLocaleDateString('fr-FR'):'';
const addM=(d,m)=>{const [y,mo,da]=d.split('-').map(Number);const t=new Date(Date.UTC(y,mo-1+m,1));const last=new Date(Date.UTC(t.getUTCFullYear(),t.getUTCMonth()+1,0)).getUTCDate();t.setUTCDate(Math.min(da,last));return t.toISOString().slice(0,10)};
const addD=(d,n)=>{const t=new Date(d+'T12:00:00');t.setDate(t.getDate()+n);return t.getFullYear()+'-'+String(t.getMonth()+1).padStart(2,'0')+'-'+String(t.getDate()).padStart(2,'0')};
const when=j=>j<0?`dépassé de ${-j} j`:j===0?"aujourd'hui":`dans ${j} j`;
const b64=b=>{const u=new Uint8Array(b.buffer||b);let s='';for(let i=0;i<u.length;i+=32768)s+=String.fromCharCode.apply(null,u.subarray(i,i+32768));return btoa(s)};
const unb64=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
let db,KEY=null,CFG=null,DB=[],tab='home',last=Date.now(),q='';
/* ---------- stockage local (IndexedDB) ---------- */
const idb=()=>new Promise((res,rej)=>{const r=indexedDB.open('rtvem',1);r.onupgradeneeded=()=>['meta','recs','blobs'].forEach(n=>r.result.createObjectStore(n));r.onsuccess=()=>res(r.result);r.onerror=()=>rej(r.error)});
const tx=(s,m,f)=>new Promise((res,rej)=>{const t=db.transaction(s,m);const o=f(t.objectStore(s));t.oncomplete=()=>res(o&&o.result);t.onerror=()=>rej(t.error)});
const iget=(s,k)=>tx(s,'readonly',o=>o.get(k)),iput=(s,k,v)=>tx(s,'readwrite',o=>o.put(v,k)),idel=(s,k)=>tx(s,'readwrite',o=>o.delete(k)),iall=s=>tx(s,'readonly',o=>o.getAll());
/* ---------- chiffrement AES-256-GCM, clé dérivée du mot de passe (jamais stockée) ---------- */
async function derive(pw,salt,it=600000){const m=await crypto.subtle.importKey('raw',enc.encode(pw),'PBKDF2',false,['deriveKey']);return crypto.subtle.deriveKey({name:'PBKDF2',salt,iterations:it,hash:'SHA-256'},m,{name:'AES-GCM',length:256},false,['encrypt','decrypt'])}
async function seal(buf){const iv=crypto.getRandomValues(new Uint8Array(12));return{iv,d:await crypto.subtle.encrypt({name:'AES-GCM',iv},KEY,buf)}}
const open=o=>crypto.subtle.decrypt({name:'AES-GCM',iv:o.iv},KEY,o.d);
async function save(r){const i=DB.findIndex(x=>x.id===r.id);i<0?DB.push(r):DB[i]=r;await iput('recs',r.id,KEY?{id:r.id,...await seal(enc.encode(JSON.stringify(r)))}:{id:r.id,plain:r})}
async function rm(r){if(r.f)await idel('blobs',r.f);DB=DB.filter(x=>x.id!==r.id);await idel('recs',r.id)}
async function saveFile(file){const id=uid(),buf=await file.arrayBuffer();await iput('blobs',id,KEY?{id,...await seal(buf)}:{id,iv:null,d:buf});return id}
async function showFile(id,mime){const o=await iget('blobs',id);if(!o)return alert('Fichier introuvable.');const buf=o.iv?await open(o):o.d;const u=URL.createObjectURL(new Blob([buf],{type:mime||'application/octet-stream'}));const m=document.createElement('div');m.className='modal v';m.innerHTML=(mime||'').startsWith('image/')?`<img class=view src="${u}" alt="Document">`:`<a class="pri lnk" href="${u}" download>Télécharger le fichier</a>`;m.onclick=e=>{if(e.target.tagName==='A')return;URL.revokeObjectURL(u);m.remove()};document.body.append(m)}
async function load(){DB=[];for(const o of await iall('recs')){try{DB.push(o.plain||JSON.parse(dec.decode(await open(o))))}catch(e){}}navigator.storage&&navigator.storage.persist&&navigator.storage.persist()}
async function unlock(pw){try{KEY=await derive(pw,CFG.salt,CFG.it||310000);if(dec.decode(await open(CFG.chk))!=='ok')throw 0;await load();render();return true}catch(e){KEY=null;return false}}
async function enablePw(pw){const salt=crypto.getRandomValues(new Uint8Array(16));KEY=await derive(pw,salt);for(const b of await iall('blobs'))if(!b.iv)await iput('blobs',b.id,{id:b.id,...await seal(b.d)});for(const r of [...DB])await save(r);CFG={mode:'pw',salt,it:600000,chk:await seal(enc.encode('ok'))};await iput('meta','cfg',CFG)}
async function changePw(op,np){try{const k0=await derive(op,CFG.salt,CFG.it||310000);if(dec.decode(await crypto.subtle.decrypt({name:'AES-GCM',iv:CFG.chk.iv},k0,CFG.chk.d))!=='ok')return false}catch(e){return false}
 const bl=[];for(const b of await iall('blobs'))bl.push([b.id,b.iv?await open(b):b.d]);
 const salt=crypto.getRandomValues(new Uint8Array(16));KEY=await derive(np,salt);
 for(const [id,buf] of bl)await iput('blobs',id,{id,...await seal(buf)});
 for(const r of [...DB])await save(r);
 CFG={mode:'pw',salt,it:600000,chk:await seal(enc.encode('ok'))};await iput('meta','cfg',CFG);return true}
function lock(){KEY=null;DB=[];document.querySelectorAll('.modal').forEach(m=>m.remove());lockScreen()}
/* ---------- catalogue : biens à vérifier dans un contrat d'assurance habitation ---------- */
const BIENS=[
['Extérieurs (souvent regroupés sous « jardin »)',[['Clôture / barrière',['cloture','barriere','grillage']],['Portail',['portail']],['Motorisation du portail',['motorisation','automatisme']],['Portillon',['portillon']],['Interphone / visiophone',['interphone','visiophone','portier']],['Brise-vue / canisses',['brise-vue','brise vue','canisse','occultation']],['Abri de jardin',['abri de jardin','cabanon','remise']],['Terrasse / pergola',['terrasse','pergola','store banne']],['Piscine / spa',['piscine','spa','bassin']],['Arbres et plantations',['arbre','plantation','vegetaux','haie','pelouse']],['Mobilier de jardin / barbecue',['mobilier de jardin','salon de jardin','barbecue']],['Panneaux solaires',['panneau solaire','panneaux solaires','photovoltaique']],['Antenne / parabole',['antenne','parabole']],['Boîte aux lettres',['boite aux lettres']]]],
['Dans la maison',[['Informatique / TV',['informatique','multimedia','television','ordinateur']],['Outils / atelier',['outillage','outil','atelier']],['Objets de valeur',['objet de valeur','objets de valeur','bijou']],['Dépendances / garage',['dependance','garage','annexe']]]],
['Événements',[['Grêle',['grele']],['Tempête / vent',['tempete','vent']],['Vol / vandalisme',['vol','vandalisme','cambriolage']],['Incendie / foudre',['incendie','foudre']],['Dégât des eaux',['degat des eaux','degats des eaux','fuite']],['Catastrophe naturelle',['catastrophe naturelle','catastrophes naturelles','catnat']]]]];
const house=()=>DB.find(r=>r.kind==='h')||{id:'house',kind:'h',owned:{},text:''};
function cross(){const h=house(),raw=h.text.normalize('NFC'),t=nz(raw),out=[];
 for(const [g,items] of BIENS)for(const [n,kws] of items){if(!h.owned[g+'|'+n])continue;const hits=[];
  for(const kw of kws){const re=new RegExp('(?<![a-z0-9])'+kw.replace(/[.*+?^${}()|[\]\\]/g,'\\$&')+'(?:s|x)?(?![a-z0-9])','g');let m;while((m=re.exec(t))&&hits.length<3)hits.push(raw.slice(Math.max(0,m.index-90),m.index+kw.length+110).replace(/\s+/g,' '))}
  out.push({n,hits})}
 return out.sort((a,b)=>!a.hits.length===!b.hits.length?0:!a.hits.length?-1:1)}
function xHtml(R,h){if(!h.text.trim())return '<p class=warn>Colle d\'abord le texte de ton contrat.</p>';if(!R.length)return '<p class=warn>Coche au moins un bien.</p>';
 const jar=/\bjardin\b/.test(nz(h.text)),miss=R.filter(r=>!r.hits.length).length;
 return(jar?'<div class="card am"><b>Le mot « jardin » apparaît dans ton contrat.</b><br><span class=mu>Cherche sa définition : il peut englober clôtures, portail, motorisation, interphone, brise-vue… et pas forcément les arbres ou les plantes.</span></div>':'')+
 R.map(r=>r.hits.length?`<div class="card ok"><b>${esc(r.n)}</b> <span class="bd b-ok">mention trouvée</span>${r.hits.map(x=>`<q>…${esc(x)}…</q>`).join('')}</div>`:`<div class="card wr"><b>⚠ ${esc(r.n)}</b><br><span class=err>Aucune mention trouvée dans le texte collé.</span> <span class=mu>Demande à ton assureur, par écrit, si ce bien est couvert.</span></div>`).join('')+
 `<p class=mu>${R.length-miss} bien(s) mentionné(s), ${miss} sans mention. Une mention ne prouve pas la couverture : lis l'extrait en entier (exclusions, plafonds, franchises). L'outil cherche des mots, il ne remplace pas ton assureur.</p>`}
/* ---------- formulaires ---------- */
const CATS=['Contrat','Assurance','Fiche de paie','Impôts','Facture','Santé','Logement','Autre'];
const DF={'Fiche de paie':[['mois','Mois concerné','month'],['brut','Salaire brut (€)','number'],['net','Net à payer (€)','number'],['pas','Prélèvement à la source (%)','number'],['tr','Titres-restaurant (€)','number'],['cv','Chèques-vacances (€)','number']],
'Assurance':[['assureur','Assureur','text'],['numc','N° de contrat','text'],['tel','Téléphone assistance / sinistre','tel'],['ech','Échéance annuelle','date']],
'Impôts':[['annee','Année','number'],['rfr','Revenu fiscal de référence (€)','number'],['impot','Impôt (€)','number']],
'Facture':[['four','Fournisseur','text'],['mont','Montant (€)','number']],
'Santé':[['prat','Praticien / organisme','text'],['mont','Montant (€)','number']],
'Logement':[['bailleur','Bailleur / agence','text'],['mont','Loyer ou montant (€)','number']]};
const dd=r=>r.date||(r.mois?r.mois+'-01':'')||'';
const eur=n=>new Intl.NumberFormat('fr-FR',{style:'currency',currency:'EUR',maximumFractionDigits:0}).format(n||0);
const num=s=>{const v=parseFloat(String(s||'').replace(/\s/g,'').replace(',','.'));return isNaN(v)?'':String(v)};
function guess(cat,t){const T=t.replace(/\s+/g,' '),g=re=>{const m=T.match(re);return m?m[1]:''},o={};
 if(cat==='Fiche de paie'){o.net=num(g(/net\s+(?:à|a)\s+payer(?:\s+avant\s+imp[oô]t)?[^0-9]{0,30}(\d[\d\s]*[.,]\d{2})/i));o.brut=num(g(/salaire\s+brut[^0-9]{0,30}(\d[\d\s]*[.,]\d{2})/i));o.pas=num(g(/taux[^0-9]{0,40}(\d{1,2}[.,]\d{1,2})\s*%/i));
  const mo=T.match(/(janvier|f[ée]vrier|mars|avril|mai|juin|juillet|ao[uû]t|septembre|octobre|novembre|d[ée]cembre)\s+(20\d\d)/i);if(mo)o.mois=mo[2]+'-'+String(['janvier','fevrier','mars','avril','mai','juin','juillet','aout','septembre','octobre','novembre','decembre'].indexOf(nz(mo[1]))+1).padStart(2,'0')}
 if(cat==='Assurance')o.numc=g(/contrat\s*(?:n[°o]|num[ée]ro)?\s*:?\s*([A-Z0-9][A-Z0-9\-\/]{4,})/i);
 if(cat==='Facture'||cat==='Santé'||cat==='Logement')o.mont=num(g(/(?:total|montant)\s+(?:ttc|à payer|a payer|net)?[^0-9]{0,20}(\d[\d\s]*[.,]\d{2})/i));
 return Object.fromEntries(Object.entries(o).filter(([k,v])=>v))}
let pdfjs;async function pdfText(file){pdfjs=pdfjs||await import('./pdf.min.mjs');pdfjs.GlobalWorkerOptions.workerSrc='./pdf.worker.min.mjs';
 const doc=await pdfjs.getDocument({data:await file.arrayBuffer(),isEvalSupported:false,useSystemFonts:false}).promise;let t='';
 for(let p=1;p<=doc.numPages;p++){const pg=await doc.getPage(p);t+=(await pg.getTextContent()).items.map(i=>i.str).join(' ')+'\n'}return t}
const postit=r=>(DF[r.cat]||[]).filter(([k])=>r[k]!==undefined&&String(r[k]).trim()!=='').map(([k,l,t])=>`<div class=pr><span>${esc(l.replace(/ \(.*\)$/,''))}</span><b>${esc(t==='date'?fr(r[k]):t==='month'?r[k].slice(5)+'/'+r[k].slice(0,4):r[k]+(l.includes('(€)')?' €':l.includes('(%)')?' %':''))}</b></div>`).join('');
const F={cat:'',year:'',sort:'desc',q:'',n:30};
const mlab=k=>k?new Date(k+'-01T12:00:00').toLocaleDateString('fr-FR',{month:'long',year:'numeric'}):'Sans date';
function dList(){let D=DB.filter(x=>x.kind==='d');const k=nz(F.q);
 if(F.cat)D=D.filter(x=>x.cat===F.cat);if(F.year)D=D.filter(x=>dd(x).slice(0,4)===F.year);if(k)D=D.filter(x=>hay(x).includes(k));
 D.sort((a,b)=>F.sort==='asc'?dd(a).localeCompare(dd(b)):dd(b).localeCompare(dd(a)));
 if(!D.length)return '<p class=mu>Aucun papier ne correspond.</p>';
 let cur=null,out='<p class=mu>'+D.length+' papier(s)</p>';
 for(const r of D.slice(0,F.n)){const m=dd(r).slice(0,7);if(m!==cur){cur=m;out+=`<h4>${esc(mlab(m))}</h4>`}
  out+=`<div class=card><b>${esc(r.title)}</b> <span class=mu>${esc(r.cat)}${dd(r)?' · '+fr(dd(r)):''}</span>${postit(r)}${r.note?`<div class=mu>${esc(r.note.slice(0,160))}</div>`:''}${actions(r)}</div>`}
 return out+(D.length>F.n?`<div class=row><button class=ghost data-a=more>Afficher plus (${D.length-F.n} restants)</button></div>`:'')}
const bud=()=>{let b=DB.find(r=>r.kind==='b');if(!b){b={id:'bud',kind:'b',rev:'',projet:'',epargne:''};DB.push(b)}return b};
function bData(){const b=bud(),paies=DB.filter(x=>x.kind==='d'&&x.cat==='Fiche de paie'&&+x.net>0).sort((a,c)=>dd(c).localeCompare(dd(a))),t3=paies.slice(0,3),auto=t3.length?t3.reduce((s,x)=>s+ +x.net,0)/t3.length:0;
 const R=+b.rev>0?+b.rev:auto,sum=c=>DB.filter(x=>x.kind==='c'&&x.cat===c).reduce((s,x)=>s+(+x.m||0),0);
 return{b,paies,auto,R,I:sum('Indispensable'),A:sum('Ajustable'),S:sum('Superflu'),C:sum('Crédit'),P:+b.projet||0,E:+b.epargne||0}}
function bResult(){const{R,I,A,S,C,P,E}=bData();if(!R)return '<p class=warn>Indique ton revenu mensuel net, ou ajoute tes fiches de paie dans Papiers.</p>';
 const T=I+A+S+C,reste=R-T,apres=reste-P,taux=(C+P)/R*100,ess=I+C,m3=ess*3,m6=ess*6;
 return `<div class="card ${apres<0?'wr':apres<R*.1?'am':'ok'}"><b>Reste à vivre</b><div class=pr><span>Revenu net</span><b>${eur(R)}</b></div><div class=pr><span>Charges</span><b>− ${eur(T)}</b></div><div class=pr><span>Reste à vivre actuel</span><b>${eur(reste)}</b></div>${P?`<div class=pr><span>Après ton projet (${eur(P)}/mois)</span><b>${eur(apres)}</b></div>`:''}${A+S?`<div class=pr><span>Marge de manœuvre (ajustable + superflu)</span><b>${eur(A+S)}</b></div>`:''}</div>
 <div class="card ${taux>35?'wr':'ok'}"><b>Taux d'endettement : ${taux.toFixed(1)} %</b><br><span class=mu>${taux>35?'Au-dessus du repère de 35 % que les banques utilisent souvent : un crédit risque d\'être refusé ou tendu.':'Sous le repère de 35 % que les banques utilisent souvent.'} Repère indicatif, pas une règle pour tous les crédits.</span></div>
 <div class="card ${E&&E<m3?'am':'ok'}"><b>Matelas de sécurité</b><br><span class=mu>Besoins essentiels : ${eur(ess)}/mois. Cible : 3 à 6 mois, soit ${eur(m3)} à ${eur(m6)}.</span>${E?`<br>${E<m3?'Il manque '+eur(m3-E)+' pour atteindre 3 mois.':E>m6?eur(E-m6)+' dorment au-delà de 6 mois : de quoi envisager de l\'épargne.':'Ton épargne est dans la cible.'}`:''}</div>
 <p class=mu>Estimation indicative, pas un conseil financier.</p>`}
function bView(){const{b,paies,auto}=bData(),C=DB.filter(x=>x.kind==='c'),y=paies.filter(x=>dd(x)>=addM(today(),-12)),cum=y.reduce((s,x)=>s+ +x.net,0);
 return `<h2>Revenus</h2><div class=card><span class=mu>${paies.length?`D'après tes ${Math.min(3,paies.length)} dernière(s) fiche(s) de paie : <b>${eur(auto)}</b> par mois.<br>12 derniers mois : <b>${eur(cum)}</b> net sur ${y.length} fiche(s)${y.length<12?' (il en manque pour couvrir 12 mois)':''}.`:'Ajoute tes fiches de paie dans Papiers (catégorie « Fiche de paie ») pour calculer ton revenu automatiquement.'}</span><label>Revenu mensuel net à utiliser (vide = calcul automatique)<input type=number step=any inputmode=decimal data-b=rev value="${esc(b.rev)}"></label></div>
 <h2>Charges mensuelles</h2>${C.length?C.map(x=>`<div class=card><b>${esc(x.nom)}</b> <span class=mu>${esc(x.cat)}</span><div class=pr><span>Par mois</span><b>${eur(+x.m)}</b></div>${actions(x)}</div>`).join(''):'<p class=mu>Ajoute tes charges : loyer, assurances, abonnements, crédits…</p>'}<div class=row><button class=pri data-a=add data-k=c>+ Ajouter une charge</button></div>
 <h2>Ton projet</h2><div class=card><label>Mensualité envisagée (€/mois)<input type=number step=any inputmode=decimal data-b=projet value="${esc(b.projet)}"></label><label>Épargne disponible (€)<input type=number step=any inputmode=decimal data-b=epargne value="${esc(b.epargne)}"></label></div>
 <h2>Résultat</h2><div id=br>${bResult()}</div>`}
const FORMS={
 g:['Garantie',[['obj','Objet','text'],['shop','Magasin','text'],['date',"Date d'achat",'date'],['cm','Garantie commerciale en mois (0 si aucune)','number'],['note','Notes (numéro de série, extension…)','area'],['file','Photo du ticket de caisse','file']],['obj','date']],
 v:['Véhicule',[['name','Nom','text'],['type','Type','select',['Voiture','Moto','Autre']]],['name']],
 e:['Entretien',[['date','Date','date'],['type','Intervention','select',['Vidange','Pneus','Freins','Contrôle technique','Distribution','Batterie','Réparation','Autre']],['km','Kilométrage','number'],['cost','Coût (€)','number'],['next','Prochaine échéance (date)','date'],['note','Notes','area'],['file','Facture ou photo','file']],['date']],
 d:['Papier',[['cat','Catégorie','select',CATS],['title','Titre','text'],['date','Date du document','date'],['note','Notes / infos importantes','area'],['file','Fichier ou photo','file']],['title']],
 c:['Charge mensuelle',[['nom','Nom (ex. Loyer, assurance auto)','text'],['m','Montant par mois (€)','number'],['cat','Type','select',['Indispensable','Ajustable','Superflu','Crédit']]],['nom','m']]};
function openForm(kind,rec){const [title,f0,req]=FORMS[kind],fields=kind==='d'?[f0[0],f0[1],f0[2],...(DF[rec.cat]||[]),f0[3],f0[4]]:f0,m=document.createElement('div');m.className='modal';
 m.innerHTML=`<form class=sheet><h3>${esc(title)}</h3>`+fields.map(([k,l,t,o])=>`<label>${esc(l)}`+(t==='select'?`<select name=${k}>${o.map(x=>`<option${rec[k]===x?' selected':''}>${esc(x)}</option>`).join('')}</select>`:t==='area'?`<textarea name=${k} rows=3>${esc(rec[k]||'')}</textarea>`:t==='file'?`<input type=file name=${k} accept="image/*,application/pdf">${rec.f?'<span class=mu>Un fichier est déjà enregistré ; en choisir un autre le remplace.</span>':''}`:`<input name=${k} type=${t}${t==='number'?' step=any':''} value="${esc(rec[k]??'')}">`)+'</label>').join('')+'<p class=err id=er></p><div class=row><button type=button class=ghost>Annuler</button><button class=pri>Enregistrer</button></div></form>';
 m.querySelector('.ghost').onclick=()=>m.remove();
 if(kind==='d'){const cs=m.querySelector('select[name=cat]');cs.value=rec.cat||'Contrat';
  cs.onchange=()=>{const fd=new FormData(m.querySelector('form')),v={};for(const f of fields)if(f[2]!=='file')v[f[0]]=fd.get(f[0]);m.remove();openForm(kind,{...rec,...v})};
  const fi=m.querySelector('input[type=file]');fi.onchange=async()=>{const f=fi.files[0],st=m.querySelector('#er');if(!f||f.type!=='application/pdf')return;st.className='mu';st.textContent='Lecture du PDF…';
   try{const tx=await pdfText(f);rec.txt=tx.slice(0,30000);const g=guess(cs.value,tx);let n=0;for(const[k,v]of Object.entries(g)){const el=m.querySelector('[name='+k+']');if(el&&!el.value){el.value=v;n++}}
    st.textContent=tx.trim().length<30?'Ce PDF ne contient pas de texte (scan) : remplis les infos à la main.':n?'PDF lu : '+n+' champ(s) pré-rempli(s). Vérifie-les avant d\'enregistrer.':'PDF lu (texte gardé pour la recherche). Aucun champ reconnu : remplis-les à la main.'}
   catch(x){st.className='err';st.textContent='Lecture impossible : '+x.message}}}
 m.querySelector('form').onsubmit=async e=>{e.preventDefault();const fd=new FormData(e.target),r={...rec,kind};
  for(const f of fields)if(f[2]!=='file')r[f[0]]=fd.get(f[0]);
  const miss=fields.filter(f=>req.includes(f[0])&&!String(r[f[0]]||'').trim());
  if(miss.length)return $('#er').textContent='À remplir : '+miss.map(f=>f[1]).join(', ');
  const fl=fd.get('file');if(fl&&fl.size){if(rec.f)await idel('blobs',rec.f);r.f=await saveFile(fl);r.mime=fl.type;r.fn=fl.name}
  r.id=rec.id||uid();await save(r);m.remove();render()};
 document.body.append(m)}
/* ---------- vues ---------- */
const TABS=[['home','Accueil'],['d','Papiers'],['g','Garanties'],['v','Véhicules'],['h','Maison'],['b','Budget']];
const label=x=>x.kind==='g'?x.obj:x.kind==='v'?x.name:x.kind==='e'?x.type+' · '+((DB.find(v=>v.id===x.vid)||{}).name||''):x.kind==='c'?x.nom:x.title;
const sub=x=>x.kind==='g'?'Garantie · '+(x.shop||'')+' · '+fr(x.date):x.kind==='v'?'Véhicule · '+x.type:x.kind==='e'?'Entretien · '+fr(x.date):x.kind==='c'?'Charge · '+x.cat:'Papier · '+x.cat;
const hay=r=>nz([r.obj,r.shop,r.note,r.name,r.title,r.cat,r.type,r.fn,r.assureur,r.numc,r.four,r.prat,r.bailleur,r.nom,r.txt,(DB.find(x=>x.id===r.vid)||{}).name].join(' '));
const bd=(t,d)=>{const j=days(d);return `<span class="bd ${j<0?'b-wr':j<90?'b-am':'b-ok'}">${t} : jusqu'au ${fr(d)}${j<0?' (expirée)':' ('+j+' j)'}</span>`};
const actions=r=>`<div class=row>${r.f?`<button class="sm ghost" data-a=file data-id=${r.id}>Voir le fichier</button>`:''}${r.kind==='g'?`<button class="sm ghost" data-a=claim data-id=${r.id}>Écrire au vendeur</button>`:''}<button class="sm ghost" data-a=edit data-id=${r.id}>Modifier</button><button class="sm ghost" data-a=del data-id=${r.id}>Supprimer</button></div>`;
function echeances(){const a=[];for(const r of DB){
 if(r.kind==='g'){a.push({k:'g',t:'Garantie légale',n:r.obj,d:addM(r.date,24)});if(+r.cm>0)a.push({k:'g',t:'Garantie commerciale',n:r.obj,d:addM(r.date,+r.cm)})}
 if(r.kind==='e'&&r.next&&!DB.some(x=>x.kind==='e'&&x.vid===r.vid&&x.type===r.type&&x.date>r.date)){const v=DB.find(x=>x.id===r.vid);a.push({k:'e',t:r.type,n:v?v.name:'',d:r.next})}}
 return a.map(x=>({...x,j:days(x.d)})).sort((x,y)=>x.j-y.j)}
const alerts=()=>echeances().filter(x=>x.j<=90&&(x.j>=-30||x.k==='e'));
function homeBody(){if(q){const k=nz(q),r=DB.filter(x=>!['h','b'].includes(x.kind)&&hay(x).includes(k));return r.length?r.map(x=>`<div class=card data-a=edit data-id=${x.id}><b>${esc(label(x))}</b><br><span class=mu>${esc(sub(x))}</span>${x.f?` <button class="sm ghost" data-a=file data-id=${x.id}>Voir le fichier</button>`:''}</div>`).join(''):`<p class=mu>Aucun résultat pour « ${esc(q)} ».</p>`}
 const A=alerts(),lb=localStorage.getItem('lb'),dl=lb?-days(lb):null;
 return '<h2>À surveiller</h2>'+(A.length?A.map(x=>`<div class="card ${x.j<0?'wr':x.j<30?'am':''}"><b>${esc(x.t)}</b> ${esc(x.n)}<br><span class=mu>${fr(x.d)} · ${when(x.j)}</span></div>`).join(''):'<p class=mu>Rien d\'urgent. Ajoute tes garanties et ton entretien pour être prévenu avant l\'échéance.</p>')+(echeances().some(x=>x.j>=0)?'<div class=row><button class="sm ghost" data-a=ics>Ajouter mes échéances à l\'agenda</button></div>':'')+
 (dl===null||dl>60?`<div class="card am"><b>Sauvegarde</b><br><span class=mu>${dl===null?'Aucune sauvegarde faite.':'Dernière sauvegarde il y a '+dl+' j.'} Exporte-en une dans Réglages.</span></div>`:'')+
 (CFG.mode==='none'?'<div class="card wr"><b>Application non protégée</b><br><span class=mu>Active le mot de passe dans Réglages.</span></div>':'')}
const homeV=()=>`<input id=q type=search placeholder="Cherche un papier, un objet, une garantie…" value="${esc(q)}"><div id=hm>${homeBody()}</div>`;
function gView(){const G=DB.filter(x=>x.kind==='g').sort((a,b)=>b.date.localeCompare(a.date));
 return '<div class=row><button class=pri data-a=add data-k=g>+ Ajouter une garantie</button></div>'+(G.length?G.map(r=>{const l=addM(r.date,24),c=+r.cm>0?addM(r.date,+r.cm):null;
  return `<div class="card ${days(l)<0&&(!c||days(c)<0)?'wr':''}"><b>${esc(r.obj)}</b> <span class=mu>${esc(r.shop||'')} · acheté le ${fr(r.date)}</span><br>${bd('Légale (2 ans, vendeur)',l)}${c?bd('Commerciale '+r.cm+' mois',c):''}${r.note?`<div class=mu>${esc(r.note)}</div>`:''}${actions(r)}</div>`}).join(''):'<p class=mu>Ajoute un achat avec sa date : l\'app calcule la garantie légale de 2 ans chez le vendeur et ta garantie commerciale éventuelle.</p>')+
 '<p class=mu>Garantie légale de conformité : 2 ans à partir de la livraison, auprès du vendeur professionnel. Cas particuliers (achat entre particuliers, usage professionnel) : à vérifier.</p>'}
function vView(){const V=DB.filter(x=>x.kind==='v');
 return '<div class=row><button class=pri data-a=add data-k=v>+ Ajouter un véhicule</button></div>'+(V.length?V.map(v=>{const E=DB.filter(x=>x.kind==='e'&&x.vid===v.id).sort((a,b)=>b.date.localeCompare(a.date));
  return `<div class=card><b>${esc(v.name)}</b> <span class=mu>${esc(v.type)}${E[0]&&E[0].km?' · '+esc(E[0].km)+' km':''}</span>`+E.slice(0,6).map(e=>`<div class=card data-a=edit data-id=${e.id}><b>${esc(e.type)}</b> <span class=mu>${fr(e.date)}${e.km?' · '+esc(e.km)+' km':''}${e.cost?' · '+esc(e.cost)+' €':''}</span>${e.next?`<br><span class=mu>Prochaine : ${fr(e.next)}</span>`:''}${e.f?` <button class="sm ghost" data-a=file data-id=${e.id}>Facture</button>`:''}</div>`).join('')+`<div class=row><button class="sm pri" data-a=add data-k=e data-vid=${v.id}>+ Entretien</button><button class="sm ghost" data-a=edit data-id=${v.id}>Modifier</button><button class="sm ghost" data-a=del data-id=${v.id}>Supprimer</button></div></div>`}).join(''):'<p class=mu>Ajoute ta voiture ou ta moto, puis chaque entretien (vidange, pneus, contrôle technique…) avec la date de la prochaine échéance pour être prévenu.</p>')}
function hView(){const h=house();
 return '<h2>1. Ce que tu possèdes</h2><p class=mu>Coche ce qui existe chez toi.</p>'+BIENS.map(([g,items])=>`<h4>${esc(g)}</h4>`+items.map(([n])=>`<label class=chk><input type=checkbox data-k="${esc(g+'|'+n)}" ${h.owned[g+'|'+n]?'checked':''}> ${esc(n)}</label>`).join('')).join('')+
 `<h2>2. Ton contrat</h2><p class=mu>Copie le texte du contrat (depuis le PDF ou l'e-mail) et colle-le ici.</p><textarea id=ct rows=8>${esc(h.text)}</textarea><label>Ou lis un PDF numérique (contrat)<input type=file id=cpdf accept="application/pdf"></label><div class=row><button class=pri data-a=cross>Vérifier mes biens</button></div><div id=xr></div>`}
function dView(){const all=DB.filter(x=>x.kind==='d'),yrs=[...new Set(all.map(x=>dd(x).slice(0,4)).filter(Boolean))].sort().reverse();
 return '<div class=row><button class=pri data-a=add data-k=d>+ Ajouter un papier</button></div>'+(all.length?`<input id=dq type=search placeholder="Cherche dans tes papiers…" value="${esc(F.q)}"><div class=row><select data-f=cat aria-label="Catégorie"><option value="">Toutes catégories</option>${CATS.map(c=>`<option${F.cat===c?' selected':''}>${esc(c)}</option>`).join('')}</select><select data-f=year aria-label="Année"><option value="">Toutes années</option>${yrs.map(y=>`<option${F.year===y?' selected':''}>${y}</option>`).join('')}</select><select data-f=sort aria-label="Tri"><option value=desc${F.sort==='desc'?' selected':''}>Plus récents</option><option value=asc${F.sort==='asc'?' selected':''}>Plus anciens</option></select></div><div id=dl>${dList()}</div>`:'<p class=mu>Contrats, fiches de paie, avis d\'impôts, factures : ajoute-les ici avec leurs infos clés, elles s\'affichent en post-it. Un PDF numérique est lu automatiquement.</p>')}
function sView(){return '<h2>Protection</h2>'+(CFG.mode==='pw'?'<div class="card ok">Chiffrement AES-256-GCM actif. La clé est dérivée de ton mot de passe et n\'est jamais stockée.</div><div class=row><button class=ghost data-a=lock>Verrouiller maintenant</button><button class=ghost data-a=chpw>Changer le mot de passe</button></div>':'<div class="card wr">Données non chiffrées sur cet appareil.</div><form id=ep><label>Nouveau mot de passe (12 caractères min.)<input type=password id=np autocomplete=new-password></label><p class=warn>Mot de passe perdu = données perdues. Aucune récupération n\'est possible.</p><p class=err id=er></p><button class=pri>Activer le chiffrement</button></form>')+
 '<h2>Sauvegarde</h2><p class=mu>Tout reste dans ce navigateur. Si tu vides les données du navigateur ou changes de téléphone, il te faut une sauvegarde.</p><div class=row><button class=pri data-a=exp>Exporter une sauvegarde</button><button class=ghost data-a=imp>Importer</button></div><input type=file id=imf accept=".json" hidden>'+
 '<h2>Essayer avec des exemples</h2><p class=mu>Remplit l\'app avec de faux exemples pour découvrir les fonctions. Tu peux les supprimer d\'un geste.</p><div class=row><button class=ghost data-a=demo>Charger des exemples</button><button class=ghost data-a=undemo>Supprimer les exemples</button></div><h2>Zone sensible</h2><div class=row><button class=ghost data-a=wipe>Tout effacer de cet appareil</button></div><h2>À savoir</h2><p class=mu>Sous Clé v1.2. Les PDF numériques sont lus sur ton téléphone ; les photos et les scans ne le sont pas encore (saisis leurs infos clés). Aucune donnée ne quitte l\'appareil.</p>'}
const KEYHOLE='<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 3.5a5 5 0 0 0-2.3 9.4L8.5 21h7l-1.2-8.1A5 5 0 0 0 12 3.5z"/></svg>';
const ICONS={home:'<path d="M3 11l9-8 9 8M5 10v10h14V10"/>',g:'<path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z"/><path d="M9 12l2 2 4-4"/>',v:'<path d="M3 16v-4l2-5h14l2 5v4zM3 16v2h3v-2M18 16v2h3v-2M5 12h14"/>',h:'<path d="M4 20V10l8-6 8 6v10zM10 20v-6h4v6"/>',d:'<path d="M6 3h8l4 4v14H6zM14 3v4h4M9 12h6M9 16h6"/>',b:'<path d="M3 7h16a2 2 0 0 1 2 2v10H5a2 2 0 0 1-2-2zM3 7l2-3h12M16 13h3"/>',s:'<circle cx="8" cy="12" r="4"/><path d="M12 12h9M18 12v3M21 12v2"/>'};
const hero=t=>`<div class=hero><div class=mark>${KEYHOLE}</div><h1>Sous Clé</h1><p class=mu>${t}</p></div>`;
function render(){const v={home:homeV,g:gView,v:vView,h:hView,d:dView,s:sView,b:bView}[tab];
 $('#app').innerHTML=`<header><div class=brand>${KEYHOLE}<h1>Sous Clé</h1></div><span class="pill${CFG.mode==='pw'?'':' bad'}">${CFG.mode==='pw'?'Chiffré':'Non protégé'}</span><button class=gear data-a=tab data-t=s aria-label="Réglages"><svg viewBox="0 0 24 24" aria-hidden="true">${ICONS.s}</svg></button></header><main>${v()}</main><nav>${TABS.map(([k,l])=>`<button class="${k===tab?'on':''}" data-a=tab data-t=${k}><svg viewBox="0 0 24 24" aria-hidden="true">${ICONS[k]}</svg><span>${l}</span></button>`).join('')}</nav>`}
/* ---------- écrans d'entrée ---------- */
function setup(){$('#app').innerHTML='<div class=center>'+hero('Tes papiers restent sous clé. Rien n\'est envoyé nulle part.')+'<form id=sf><label>Mot de passe (12 caractères min.)<input type=password id=p1 autocomplete=new-password></label><label>Confirme le mot de passe<input type=password id=p2 autocomplete=new-password></label><p class=warn>Mot de passe perdu = données perdues. Personne ne peut les récupérer. Fais des sauvegardes.</p><p class=mu>Astuce : une phrase de 4 ou 5 mots est plus solide et plus facile à retenir.</p><p class=err id=er></p><button class=pri>Créer mon coffre chiffré</button></form></div>';
 $('#sf').onsubmit=async e=>{e.preventDefault();const p=$('#p1').value;if(p.length<12)return $('#er').textContent='12 caractères minimum.';if(p!==$('#p2').value)return $('#er').textContent='Les deux mots de passe sont différents.';await enablePw(p);render()};
}
function lockScreen(){$('#app').innerHTML='<div class=center>'+hero('Saisis ton mot de passe pour ouvrir le coffre.')+'<form id=lf><label>Mot de passe<input type=password id=lp autocomplete=current-password></label><p class=err id=er></p><button class=pri>Ouvrir</button></form></div>';
 $('#lf').onsubmit=async e=>{e.preventDefault();const er=$('#er'),n=+localStorage.getItem('fa')||0,w=(+localStorage.getItem('ft')||0)-Date.now();if(w>0)return er.textContent='Trop d\'essais. Réessaie dans '+Math.ceil(w/1000)+' s.';er.textContent='';if(await unlock($('#lp').value)){localStorage.removeItem('fa');localStorage.removeItem('ft');return}localStorage.setItem('fa',n+1);if(n+1>=3)localStorage.setItem('ft',Date.now()+Math.min(15e3*2**(n-2),9e5));er.textContent='Mot de passe incorrect.'}}
/* ---------- actions ---------- */
function ics(){const ev=echeances().filter(x=>x.j>=0);if(!ev.length)return alert('Aucune échéance à venir.');
 const t=new Date().toISOString().replace(/[-:]/g,'').slice(0,15)+'Z',e=s=>String(s).replace(/[\\;,]/g,'\\$&'),d8=d=>d.replace(/-/g,'');
 const L=['BEGIN:VCALENDAR','VERSION:2.0','PRODID:-//Sous Cle//FR','CALSCALE:GREGORIAN'];
 for(const x of ev)L.push('BEGIN:VEVENT','UID:'+uid()+'@sous-cle','DTSTAMP:'+t,'DTSTART;VALUE=DATE:'+d8(x.d),'DTEND;VALUE=DATE:'+d8(addD(x.d,1)),'SUMMARY:'+e(x.t+' : '+x.n),'END:VEVENT');
 L.push('END:VCALENDAR');const a=document.createElement('a');a.href=URL.createObjectURL(new Blob([L.join('\r\n')],{type:'text/calendar'}));a.download='echeances-sous-cle.ics';a.click();
 alert(ev.length+' échéance(s) exportée(s). Ouvre le fichier téléchargé pour les ajouter à ton agenda. Il contient les noms de tes objets : supprime-le ensuite si tu veux.')}
function claim({id}){const r=DB.find(x=>x.id===id);if(!r)return;
 const txt=`Objet : Défaut de conformité – ${r.obj}\n\nMadame, Monsieur,\n\nJ'ai acheté « ${r.obj} »${r.shop?' dans votre enseigne '+r.shop:''} le ${fr(r.date)} (preuve d'achat jointe). Cet article présente un défaut : [décris précisément la panne et depuis quand].\n\nAu titre de la garantie légale de conformité, qui s'applique pendant 2 ans à compter de la livraison du bien et indépendamment de toute garantie commerciale, je vous demande de procéder à sa réparation ou à son remplacement.\n\nDans l'attente de votre réponse sous 15 jours, je vous prie d'agréer, Madame, Monsieur, mes salutations distinguées.\n\n[Ton nom et ton numéro de téléphone]`;
 const m=document.createElement('div');m.className='modal';m.innerHTML='<div class=sheet><h3>Message au vendeur</h3><p class=mu>Modèle à adapter. En cas de doute sur tes droits, vérifie sur service-public.fr.</p><textarea id=cl rows=12></textarea><div class=row><button class=ghost id=cx>Fermer</button><button class=ghost id=cs>Partager</button><button class=pri id=cc>Copier</button></div></div>';
 document.body.append(m);const ta=m.querySelector('#cl');ta.value=txt;
 m.querySelector('#cx').onclick=()=>m.remove();
 m.querySelector('#cc').onclick=async e=>{try{await navigator.clipboard.writeText(ta.value);e.target.textContent='Copié ✓'}catch(x){ta.select()}};
 m.querySelector('#cs').onclick=()=>navigator.share?navigator.share({text:ta.value}).catch(()=>{}):ta.select()}
async function demo(){if(DB.some(x=>x.demo))return alert('Les exemples sont déjà chargés.');const t=today(),v=uid(),mk=o=>({id:uid(),demo:true,...o});
 const L=[mk({kind:'g',obj:'Cafetière (exemple)',shop:'Magasin Exemple',date:addM(t,-8),cm:12,note:'Exemple : garantie commerciale de 1 an'}),
 mk({kind:'g',obj:'Aspirateur (exemple)',shop:'Magasin Exemple',date:addD(addM(t,-24),20),cm:0,note:'Exemple : la garantie légale se termine bientôt'}),
 {id:v,demo:true,kind:'v',name:'Voiture (exemple)',type:'Voiture'},
 mk({kind:'e',vid:v,date:addM(t,-11),type:'Vidange',km:84200,cost:120,next:addD(t,25),note:'Exemple'}),
 mk({kind:'e',vid:v,date:addM(t,-3),type:'Pneus',km:91500,cost:380})];
 for(const r of L)await save(r);render()}
async function undemo(){for(const r of DB.filter(x=>x.demo))await rm(r);render()}
const act={
 tab:({t})=>{tab=t;q='';render()},
 add:({k,vid})=>openForm(k,vid?{vid}:{}),
 edit:({id})=>{const r=DB.find(x=>x.id===id);if(r)openForm(r.kind,r)},
 del:async({id})=>{const r=DB.find(x=>x.id===id);if(!r||!confirm('Supprimer « '+label(r)+' » ?'))return;if(r.kind==='v')for(const e of DB.filter(x=>x.vid===id))await rm(e);await rm(r);render()},
 file:({id})=>{const r=DB.find(x=>x.id===id);if(r&&r.f)showFile(r.f,r.mime)},
 lock,
 cross:async()=>{const h=house();h.text=$('#ct').value;await save(h);$('#xr').innerHTML=xHtml(cross(),h)},
 exp:async()=>{if(CFG.mode==='none'&&!confirm('Cette sauvegarde ne sera pas chiffrée. Continuer ?'))return;
  const s=JSON.stringify({v:1,cfg:CFG,recs:await iall('recs'),blobs:await iall('blobs')},(k,v)=>v instanceof ArrayBuffer||ArrayBuffer.isView(v)?{__b:b64(v)}:v);
  const a=document.createElement('a');a.href=URL.createObjectURL(new Blob([s],{type:'application/json'}));a.download='sauvegarde-sous-cle-'+today()+'.json';a.click();localStorage.setItem('lb',today());render()},
 imp:()=>$('#imf').click(),ics,claim,demo,undemo,more:()=>{F.n+=30;$('#dl').innerHTML=dList()},
 chpw:()=>{const m=document.createElement('div');m.className='modal';m.innerHTML='<form class=sheet><h3>Changer le mot de passe</h3><label>Actuel<input type=password name=o autocomplete=current-password></label><label>Nouveau (12 caractères min.)<input type=password name=n autocomplete=new-password></label><label>Confirme<input type=password name=c autocomplete=new-password></label><p class=warn>Exporte une sauvegarde avant, et ne ferme pas l\'app pendant le changement.</p><p class=err id=er></p><div class=row><button type=button class=ghost>Fermer</button><button class=pri>Changer</button></div></form>';m.querySelector('.ghost').onclick=()=>m.remove();m.querySelector('form').onsubmit=async e=>{e.preventDefault();const f=new FormData(e.target);if(f.get('n').length<12)return $('#er').textContent='12 caractères minimum.';if(f.get('n')!==f.get('c'))return $('#er').textContent='Les deux saisies sont différentes.';$('#er').textContent='Chiffrement en cours…';$('#er').textContent=await changePw(f.get('o'),f.get('n'))?'Mot de passe changé.':'Mot de passe actuel incorrect.'};document.body.append(m)},
 wipe:async()=>{if(!confirm('Effacer définitivement tous les papiers de cet appareil ? Sans sauvegarde, c\'est irréversible.'))return;if(prompt('Tape EFFACER pour confirmer.')!=='EFFACER')return;db.close();await new Promise(r=>{const x=indexedDB.deleteDatabase('rtvem');x.onsuccess=x.onerror=x.onblocked=r});localStorage.clear();location.reload()}};
async function importFile(f){if(!f)return;try{const o=JSON.parse(await f.text(),(k,v)=>v&&v.__b!==undefined?unb64(v.__b):v);if(!o.cfg||!o.recs)throw 0;
 if(!confirm('Remplacer toutes les données actuelles par cette sauvegarde ?'))return;
 for(const s of ['recs','blobs','meta'])await tx(s,'readwrite',x=>x.clear());
 for(const r of o.recs)await iput('recs',r.id,r);for(const b of o.blobs)await iput('blobs',b.id,b);await iput('meta','cfg',o.cfg);location.reload()}catch(e){alert('Fichier de sauvegarde invalide.')}}
document.addEventListener('click',e=>{last=Date.now();const t=e.target.closest('[data-a]');if(t&&act[t.dataset.a]){e.preventDefault();act[t.dataset.a](t.dataset)}});
document.addEventListener('keydown',()=>last=Date.now());
document.addEventListener('input',e=>{const t=e.target;if(t.id==='q'){q=t.value;$('#hm').innerHTML=homeBody()}if(t.id==='dq'){F.q=t.value;F.n=30;$('#dl').innerHTML=dList()}if(t.dataset.b!==undefined){bud()[t.dataset.b]=t.value;$('#br').innerHTML=bResult()}});
document.addEventListener('change',async e=>{const t=e.target;
 if(t.dataset.f){F[t.dataset.f]=t.value;F.n=30;$('#dl').innerHTML=dList();return}
 if(t.dataset.b!==undefined){bud()[t.dataset.b]=t.value;await save(bud());return}
 if(t.id==='cpdf'&&t.files[0]){const st=$('#xr');st.innerHTML='<p class=mu>Lecture du PDF…</p>';try{const tx=await pdfText(t.files[0]);if(tx.trim().length<50)throw new Error('ce PDF ne contient pas de texte (scan)');const h=house();h.text=tx;await save(h);$('#ct').value=tx;st.innerHTML='<p class=mu>PDF lu ('+tx.length+' caractères). Appuie sur « Vérifier mes biens ».</p>'}catch(x){st.innerHTML='<p class=err>Lecture impossible : '+esc(x.message)+'</p>'}t.value='';return}
 if(t.dataset.k&&t.type==='checkbox'){const h=house();h.owned={...h.owned,[t.dataset.k]:t.checked};await save(h)}
 if(t.id==='ct'){const h=house();h.text=t.value;await save(h)}
 if(t.id==='imf')importFile(t.files[0])});
document.addEventListener('submit',async e=>{if(e.target.id==='ep'){e.preventDefault();const p=$('#np').value;if(p.length<12)return $('#er').textContent='12 caractères minimum.';await enablePw(p);render()}});
setInterval(()=>{if(CFG&&CFG.mode==='pw'&&KEY&&Date.now()-last>3e5)lock()},15000);
let hid=0;document.addEventListener('visibilitychange',()=>{if(document.hidden)hid=Date.now();else if(hid&&CFG&&CFG.mode==='pw'&&KEY&&Date.now()-hid>6e4)lock()});
if('serviceWorker' in navigator)navigator.serviceWorker.register('sw.js').catch(()=>{});
(async()=>{db=await idb();CFG=await iget('meta','cfg');if(!CFG)return setup();if(CFG.mode==='none'){await load();return render()}lockScreen()})();
