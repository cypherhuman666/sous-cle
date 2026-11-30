'use strict';
const $=s=>document.querySelector(s),uid=()=>crypto.randomUUID(),enc=new TextEncoder(),dec=new TextDecoder();
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const nz=s=>[...String(s||'').normalize('NFC')].map(c=>c.normalize('NFD').replace(/[\u0300-\u036f]/g,'')).join('').toLowerCase();
const today=()=>{const d=new Date();return d.getFullYear()+'-'+String(d.getMonth()+1).padStart(2,'0')+'-'+String(d.getDate()).padStart(2,'0')};
const days=d=>Math.round((new Date(d+'T12:00:00')-new Date(today()+'T12:00:00'))/864e5);
const fr=d=>d?new Date(d+'T12:00:00').toLocaleDateString('fr-FR'):'';
const addM=(d,m)=>{const [y,mo,da]=d.split('-').map(Number);const t=new Date(Date.UTC(y,mo-1+m,1));const last=new Date(Date.UTC(t.getUTCFullYear(),t.getUTCMonth()+1,0)).getUTCDate();t.setUTCDate(Math.min(da,last));return t.toISOString().slice(0,10)};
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
['Extérieurs (souvent regroupés sous « jardin »)',[['Clôture / barrière',['cloture','barriere','grillage']],['Portail',['portail']],['Motorisation du portail',['motorisation','automatisme']],['Portillon',['portillon']],['Interphone / visiophone',['interphone','visiophone','portier']],['Brise-vue / canisses',['brise-vue','brise vue','canisse','occultation']],['Abri de jardin',['abri de jardin','cabanon','remise']],['Terrasse / pergola',['terrasse','pergola','store banne']],['Piscine / spa',['piscine','spa','bassin']],['Arbres et plantations',['arbre','plantation','vegetaux','haie','pelouse']],['Mobilier de jardin / barbecue',['mobilier de jardin','salon de jardin','barbecue']],['Panneaux solaires',['panneau solaire','photovoltaique']],['Antenne / parabole',['antenne','parabole']],['Boîte aux lettres',['boite aux lettres']]]],
['Dans la maison',[['Informatique / TV',['informatique','multimedia','television','ordinateur']],['Outils / atelier',['outillage','outil','atelier']],['Objets de valeur',['objet de valeur','bijou']],['Dépendances / garage',['dependance','garage','annexe']]]],
['Événements',[['Grêle',['grele']],['Tempête / vent',['tempete','vent']],['Vol / vandalisme',['vol','vandalisme','cambriolage']],['Incendie / foudre',['incendie','foudre']],['Dégât des eaux',['degat des eaux','degats des eaux','fuite']],['Catastrophe naturelle',['catastrophe naturelle','catnat']]]]];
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
const FORMS={
 g:['Garantie',[['obj','Objet','text'],['shop','Magasin','text'],['date',"Date d'achat",'date'],['cm','Garantie commerciale en mois (0 si aucune)','number'],['note','Notes (numéro de série, extension…)','area'],['file','Photo du ticket de caisse','file']],['obj','date']],
 v:['Véhicule',[['name','Nom','text'],['type','Type','select',['Voiture','Moto','Autre']]],['name']],
 e:['Entretien',[['date','Date','date'],['type','Intervention','select',['Vidange','Pneus','Freins','Contrôle technique','Distribution','Batterie','Réparation','Autre']],['km','Kilométrage','number'],['cost','Coût (€)','number'],['next','Prochaine échéance (date)','date'],['note','Notes','area'],['file','Facture ou photo','file']],['date']],
 d:['Papier',[['title','Titre','text'],['cat','Catégorie','select',['Contrat','Assurance','Fiche de paie','Impôts','Facture','Santé','Logement','Autre']],['date','Date','date'],['note','Notes / infos importantes','area'],['file','Fichier ou photo','file']],['title']]};
function openForm(kind,rec){const [title,fields,req]=FORMS[kind],m=document.createElement('div');m.className='modal';
 m.innerHTML=`<form class=sheet><h3>${esc(title)}</h3>`+fields.map(([k,l,t,o])=>`<label>${esc(l)}`+(t==='select'?`<select name=${k}>${o.map(x=>`<option${rec[k]===x?' selected':''}>${esc(x)}</option>`).join('')}</select>`:t==='area'?`<textarea name=${k} rows=3>${esc(rec[k]||'')}</textarea>`:t==='file'?`<input type=file name=${k} accept="image/*,application/pdf">${rec.f?'<span class=mu>Un fichier est déjà enregistré ; en choisir un autre le remplace.</span>':''}`:`<input name=${k} type=${t} value="${esc(rec[k]??'')}">`)+'</label>').join('')+'<p class=err id=er></p><div class=row><button type=button class=ghost>Annuler</button><button class=pri>Enregistrer</button></div></form>';
 m.querySelector('.ghost').onclick=()=>m.remove();
 m.querySelector('form').onsubmit=async e=>{e.preventDefault();const fd=new FormData(e.target),r={...rec,kind};
  for(const f of fields)if(f[2]!=='file')r[f[0]]=fd.get(f[0]);
  const miss=fields.filter(f=>req.includes(f[0])&&!String(r[f[0]]||'').trim());
  if(miss.length)return $('#er').textContent='À remplir : '+miss.map(f=>f[1]).join(', ');
  const fl=fd.get('file');if(fl&&fl.size){if(rec.f)await idel('blobs',rec.f);r.f=await saveFile(fl);r.mime=fl.type;r.fn=fl.name}
  r.id=rec.id||uid();await save(r);m.remove();render()};
 document.body.append(m)}
/* ---------- vues ---------- */
const TABS=[['home','Accueil'],['g','Garanties'],['v','Véhicules'],['h','Maison'],['d','Papiers'],['s','Réglages']];
const label=x=>x.kind==='g'?x.obj:x.kind==='v'?x.name:x.kind==='e'?x.type+' · '+((DB.find(v=>v.id===x.vid)||{}).name||''):x.title;
const sub=x=>x.kind==='g'?'Garantie · '+(x.shop||'')+' · '+fr(x.date):x.kind==='v'?'Véhicule · '+x.type:x.kind==='e'?'Entretien · '+fr(x.date):'Papier · '+x.cat;
const hay=r=>nz([r.obj,r.shop,r.note,r.name,r.title,r.cat,r.type,r.fn,(DB.find(x=>x.id===r.vid)||{}).name].join(' '));
const bd=(t,d)=>{const j=days(d);return `<span class="bd ${j<0?'b-wr':j<90?'b-am':'b-ok'}">${t} : jusqu'au ${fr(d)}${j<0?' (expirée)':' ('+j+' j)'}</span>`};
const actions=r=>`<div class=row>${r.f?`<button class="sm ghost" data-a=file data-id=${r.id}>Voir le fichier</button>`:''}<button class="sm ghost" data-a=edit data-id=${r.id}>Modifier</button><button class="sm ghost" data-a=del data-id=${r.id}>Supprimer</button></div>`;
function alerts(){const a=[];for(const r of DB){
 if(r.kind==='g'){a.push({k:'g',t:'Garantie légale',n:r.obj,d:addM(r.date,24)});if(+r.cm>0)a.push({k:'g',t:'Garantie commerciale',n:r.obj,d:addM(r.date,+r.cm)})}
 if(r.kind==='e'&&r.next&&!DB.some(x=>x.kind==='e'&&x.vid===r.vid&&x.type===r.type&&x.date>r.date)){const v=DB.find(x=>x.id===r.vid);a.push({k:'e',t:r.type,n:v?v.name:'',d:r.next})}}
 return a.map(x=>({...x,j:days(x.d)})).filter(x=>x.j<=90&&(x.j>=-30||x.k==='e')).sort((x,y)=>x.j-y.j)}
function homeBody(){if(q){const k=nz(q),r=DB.filter(x=>x.kind!=='h'&&hay(x).includes(k));return r.length?r.map(x=>`<div class=card data-a=edit data-id=${x.id}><b>${esc(label(x))}</b><br><span class=mu>${esc(sub(x))}</span>${x.f?` <button class="sm ghost" data-a=file data-id=${x.id}>Voir le fichier</button>`:''}</div>`).join(''):`<p class=mu>Aucun résultat pour « ${esc(q)} ».</p>`}
 const A=alerts(),lb=localStorage.getItem('lb'),dl=lb?-days(lb):null;
 return '<h2>À surveiller</h2>'+(A.length?A.map(x=>`<div class="card ${x.j<0?'wr':x.j<30?'am':''}"><b>${esc(x.t)}</b> ${esc(x.n)}<br><span class=mu>${fr(x.d)} · ${when(x.j)}</span></div>`).join(''):'<p class=mu>Rien d\'urgent. Ajoute tes garanties et ton entretien pour être prévenu avant l\'échéance.</p>')+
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
 `<h2>2. Ton contrat</h2><p class=mu>Copie le texte du contrat (depuis le PDF ou l'e-mail) et colle-le ici.</p><textarea id=ct rows=8>${esc(h.text)}</textarea><div class=row><button class=pri data-a=cross>Vérifier mes biens</button></div><div id=xr></div>`}
function dView(){const D=DB.filter(x=>x.kind==='d').sort((a,b)=>(b.date||'').localeCompare(a.date||''));
 return '<div class=row><button class=pri data-a=add data-k=d>+ Ajouter un papier</button></div>'+(D.length?D.map(r=>`<div class=card><b>${esc(r.title)}</b> <span class=mu>${esc(r.cat)}${r.date?' · '+fr(r.date):''}</span>${r.note?`<div class=mu>${esc(r.note.slice(0,160))}</div>`:''}${actions(r)}</div>`).join(''):'<p class=mu>Contrats, fiches de paie, avis d\'impôts, factures : prends-les en photo, donne-leur un titre, retrouve-les avec la recherche de l\'accueil.</p>')}
function sView(){return '<h2>Protection</h2>'+(CFG.mode==='pw'?'<div class="card ok">Chiffrement AES-256-GCM actif. La clé est dérivée de ton mot de passe et n\'est jamais stockée.</div><div class=row><button class=ghost data-a=lock>Verrouiller maintenant</button><button class=ghost data-a=chpw>Changer le mot de passe</button></div>':'<div class="card wr">Données non chiffrées sur cet appareil.</div><form id=ep><label>Nouveau mot de passe (12 caractères min.)<input type=password id=np autocomplete=new-password></label><p class=warn>Mot de passe perdu = données perdues. Aucune récupération n\'est possible.</p><p class=err id=er></p><button class=pri>Activer le chiffrement</button></form>')+
 '<h2>Sauvegarde</h2><p class=mu>Tout reste dans ce navigateur. Si tu vides les données du navigateur ou changes de téléphone, il te faut une sauvegarde.</p><div class=row><button class=pri data-a=exp>Exporter une sauvegarde</button><button class=ghost data-a=imp>Importer</button></div><input type=file id=imf accept=".json" hidden>'+
 '<h2>Zone sensible</h2><div class=row><button class=ghost data-a=wipe>Tout effacer de cet appareil</button></div><h2>À savoir</h2><p class=mu>Cette version ne lit pas encore les photos : tu saisis les infos clés et tu colles le texte de ton contrat. Aucune donnée ne quitte l\'appareil.</p>'}
const KEYHOLE='<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 3.5a5 5 0 0 0-2.3 9.4L8.5 21h7l-1.2-8.1A5 5 0 0 0 12 3.5z"/></svg>';
const ICONS={home:'<path d="M3 11l9-8 9 8M5 10v10h14V10"/>',g:'<path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z"/><path d="M9 12l2 2 4-4"/>',v:'<path d="M3 16v-4l2-5h14l2 5v4zM3 16v2h3v-2M18 16v2h3v-2M5 12h14"/>',h:'<path d="M4 20V10l8-6 8 6v10zM10 20v-6h4v6"/>',d:'<path d="M6 3h8l4 4v14H6zM14 3v4h4M9 12h6M9 16h6"/>',s:'<circle cx="8" cy="12" r="4"/><path d="M12 12h9M18 12v3M21 12v2"/>'};
const hero=t=>`<div class=hero><div class=mark>${KEYHOLE}</div><h1>Sous Clé</h1><p class=mu>${t}</p></div>`;
function render(){const v={home:homeV,g:gView,v:vView,h:hView,d:dView,s:sView}[tab];
 $('#app').innerHTML=`<header><div class=brand>${KEYHOLE}<h1>Sous Clé</h1></div><span class="pill${CFG.mode==='pw'?'':' bad'}">${CFG.mode==='pw'?'Chiffré':'Non protégé'}</span></header><main>${v()}</main><nav>${TABS.map(([k,l])=>`<button class="${k===tab?'on':''}" data-a=tab data-t=${k}><svg viewBox="0 0 24 24" aria-hidden="true">${ICONS[k]}</svg><span>${l}</span></button>`).join('')}</nav>`}
/* ---------- écrans d'entrée ---------- */
function setup(){$('#app').innerHTML='<div class=center>'+hero('Tes papiers restent sous clé. Rien n\'est envoyé nulle part.')+'<form id=sf><label>Mot de passe (12 caractères min.)<input type=password id=p1 autocomplete=new-password></label><label>Confirme le mot de passe<input type=password id=p2 autocomplete=new-password></label><p class=warn>Mot de passe perdu = données perdues. Personne ne peut les récupérer. Fais des sauvegardes.</p><p class=mu>Astuce : une phrase de 4 ou 5 mots est plus solide et plus facile à retenir.</p><p class=err id=er></p><button class=pri>Créer mon coffre chiffré</button></form></div>';
 $('#sf').onsubmit=async e=>{e.preventDefault();const p=$('#p1').value;if(p.length<12)return $('#er').textContent='12 caractères minimum.';if(p!==$('#p2').value)return $('#er').textContent='Les deux mots de passe sont différents.';await enablePw(p);render()};
}
function lockScreen(){$('#app').innerHTML='<div class=center>'+hero('Saisis ton mot de passe pour ouvrir le coffre.')+'<form id=lf><label>Mot de passe<input type=password id=lp autocomplete=current-password></label><p class=err id=er></p><button class=pri>Ouvrir</button></form></div>';
 $('#lf').onsubmit=async e=>{e.preventDefault();const er=$('#er'),n=+localStorage.getItem('fa')||0,w=(+localStorage.getItem('ft')||0)-Date.now();if(w>0)return er.textContent='Trop d\'essais. Réessaie dans '+Math.ceil(w/1000)+' s.';er.textContent='';if(await unlock($('#lp').value)){localStorage.removeItem('fa');localStorage.removeItem('ft');return}localStorage.setItem('fa',n+1);if(n+1>=3)localStorage.setItem('ft',Date.now()+Math.min(15e3*2**(n-2),9e5));er.textContent='Mot de passe incorrect.'}}
/* ---------- actions ---------- */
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
 imp:()=>$('#imf').click(),
 chpw:()=>{const m=document.createElement('div');m.className='modal';m.innerHTML='<form class=sheet><h3>Changer le mot de passe</h3><label>Actuel<input type=password name=o autocomplete=current-password></label><label>Nouveau (12 caractères min.)<input type=password name=n autocomplete=new-password></label><label>Confirme<input type=password name=c autocomplete=new-password></label><p class=warn>Exporte une sauvegarde avant, et ne ferme pas l\'app pendant le changement.</p><p class=err id=er></p><div class=row><button type=button class=ghost>Fermer</button><button class=pri>Changer</button></div></form>';m.querySelector('.ghost').onclick=()=>m.remove();m.querySelector('form').onsubmit=async e=>{e.preventDefault();const f=new FormData(e.target);if(f.get('n').length<12)return $('#er').textContent='12 caractères minimum.';if(f.get('n')!==f.get('c'))return $('#er').textContent='Les deux saisies sont différentes.';$('#er').textContent='Chiffrement en cours…';$('#er').textContent=await changePw(f.get('o'),f.get('n'))?'Mot de passe changé.':'Mot de passe actuel incorrect.'};document.body.append(m)},
 wipe:async()=>{if(!confirm('Effacer définitivement tous les papiers de cet appareil ? Sans sauvegarde, c\'est irréversible.'))return;if(prompt('Tape EFFACER pour confirmer.')!=='EFFACER')return;db.close();await new Promise(r=>{const x=indexedDB.deleteDatabase('rtvem');x.onsuccess=x.onerror=x.onblocked=r});localStorage.clear();location.reload()}};
async function importFile(f){if(!f)return;try{const o=JSON.parse(await f.text(),(k,v)=>v&&v.__b!==undefined?unb64(v.__b):v);if(!o.cfg||!o.recs)throw 0;
 if(!confirm('Remplacer toutes les données actuelles par cette sauvegarde ?'))return;
 for(const s of ['recs','blobs','meta'])await tx(s,'readwrite',x=>x.clear());
 for(const r of o.recs)await iput('recs',r.id,r);for(const b of o.blobs)await iput('blobs',b.id,b);await iput('meta','cfg',o.cfg);location.reload()}catch(e){alert('Fichier de sauvegarde invalide.')}}
document.addEventListener('click',e=>{last=Date.now();const t=e.target.closest('[data-a]');if(t&&act[t.dataset.a]){e.preventDefault();act[t.dataset.a](t.dataset)}});
document.addEventListener('keydown',()=>last=Date.now());
document.addEventListener('input',e=>{if(e.target.id==='q'){q=e.target.value;$('#hm').innerHTML=homeBody()}});
document.addEventListener('change',async e=>{const t=e.target;
 if(t.dataset.k&&t.type==='checkbox'){const h=house();h.owned={...h.owned,[t.dataset.k]:t.checked};await save(h)}
 if(t.id==='ct'){const h=house();h.text=t.value;await save(h)}
 if(t.id==='imf')importFile(t.files[0])});
document.addEventListener('submit',async e=>{if(e.target.id==='ep'){e.preventDefault();const p=$('#np').value;if(p.length<12)return $('#er').textContent='12 caractères minimum.';await enablePw(p);render()}});
setInterval(()=>{if(CFG&&CFG.mode==='pw'&&KEY&&Date.now()-last>3e5)lock()},15000);
let hid=0;document.addEventListener('visibilitychange',()=>{if(document.hidden)hid=Date.now();else if(hid&&CFG&&CFG.mode==='pw'&&KEY&&Date.now()-hid>6e4)lock()});
if('serviceWorker' in navigator)navigator.serviceWorker.register('sw.js').catch(()=>{});
(async()=>{db=await idb();CFG=await iget('meta','cfg');if(!CFG)return setup();if(CFG.mode==='none'){await load();return render()}lockScreen()})();
