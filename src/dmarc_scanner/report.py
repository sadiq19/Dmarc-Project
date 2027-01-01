import base64
import hashlib
import json
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path


PAGE = """<!doctype html>
<html lang="no">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-__SCRIPT_HASH__'; base-uri 'none'; form-action 'none'">
<title>Dmarc-Project | Lokal rapport</title>
<style>
:root{color-scheme:light;--ink:#172821;--muted:#66736d;--paper:#f5f6f1;--panel:#fff;--line:#e1e6df;--green:#126c50;--green-bg:#e8f4ee;--amber:#9a5c08;--amber-bg:#fff3dc;--red:#a33832;--red-bg:#fbeceb;--blue:#285a72;--blue-bg:#eaf2f6;--shadow:0 12px 32px #263b2d0b}
*{box-sizing:border-box}body{margin:0;background:var(--paper);color:var(--ink);font:15px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif}a{color:inherit}.shell{max-width:1180px;margin:auto;padding:0 28px}.topbar{border-bottom:1px solid var(--line);background:#ffffffd9}.topbar-inner{height:68px;display:flex;align-items:center;justify-content:space-between}.brand{display:flex;align-items:center;gap:11px;font-weight:750;letter-spacing:-.03em}.mark{width:30px;height:30px;border-radius:9px;background:var(--green);display:grid;place-items:center;color:#fff;font-size:15px}.local{font-size:12px;color:var(--muted);border:1px solid var(--line);padding:5px 10px;border-radius:99px}.hero{padding:42px 0 25px;display:grid;grid-template-columns:1fr auto;align-items:end;gap:28px}.eyebrow{color:var(--green);text-transform:uppercase;letter-spacing:.13em;font-weight:750;font-size:11px}.hero h1{font-size:clamp(28px,4vw,43px);line-height:1.08;letter-spacing:-.045em;margin:8px 0 11px}.hero p{margin:0;max-width:720px;color:var(--muted)}.updated{font-size:12px;color:var(--muted);text-align:right}.stats{display:grid;grid-template-columns:repeat(4,1fr);gap:13px;margin:9px 0 24px}.stat,.panel{background:var(--panel);border:1px solid var(--line);border-radius:15px;box-shadow:var(--shadow)}.stat{padding:17px 19px}.stat-label{font-size:12px;color:var(--muted)}.stat-value{font-size:25px;letter-spacing:-.04em;font-weight:750;margin-top:3px}.stat-note{font-size:11px;color:var(--muted);margin-top:2px}.layout{display:grid;grid-template-columns:285px minmax(0,1fr);gap:16px;align-items:start}.panel{padding:20px}.panel h2{font-size:18px;letter-spacing:-.025em;margin:0 0 13px}.history-head{display:flex;justify-content:space-between;align-items:center}.count{font-size:11px;color:var(--muted)}.scan-list{display:grid;gap:7px;max-height:590px;overflow:auto}.scan-item{border:1px solid var(--line);background:#fff;text-align:left;border-radius:11px;padding:12px;cursor:pointer;color:var(--ink);font:inherit}.scan-item:hover,.scan-item.active{border-color:#82b5a1;background:#f1f8f4}.scan-domain{font-weight:700;word-break:break-all}.scan-meta{font-size:11px;color:var(--muted);margin-top:3px;display:flex;justify-content:space-between;gap:8px;flex-wrap:wrap;align-items:center}.pill{font-size:10px;font-weight:750;border-radius:99px;padding:3px 8px;white-space:nowrap}.pass{background:var(--green-bg);color:var(--green)}.warning{background:var(--amber-bg);color:var(--amber)}.fail{background:var(--red-bg);color:var(--red)}.not_checked,.incomplete{background:var(--blue-bg);color:var(--blue)}.detail{min-width:0}.detail-head{display:flex;justify-content:space-between;gap:15px;align-items:flex-start;margin-bottom:16px}.detail-head h2{font-size:25px;margin:2px 0 3px;letter-spacing:-.04em;word-break:break-word}.subtle{font-size:12px;color:var(--muted)}.coverage{background:var(--blue-bg);color:var(--blue);padding:8px 11px;border-radius:10px;font-size:12px;font-weight:650;max-width:210px}.checks{display:grid;gap:11px}.check{border:1px solid var(--line);border-radius:13px;padding:16px}.check-top{display:flex;align-items:center;justify-content:space-between;gap:10px}.check-top h3{margin:0;font-size:14px;letter-spacing:.02em}.record{margin:12px 0 0;padding:11px 12px;border-radius:9px;background:#f4f6f3;border:1px solid #e8ece7;color:#36453d;font:12px/1.5 ui-monospace,SFMono-Regular,Menlo,monospace;overflow-wrap:anywhere;white-space:pre-wrap}.finding{padding:12px 0;border-top:1px solid var(--line);margin-top:12px}.finding-title{display:flex;align-items:center;gap:8px;font-weight:700;font-size:13px}.severity{font-size:10px;text-transform:uppercase;letter-spacing:.06em;font-weight:800}.finding p{margin:5px 0;color:var(--muted);font-size:13px}.finding .action{color:var(--ink)}.empty{color:var(--muted);font-size:13px;padding:15px 3px}.section{margin-top:16px}.section p{color:var(--muted);font-size:13px;margin:7px 0}.two-col{display:grid;grid-template-columns:1fr 1fr;gap:12px}.note{border-left:3px solid var(--blue);background:#f1f6f8;padding:12px 14px;border-radius:0 9px 9px 0;color:#435b65;font-size:12px}.method{display:grid;grid-template-columns:repeat(3,1fr);gap:10px;margin-top:13px}.method-card{background:#f7f8f5;border:1px solid var(--line);border-radius:10px;padding:13px}.method-card strong{display:block;font-size:12px;margin-bottom:4px}.method-card span{font-size:11px;color:var(--muted)}.footer{margin:24px 0 35px;padding-top:14px;border-top:1px solid var(--line);display:flex;justify-content:space-between;gap:15px;color:var(--muted);font-size:11px}.footer strong{color:var(--ink)}.empty-page{padding:44px;text-align:center;color:var(--muted)}@media(max-width:850px){.layout{grid-template-columns:1fr}.scan-list{max-height:220px}.hero{grid-template-columns:1fr}.updated{text-align:left}.stats{grid-template-columns:repeat(2,1fr)}}@media(max-width:540px){.shell{padding:0 15px}.stats{gap:8px}.stat{padding:13px}.stat-value{font-size:21px}.panel{padding:15px}.two-col,.method{grid-template-columns:1fr}.detail-head{display:block}.coverage{margin-top:10px;max-width:none}.footer{display:block}.footer span{display:block;margin:4px 0}}@media print{body{background:#fff}.shell{max-width:none;padding:0}.topbar,.scan-list,.local{display:none!important}.layout{display:block}.panel,.stat{box-shadow:none;break-inside:avoid}.history{display:none}.checks{grid-template-columns:1fr 1fr}.hero{padding-top:10px}}
</style>
</head>
<body>
<header class="topbar"><div class="shell topbar-inner"><div class="brand"><span class="mark">D</span><span>Dmarc-Project</span></div><span class="local">LOKAL RAPPORT · INGEN EKSTERNE RESSURSER</span></div></header>
<main class="shell">
<section class="hero"><div><div class="eyebrow">E-postautentisering · DNS-kontroller</div><h1>Skannerapport</h1><p>Oversikt over lagrede skanninger av SPF, DKIM og DMARC. Rapporten beskriver observerte DNS-data og praktiske sikringstiltak — ikke en garanti for at et domene er sikkert.</p></div><div class="updated" id="updated"></div></section>
<section class="stats" id="stats"></section>
<section class="panel section"><h2>Prosjektstatus</h2><div class="method"><div class="method-card"><strong>Skanner implementert</strong><span>CLI som kontrollerer SPF og DMARC, og DKIM når selector oppgis. Hvert resultat viser DNS-posten, funnene og regelen bak.</span></div><div class="method-card"><strong>Lokal historikk</strong><span>Hver ny skanning arkiveres automatisk og vises i denne siden. Bruk --no-report for skanninger som ikke skal lagres.</span></div><div class="method-card"><strong>Verifisert</strong><span>Automatiserte tester dekker domenekontroll, funn, arkivering og sikker HTML-visning. README viser hva som er testet mot ekte domener. Historikken viser arkiverte data, ikke alle tidligere manuelle kjøringer.</span></div></div><p>Skanninger som ble kjørt før lokal arkivering ble lagt til, er ikke automatisk tilgjengelige. Poster i historikken er nye DNS-observasjoner fra tidspunktet som står ved hver kjøring.</p></section>
<div class="layout"><aside class="panel history"><div class="history-head"><h2>Skanningshistorikk</h2><span class="count" id="history-count"></span></div><div class="scan-list" id="scan-list"></div></aside>
<div class="detail">
<section class="panel" id="scan-detail"></section>
<section class="panel section"><h2>Hva rapporten betyr</h2><div class="two-col"><div><p><strong>SPF</strong> angir hvilke avsendere et domene autoriserer. En permissiv eller manglende SPF-policy kan gjøre det lettere å sende e-post som ser ut til å komme fra domenet.</p><p><strong>DKIM</strong> bruker en DNS-publisert offentlig nøkkel for å kontrollere en digital signatur. Denne skanneren sjekker bare selector-navn du oppgir; den finner dem ikke automatisk.</p></div><div><p><strong>DMARC</strong> knytter SPF/DKIM-kontroller til synlig avsenderdomene og forteller mottakere hvordan feil skal håndteres: overvåking (<code>none</code>), karantene eller avvisning.</p><p><strong>SPF/DKIM-alignment</strong> er viktig: en gyldig SPF eller DKIM-post alene beskytter ikke synlig avsender hvis autentisert domene ikke samsvarer etter DMARC-reglene.</p></div></div><div class="note"><strong>Underdomener:</strong> Hvis det ikke finnes en DMARC-post på det skannede navnet, leter skanneren etter policyen på domenene over, slik RFC 9989 beskriver, og bruker eventuelt <code>sp</code>-verdien. Sjekk detaljene i funnet for å se hvilket domene policyen kom fra.</div></section>
<section class="panel section"><h2>Metode, avgrensning og personvern</h2><div class="method"><div class="method-card"><strong>Hva ble undersøkt</strong><span>Offentlige DNS TXT-poster for SPF, DMARC og oppgitte DKIM-selectors.</span></div><div class="method-card"><strong>Hva ble ikke gjort</strong><span>Ingen e-post ble sendt. Ingen innlogging, aktiv sårbarhetstesting eller utnyttelse ble forsøkt.</span></div><div class="method-card"><strong>Score og dekning</strong><span>Poengsummen er en enkel intern indikator, ikke en sertifisert risikomodell. «Ukjent» betyr at noe ikke kunne sjekkes. Det er aldri bestått, og et oppslag som feiler, gir ingen poeng.</span></div></div><p>SPF-kontrollen følger tilgjengelige include- og redirect-referanser, men makrobaserte referanser kan ikke evalueres uten en konkret e-post. DKIM-kontrollen vurderer publisert nøkkelmateriale for oppgitte selectors; den verifiserer ikke faktiske e-postsignaturer eller nøkkelbruk. DNS kan endres etter at skanningen ble kjørt.</p><p>Domenenavn og funn lagres lokalt i <code>reports/scans.json</code> og denne siden i <code>reports/index.html</code>. Skanningsspørringene sendes til den valgte DNS-resolveren. Ikke skann konfidensielle domenelister med offentlig resolver uten å vurdere databehandlingen.</p></section>
</div></div>
<footer class="footer"><span><strong>Dmarc-Project</strong> · Lokal, statisk rapport · Oppdateres ved hver skanning</span><span>Del eller publiser ikke rapporten uten å vurdere domenedataene i den.</span></footer>
</main>
<script id="scan-data" type="application/json">__SCAN_DATA__</script>
<script>
const scans=JSON.parse(document.getElementById("scan-data").textContent);
const descriptions={
SPF_MISSING:["Ingen SPF-post", "Mottakere kan ikke se hvilke servere som har lov til å sende for domenet.", "Kartlegg alle tjenester som sender for domenet. Publiser så én SPF-post som slutter med ~all eller -all."],
SPF_RECORD_INVALID:["SPF-posten kan ikke leses", "Posten ligner på SPF, men starter feil. Mottakere ser bort fra den.", "Start posten med v=spf1 og et mellomrom."],
SPF_MULTIPLE:["Flere SPF-poster", "Flere SPF-poster på samme navn gir permanent feil hos mottakere.", "Slå sammen postene til én."],
SPF_ALL_MISSING:["SPF mangler avslutning", "Uten all blir ukjente avsendere behandlet som nøytrale.", "Avslutt posten med ~all eller -all når alle lovlige avsendere er med."],
SPF_ALL_PERMISSIVE:["SPF godkjenner alle avsendere", "Hvem som helst kan sende e-post som består SPF for domenet.", "Fjern delen som godkjenner alle, og list opp de lovlige avsenderne."],
SPF_ALL_NEUTRAL:["SPF gir nøytralt svar", "?all gir mottakere lite grunnlag for å stoppe ukjente avsendere.", "Bytt til ~all, og deretter -all når alle lovlige avsendere er med."],
SPF_DNS_LOOKUP_LIMIT:["For mange DNS-oppslag i SPF", "Grensen er 10 oppslag, talt gjennom alle include og redirect. Over grensen gir SPF permanent feil.", "Fjern include-deler som ikke er i bruk."],
SPF_VOID_LOOKUPS:["SPF viser til navn uten adresse", "Mer enn to slike navn kan gi permanent feil.", "Fjern navn som ikke lenger finnes."],
SPF_MX_LIMIT:["For mange e-postservere i SPF", "mx med mer enn 10 servere gir permanent feil.", "Bytt ut mx med adressene til serverne som sender."],
SPF_INCLUDE_INVALID:["SPF viser til et domene uten gyldig SPF", "En slik henvisning gir permanent feil.", "Fjern henvisningen, eller be tjenesten om riktig navn."],
SPF_INCLUDE_UNKNOWN:["En del av SPF kunne ikke sjekkes", "Oppslaget feilet. Det betyr ikke at noe mangler.", "Kjør skanningen på nytt."],
SPF_MACRO:["SPF har en makro", "Denne delen avhenger av hver enkelt e-post og kan ikke følges i en skanning.", "Kontroller denne delen for hånd."],
SPF_SYNTAX:["SPF-posten har en ugyldig del", "Én ugyldig del gjør at hele posten gir permanent feil.", "Rett den ugyldige delen."],
SPF_UNKNOWN:["SPF kunne ikke sjekkes", "Oppslaget feilet. Det betyr ikke at SPF mangler.", "Kjør skanningen på nytt. Feiler den fortsatt, må domenets DNS-servere kontrolleres."],
DMARC_MISSING:["Ingen DMARC-post", "Det finnes ingen policy på domenet eller på domenene over. Mottakere får ingen beskjed om å stoppe forfalsket e-post.", "Start med p=none og en rua-adresse. Rett lovlige avsendere som feiler, og gå så videre til quarantine og reject."],
DMARC_RECORD_INVALID:["DMARC-posten kan ikke leses", "Posten ligner på DMARC, men starter feil. Mottakere ser bort fra den.", "Start posten med v=DMARC1; og sett p rett etter."],
DMARC_MULTIPLE:["Flere DMARC-poster", "Mottakere ser bort fra alle postene når det er flere på samme navn.", "Behold én post."],
DMARC_DUPLICATE_TAG:["DMARC-posten gjentar en tag", "Mottakere kan se bort fra hele posten.", "Skriv hver tag bare én gang."],
DMARC_POLICY_NONE:["DMARC stopper ingenting", "p=none ber mottakere om bare å rapportere. Forfalsket e-post blir levert.", "Les rapportene, rett lovlige avsendere som feiler, og gå så videre til p=quarantine."],
DMARC_POLICY_QUARANTINE:["DMARC bruker karantene", "Forfalsket e-post går til søppelpost i stedet for å bli avvist.", "Gå til p=reject når rapportene viser at lovlig e-post består."],
DMARC_POLICY_INVALID:["DMARC-policyen er ugyldig", "Mottakere behandler posten som p=none, eller ser bort fra den.", "Sett p, og eventuelt sp og np, til none, quarantine eller reject."],
DMARC_POLICY_MISSING:["DMARC mangler policy", "En post uten p stopper ingenting. Forfalsket e-post blir levert.", "Legg til p=none, p=quarantine eller p=reject rett etter v=DMARC1."],
DMARC_PCT_INVALID:["Ugyldig prosent i DMARC", "pct må være et tall fra 0 til 100.", "Fjern pct. Den nye standarden bruker den ikke."],
DMARC_PCT_PARTIAL:["DMARC gjelder ikke all e-post", "Mottakere som følger den gamle standarden, bruker policyen på bare en del av meldingene.", "Fjern pct når rapportene ser riktige ut. Den nye standarden bruker den ikke."],
DMARC_TEST_MODE:["DMARC er i testmodus", "t=y gjør policyen ett nivå svakere.", "Fjern t=y når rapportene viser at lovlig e-post består."],
DMARC_INHERITED:["Policyen er arvet", "Domenet har ingen egen post og følger policyen til domenet over.", "Ingen endring er nødvendig, med mindre subdomenet trenger en egen policy."],
DMARC_REPORTING_MISSING:["Ingen rapportadresse", "Uten rua ser du ikke hvem som sender e-post i domenets navn.", "Legg til rua=mailto: og en adresse du leser."],
DMARC_REPORTING_INVALID:["Ugyldig rapportadresse", "Mottakere klarer ikke å sende rapporter.", "Skriv adressen som mailto:navn@example.com."],
DMARC_ASPF_INVALID:["Ugyldig aspf", "Mottakere bruker standardverdien r.", "Sett aspf til r eller s, eller fjern den."],
DMARC_ADKIM_INVALID:["Ugyldig adkim", "Mottakere bruker standardverdien r.", "Sett adkim til r eller s, eller fjern den."],
DMARC_UNKNOWN:["DMARC kunne ikke sjekkes", "Oppslaget feilet. Det betyr ikke at DMARC mangler.", "Kjør skanningen på nytt. Feiler den fortsatt, må domenets DNS-servere kontrolleres."],
DKIM_SELECTORS_NOT_PROVIDED:["DKIM er ikke sjekket", "Ingen selektor ble oppgitt, og DNS kan ikke liste dem. Dette er ikke et bestått resultat.", "Finn selektoren hos e-postleverandøren, og skann på nytt med --dkim-selector."],
DKIM_SELECTOR_INVALID:["Selektoren er skrevet feil", "Navnet er ikke et gyldig selektornavn, så det ble ikke slått opp.", "Kontroller skrivemåten."],
DKIM_SELECTOR_MISSING:["Ingen DKIM-post for selektoren", "DNS svarte at nøkkelen ikke finnes på dette navnet.", "Kontroller selektoren hos leverandøren, eller publiser nøkkelen."],
DKIM_RECORD_INVALID:["DKIM-posten er ugyldig", "Mottakere ser bort fra posten.", "Publiser posten nøyaktig slik leverandøren oppgir den."],
DKIM_MULTIPLE:["Flere DKIM-poster for samme selektor", "Standarden sier at resultatet da er udefinert.", "Behold én post for hver selektor."],
DKIM_KEY_REVOKED:["DKIM-nøkkelen er trukket tilbake", "En tom p betyr at nøkkelen ikke lenger gjelder.", "Publiser en ny nøkkel hvis selektoren fortsatt skal brukes."],
DKIM_KEY_INVALID:["DKIM-nøkkelen kan ikke brukes", "Mottakere kan ikke kontrollere signaturer med den.", "Publiser nøkkelen på nytt."],
DKIM_KEY_WEAK:["DKIM-nøkkelen er kort", "RSA-nøkler bør ha minst 2048 bit. Nøkler under 1024 bit blir ikke godtatt.", "Bytt til en RSA-nøkkel på 2048 bit."],
DKIM_KEY_UNKNOWN:["Ukjent type DKIM-nøkkel", "Mottakere ser bort fra nøkkeltyper de ikke kjenner.", "Kontroller nøkkeltypen med leverandøren."],
DKIM_UNKNOWN:["DKIM kunne ikke sjekkes", "Oppslaget feilet. Det betyr ikke at nøkkelen mangler.", "Kjør skanningen på nytt."]
};
const labels={pass:"Bestått",warning:"Merknad",fail:"Ikke bestått",not_checked:"Ikke kontrollert"};
const states={found:"Funnet",missing:"Mangler",invalid:"Ugyldig",unknown:"Ukjent"};
const outcomes={domain_not_found:"Domenet finnes ikke",invalid_input:"Ugyldig domenenavn",unknown:"Ukjent"};
const risks={low:["Lav risiko","DMARC ber mottakere stoppe forfalsket e-post fra domenet."],medium:["Middels risiko","DMARC stopper mye, men oppsettet har en svakhet."],high:["Høy risiko","Forfalsket e-post fra domenet kan bli levert."],unknown:["Ukjent risiko","Noe kunne ikke sjekkes, så risikoen kan ikke fastslås."]};
const colors={low:"pass",medium:"warning",high:"fail"};
const sev={high:"Høy",medium:"Middels",low:"Lav",info:"Info"};
function el(tag,cls,text){const n=document.createElement(tag);if(cls)n.className=cls;if(text!==undefined)n.textContent=text;return n}
function dateLabel(value){if(!value)return "Ukjent tidspunkt";const d=new Date(value);return Number.isNaN(d.getTime())?value:d.toLocaleString("no-NO",{dateStyle:"medium",timeStyle:"short"})}
function failed(scan){return scan.state!==undefined&&scan.state!=="ok"}
function stateOf(check){return check.state||(check.status==="not_checked"?"unknown":"")}
function missingChecks(scan){return Object.values(scan.checks||{}).filter(c=>stateOf(c)==="unknown").length}
function riskLabel(scan){return failed(scan)?(outcomes[scan.state]||scan.state):(risks[scan.risk_level]?.[0]||scan.risk_level||"Ukjent")}
function riskColor(scan){return failed(scan)?"not_checked":(colors[scan.risk_level]||"not_checked")}
function scoreLabel(scan){return typeof scan.risk_score==="number"?scan.risk_score+"/100":"Ingen poeng"}
function renderStats(){
 const host=document.getElementById("stats");host.replaceChildren();
 const latest=scans[scans.length-1];
 const domains=new Set(scans.map(x=>x.domain)).size;
 const open=scans.reduce((sum,s)=>sum+Object.values(s.checks||{}).reduce((n,c)=>n+(c.findings||[]).filter(f=>f.severity==="high").length,0),0);
 const items=[["Arkiverte skanninger",String(scans.length),"Hver kjøring lagres lokalt"],["Unike domener",String(domains),"I denne lokale historikken"],["Siste score",latest?scoreLabel(latest):"—",latest?riskLabel(latest):"Ingen skanninger ennå"],["Høy-alvorlige funn",String(open),"Summerte funn i arkivet"]];
 for(const [a,b,c] of items){const card=el("div","stat");card.append(el("div","stat-label",a),el("div","stat-value",b),el("div","stat-note",c));host.append(card)}
 document.getElementById("updated").textContent=latest?"Sist oppdatert "+dateLabel(latest.scanned_at):"Ingen skanninger lagret ennå";
}
function buildHistory(){
 const host=document.getElementById("scan-list");host.replaceChildren();
 document.getElementById("history-count").textContent=scans.length+" kjøringer";
 if(!scans.length){host.append(el("div","empty","Ingen skanninger i arkivet. Kjør skanneren for å begynne."));return}
 [...scans].reverse().forEach((scan,reverseIndex)=>{const index=scans.length-1-reverseIndex;const button=el("button","scan-item"+(index===scans.length-1?" active":""));button.type="button";button.dataset.index=String(index);button.append(el("div","scan-domain",scan.domain));const meta=el("div","scan-meta");meta.append(el("span","",dateLabel(scan.scanned_at)),el("span","pill "+riskColor(scan),riskLabel(scan)+(missingChecks(scan)?" · delvis sjekket":"")));button.append(meta);button.addEventListener("click",()=>{document.querySelectorAll(".scan-item").forEach(x=>x.classList.remove("active"));button.classList.add("active");renderDetail(index)});host.append(button)});
}
function findingNode(finding){
 const box=el("div","finding");const head=el("div","finding-title");const detail=descriptions[finding.code];
 head.append(el("span","severity "+(finding.severity||"info"),sev[finding.severity]||finding.severity||"Info"),el("span","",detail?detail[0]:(finding.code||"Funn")));box.append(head);
 if(detail)box.append(el("p","",detail[1]));
 box.append(el("p","","Fra skanneren: "+(finding.message||"")));
 if(finding.rule)box.append(el("p","","Regel: "+finding.rule));
 if(detail){const action=el("p","action");action.append(el("strong","","Anbefalt tiltak: "),document.createTextNode(detail[2]));box.append(action)}
 return box
}
function renderDetail(index){
 const scan=scans[index];const host=document.getElementById("scan-detail");host.replaceChildren();
 if(!scan){host.append(el("div","empty","Ingen skanningsdata å vise."));return}
 const head=el("div","detail-head");const title=el("div");title.append(el("div","eyebrow","Skanningsresultat"),el("h2","",scan.domain||"(tomt navn)"));
 if(scan.input!==undefined&&scan.input!==scan.domain)title.append(el("div","subtle","Skrevet inn som: "+scan.input));
 title.append(el("div","subtle","Kjørt "+dateLabel(scan.scanned_at)+" · Resolver "+(scan.resolver||"ukjent")));head.append(title);host.append(head);
 const verdict=el("div","note");verdict.append(el("strong","",riskLabel(scan)+". "));
 if(failed(scan)){verdict.append(document.createTextNode("Ingen resultater. Årsak fra skanneren: "+(scan.reason||"ikke oppgitt")));host.append(verdict);return}
 verdict.append(document.createTextNode((risks[scan.risk_level]?.[1]||"")+" Poeng: "+scoreLabel(scan)+"."));host.append(verdict);
 const unchecked=Object.entries(scan.checks||{}).filter(([,c])=>stateOf(c)==="unknown").map(([name])=>name.toUpperCase());
 if(unchecked.length)host.append(el("p","subtle","Ikke fullstendig: "+unchecked.join(", ")+" er ukjent, og regnes verken som bestått eller manglende."));
 const checks=el("div","checks");
 for(const [name,check] of Object.entries(scan.checks||{})){
  const card=el("article","check");const top=el("div","check-top");const state=stateOf(check);
  top.append(el("h3","",name.toUpperCase()),el("span","pill "+check.status,state==="found"||!state?(state?"Funnet · ":"")+(labels[check.status]||check.status):states[state]||state));card.append(top);
  if(check.record)card.append(el("div","record",check.record));
  if(check.findings?.length)check.findings.forEach(f=>card.append(findingNode(f)));else card.append(el("p","subtle","Ingen merknader."));
  checks.append(card);
 }
 host.append(checks);
}
document.getElementById("history-count").textContent=scans.length+" kjøringer";
renderStats();buildHistory();renderDetail(scans.length-1);
</script>
</body>
</html>
"""


def _atomic_write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary_path = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=path.parent, prefix=f".{path.name}.",
            delete=False,
        ) as temporary:
            temporary_path = Path(temporary.name)
            os.chmod(temporary_path, 0o600)
            temporary.write(content)
            temporary.flush()
            os.fsync(temporary.fileno())
        os.replace(temporary_path, path)
        os.chmod(path, 0o600)
    finally:
        if temporary_path is not None and temporary_path.exists():
            temporary_path.unlink()


def _safe_json(value: object) -> str:
    return (
        json.dumps(value, ensure_ascii=False)
        .replace("&", "\\u0026")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def render_page(scans: list[dict]) -> str:
    """Build the page. Its security policy allows only the page's own script."""
    script = PAGE.rpartition("<script>")[2].partition("</script>")[0]
    digest = base64.b64encode(hashlib.sha256(script.encode()).digest()).decode()
    return PAGE.replace("__SCRIPT_HASH__", digest).replace("__SCAN_DATA__", _safe_json(scans))


def archive_scans(results: list[dict], report_dir: Path = Path("reports")) -> Path:
    archive_path = report_dir / "scans.json"
    page_path = report_dir / "index.html"
    if archive_path.exists():
        existing = json.loads(archive_path.read_text(encoding="utf-8"))
        if not isinstance(existing, list) or any(not isinstance(item, dict) for item in existing):
            raise ValueError(f"Invalid scan archive format: {archive_path}")
    else:
        existing = []

    timestamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
    archived = [dict(result, scanned_at=timestamp) for result in results]
    all_scans = existing + archived
    _atomic_write(archive_path, json.dumps(all_scans, indent=2, ensure_ascii=False) + "\n")
    _atomic_write(page_path, render_page(all_scans))
    return page_path
