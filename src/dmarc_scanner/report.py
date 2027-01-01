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
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>Dmarc-Project | Lokal rapport</title>
<style>
:root{color-scheme:light;--ink:#172821;--muted:#66736d;--paper:#f5f6f1;--panel:#fff;--line:#e1e6df;--green:#126c50;--green-bg:#e8f4ee;--amber:#9a5c08;--amber-bg:#fff3dc;--red:#a33832;--red-bg:#fbeceb;--blue:#285a72;--blue-bg:#eaf2f6;--shadow:0 12px 32px #263b2d0b}
*{box-sizing:border-box}body{margin:0;background:var(--paper);color:var(--ink);font:15px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif}a{color:inherit}.shell{max-width:1180px;margin:auto;padding:0 28px}.topbar{border-bottom:1px solid var(--line);background:#ffffffd9}.topbar-inner{height:68px;display:flex;align-items:center;justify-content:space-between}.brand{display:flex;align-items:center;gap:11px;font-weight:750;letter-spacing:-.03em}.mark{width:30px;height:30px;border-radius:9px;background:var(--green);display:grid;place-items:center;color:#fff;font-size:15px}.local{font-size:12px;color:var(--muted);border:1px solid var(--line);padding:5px 10px;border-radius:99px}.hero{padding:42px 0 25px;display:grid;grid-template-columns:1fr auto;align-items:end;gap:28px}.eyebrow{color:var(--green);text-transform:uppercase;letter-spacing:.13em;font-weight:750;font-size:11px}.hero h1{font-size:clamp(28px,4vw,43px);line-height:1.08;letter-spacing:-.045em;margin:8px 0 11px}.hero p{margin:0;max-width:720px;color:var(--muted)}.updated{font-size:12px;color:var(--muted);text-align:right}.stats{display:grid;grid-template-columns:repeat(4,1fr);gap:13px;margin:9px 0 24px}.stat,.panel{background:var(--panel);border:1px solid var(--line);border-radius:15px;box-shadow:var(--shadow)}.stat{padding:17px 19px}.stat-label{font-size:12px;color:var(--muted)}.stat-value{font-size:25px;letter-spacing:-.04em;font-weight:750;margin-top:3px}.stat-note{font-size:11px;color:var(--muted);margin-top:2px}.layout{display:grid;grid-template-columns:285px minmax(0,1fr);gap:16px;align-items:start}.panel{padding:20px}.panel h2{font-size:18px;letter-spacing:-.025em;margin:0 0 13px}.history-head{display:flex;justify-content:space-between;align-items:center}.count{font-size:11px;color:var(--muted)}.scan-list{display:grid;gap:7px;max-height:590px;overflow:auto}.scan-item{border:1px solid var(--line);background:#fff;text-align:left;border-radius:11px;padding:12px;cursor:pointer;color:var(--ink);font:inherit}.scan-item:hover,.scan-item.active{border-color:#82b5a1;background:#f1f8f4}.scan-domain{font-weight:700;word-break:break-all}.scan-meta{font-size:11px;color:var(--muted);margin-top:3px;display:flex;justify-content:space-between;gap:8px}.pill{font-size:10px;font-weight:750;border-radius:99px;padding:3px 8px;white-space:nowrap}.pass{background:var(--green-bg);color:var(--green)}.warning{background:var(--amber-bg);color:var(--amber)}.fail{background:var(--red-bg);color:var(--red)}.not_checked,.incomplete{background:var(--blue-bg);color:var(--blue)}.detail{min-width:0}.detail-head{display:flex;justify-content:space-between;gap:15px;align-items:flex-start;margin-bottom:16px}.detail-head h2{font-size:25px;margin:2px 0 3px;letter-spacing:-.04em;word-break:break-word}.subtle{font-size:12px;color:var(--muted)}.coverage{background:var(--blue-bg);color:var(--blue);padding:8px 11px;border-radius:10px;font-size:12px;font-weight:650;max-width:210px}.checks{display:grid;gap:11px}.check{border:1px solid var(--line);border-radius:13px;padding:16px}.check-top{display:flex;align-items:center;justify-content:space-between;gap:10px}.check-top h3{margin:0;font-size:14px;letter-spacing:.02em}.record{margin:12px 0 0;padding:11px 12px;border-radius:9px;background:#f4f6f3;border:1px solid #e8ece7;color:#36453d;font:12px/1.5 ui-monospace,SFMono-Regular,Menlo,monospace;overflow-wrap:anywhere;white-space:pre-wrap}.finding{padding:12px 0;border-top:1px solid var(--line);margin-top:12px}.finding-title{display:flex;align-items:center;gap:8px;font-weight:700;font-size:13px}.severity{font-size:10px;text-transform:uppercase;letter-spacing:.06em;font-weight:800}.finding p{margin:5px 0;color:var(--muted);font-size:13px}.finding .action{color:var(--ink)}.empty{color:var(--muted);font-size:13px;padding:15px 3px}.section{margin-top:16px}.section p{color:var(--muted);font-size:13px;margin:7px 0}.two-col{display:grid;grid-template-columns:1fr 1fr;gap:12px}.note{border-left:3px solid var(--blue);background:#f1f6f8;padding:12px 14px;border-radius:0 9px 9px 0;color:#435b65;font-size:12px}.method{display:grid;grid-template-columns:repeat(3,1fr);gap:10px;margin-top:13px}.method-card{background:#f7f8f5;border:1px solid var(--line);border-radius:10px;padding:13px}.method-card strong{display:block;font-size:12px;margin-bottom:4px}.method-card span{font-size:11px;color:var(--muted)}.footer{margin:24px 0 35px;padding-top:14px;border-top:1px solid var(--line);display:flex;justify-content:space-between;gap:15px;color:var(--muted);font-size:11px}.footer strong{color:var(--ink)}.empty-page{padding:44px;text-align:center;color:var(--muted)}@media(max-width:850px){.layout{grid-template-columns:1fr}.scan-list{max-height:220px}.hero{grid-template-columns:1fr}.updated{text-align:left}.stats{grid-template-columns:repeat(2,1fr)}}@media(max-width:540px){.shell{padding:0 15px}.stats{gap:8px}.stat{padding:13px}.stat-value{font-size:21px}.panel{padding:15px}.two-col,.method{grid-template-columns:1fr}.detail-head{display:block}.coverage{margin-top:10px;max-width:none}.footer{display:block}.footer span{display:block;margin:4px 0}}@media print{body{background:#fff}.shell{max-width:none;padding:0}.topbar,.scan-list,.local{display:none!important}.layout{display:block}.panel,.stat{box-shadow:none;break-inside:avoid}.history{display:none}.checks{grid-template-columns:1fr 1fr}.hero{padding-top:10px}}
</style>
</head>
<body>
<header class="topbar"><div class="shell topbar-inner"><div class="brand"><span class="mark">D</span><span>Dmarc-Project</span></div><span class="local">LOKAL RAPPORT · INGEN EKSTERNE RESSURSER</span></div></header>
<main class="shell">
<section class="hero"><div><div class="eyebrow">E-postautentisering · DNS-kontroller</div><h1>Skannerapport</h1><p>Oversikt over lagrede skanninger av SPF, DKIM og DMARC. Rapporten beskriver observerte DNS-data og praktiske sikringstiltak — ikke en garanti for at et domene er sikkert.</p></div><div class="updated" id="updated"></div></section>
<section class="stats" id="stats"></section>
<section class="panel section"><h2>Prosjektstatus</h2><div class="method"><div class="method-card"><strong>Skanner implementert</strong><span>CLI som kontrollerer SPF og DMARC, og DKIM når selector oppgis. Resultatene inneholder DNS-poster, funn og en enkel indikator.</span></div><div class="method-card"><strong>Lokal historikk</strong><span>Hver ny skanning arkiveres automatisk og vises i denne siden. Bruk --no-report for skanninger som ikke skal lagres.</span></div><div class="method-card"><strong>Verifisert</strong><span>Automatiserte tester dekker domenekontroll, funn, arkivering og sikker HTML-visning. Historikken viser arkiverte data, ikke alle tidligere manuelle kjøringer.</span></div></div><p>Skanninger som ble kjørt før lokal arkivering ble lagt til, er ikke automatisk tilgjengelige. Poster i historikken er nye DNS-observasjoner fra tidspunktet som står ved hver kjøring.</p></section>
<div class="layout"><aside class="panel history"><div class="history-head"><h2>Skanningshistorikk</h2><span class="count" id="history-count"></span></div><div class="scan-list" id="scan-list"></div></aside>
<div class="detail">
<section class="panel" id="scan-detail"></section>
<section class="panel section"><h2>Hva rapporten betyr</h2><div class="two-col"><div><p><strong>SPF</strong> angir hvilke avsendere et domene autoriserer. En permissiv eller manglende SPF-policy kan gjøre det lettere å sende e-post som ser ut til å komme fra domenet.</p><p><strong>DKIM</strong> bruker en DNS-publisert offentlig nøkkel for å kontrollere en digital signatur. Denne skanneren sjekker bare selector-navn du oppgir; den finner dem ikke automatisk.</p></div><div><p><strong>DMARC</strong> knytter SPF/DKIM-kontroller til synlig avsenderdomene og forteller mottakere hvordan feil skal håndteres: overvåking (<code>none</code>), karantene eller avvisning.</p><p><strong>SPF/DKIM-alignment</strong> er viktig: en gyldig SPF eller DKIM-post alene beskytter ikke synlig avsender hvis autentisert domene ikke samsvarer etter DMARC-reglene.</p></div></div><div class="note"><strong>Underdomener:</strong> Hvis det ikke finnes en DMARC-post på det skannede navnet, leter oppdaterte skanninger etter policy på foreldredomenet og bruker eventuelt <code>sp</code>-verdien for underdomener. Sjekk detaljene i funnet for å se hvilket domene policyen kom fra.</div></section>
<section class="panel section"><h2>Metode, avgrensning og personvern</h2><div class="method"><div class="method-card"><strong>Hva ble undersøkt</strong><span>Offentlige DNS TXT-poster for SPF, DMARC og oppgitte DKIM-selectors.</span></div><div class="method-card"><strong>Hva ble ikke gjort</strong><span>Ingen e-post ble sendt. Ingen innlogging, aktiv sårbarhetstesting eller utnyttelse ble forsøkt.</span></div><div class="method-card"><strong>Score og dekning</strong><span>Poengsummen er en enkel intern indikator, ikke en sertifisert risikomodell. «Ikke kontrollert» betyr ukjent, aldri bestått.</span></div></div><p>SPF-kontrollen følger tilgjengelige include- og redirect-referanser, men makrobaserte referanser kan ikke evalueres uten en konkret e-post. DKIM-kontrollen vurderer publisert nøkkelmateriale for oppgitte selectors; den verifiserer ikke faktiske e-postsignaturer eller nøkkelbruk. DNS kan endres etter at skanningen ble kjørt.</p><p>Domenenavn og funn lagres lokalt i <code>reports/scans.json</code> og denne siden i <code>reports/index.html</code>. Skanningsspørringene sendes til den valgte DNS-resolveren. Ikke skann konfidensielle domenelister med offentlig resolver uten å vurdere databehandlingen.</p></section>
</div></div>
<footer class="footer"><span><strong>Dmarc-Project</strong> · Lokal, statisk rapport · Oppdateres ved hver skanning</span><span>Del eller publiser ikke rapporten uten å vurdere domenedataene i den.</span></footer>
</main>
<script id="scan-data" type="application/json">__SCAN_DATA__</script>
<script>
const scans=JSON.parse(document.getElementById("scan-data").textContent);
const descriptions={
SPF_MISSING:["Ingen SPF-policy funnet","Uautorisert avsendertrafikk kan være vanskeligere å skille fra legitim e-post.","Kartlegg alle godkjente utsendingstjenester. Publiser én SPF-post, test legitim utsending, og avslutt med en avvisende mekanisme som -all når avsenderlisten er komplett."],
SPF_MULTIPLE:["Flere SPF-poster","Flere SPF-poster på samme navn gir SPF permerror hos mottakere.","Slå sammen autoriserte avsendere til én SPF-post. Test alle utsendingstjenester før du fjerner poster."],
SPF_ALL_MISSING:["SPF mangler en all-mekanisme","Posten spesifiserer ikke hva mottakere skal gjøre med avsendere som ikke matcher.","Gjennomgå hele SPF-kjeden og sett en bevisst avslutning. Bruk -all først etter at alle legitime avsendere er med."],
SPF_ALL_PERMISSIVE:["SPF tillater alle avsendere","+all gjør at SPF ikke begrenser hvem som kan sende for domenet.","Erstatt den permissive avslutningen med en kontrollert policy. Verifiser alle legitime tjenester før innstramming."],
SPF_ALL_NEUTRAL:["SPF gir et nøytralt resultat","?all gir mottakere lite grunnlag for å avvise ikke-godkjente avsendere.","Etter å ha kartlagt avsendere, velg en tydeligere avslutning; overvåk leveringsfeil under endringen."],
SPF_DNS_LOOKUP_LIMIT:["Mulig SPF-oppslagsgrense","SPF har en grense på 10 DNS-oppslag. Dette funnet er en enkel, ikke-rekursiv indikasjon.","Tell oppslag gjennom alle include- og redirect-kjeder med en SPF-validator. Reduser unødige oppslag uten å fjerne legitime avsendere."],
DMARC_MISSING:["DMARC-post ikke funnet på domenet","Mottakere får ingen DMARC-instruks for dette eksakte domenenavnet. En policy på foreldredomenet kan fortsatt være relevant.","Kontroller først organisasjonsdomenets policy og eventuell sp-tag. Start vanligvis med p=none og rapportering, rett alignment-problemer, og gå deretter kontrollert til quarantine/reject."],
DMARC_MULTIPLE:["Flere DMARC-poster","Flere poster kan gi ugyldig eller uforutsigbar DMARC-behandling.","Sørg for én gyldig DMARC-post på domenenavnet. Kontroller DNS etter endring."],
DMARC_POLICY_NONE:["DMARC er kun i overvåkingsmodus","p=none ber mottakere om ikke å sette falske meldinger i karantene eller avvise dem.","Analyser aggregate-rapporter, identifiser legitime avsendere og rett SPF/DKIM-alignment. Rull gradvis ut quarantine og reject når resultatene er stabile."],
DMARC_POLICY_QUARANTINE:["DMARC bruker karantene","Feiljustert eller uautentisert e-post kan settes i spam/karantene i stedet for å bli avvist.","Bekreft at legitime tjenester består SPF/DKIM og alignment. Vurder reject etter kontrollert overgang og overvåking."],
DMARC_POLICY_INVALID:["DMARC-policy mangler eller er ugyldig","Mottakere kan ikke håndheve den forventede DMARC-policyen.","Rett syntaksen og bruk en av p=none, p=quarantine eller p=reject. Valider posten etter publisering."],
DMARC_PCT_INVALID:["Ugyldig DMARC-prosent","pct må være et heltall mellom 0 og 100.","Sett pct til en gyldig verdi, og verifiser at policy-utrullingen er tilsiktet."],
DMARC_PCT_PARTIAL:["DMARC håndheves bare delvis","En pct under 100 betyr at policyen ikke gjelder alle meldinger.","Når rapporter viser at legitime avsendere er riktig konfigurert, øk pct trinnvis mot 100."],
DMARC_REPORTING_MISSING:["Aggregate-rapportering mangler","Uten rua-rapporter blir det vanskeligere å se hvem som sender for domenet og oppdage feilkonfigurasjoner.","Sett opp en kontrollert aggregate-rapportadresse. Beskytt rapportdata og vurder hvor lenge de lagres."],
DMARC_ASPF_INVALID:["Ugyldig SPF-alignment-tag","En ugyldig aspf-verdi kan gi uventet alignment-behandling.","Bruk r (relaxed) eller s (strict), eller fjern taggen for standard relaxed-modus."],
DMARC_ADKIM_INVALID:["Ugyldig DKIM-alignment-tag","En ugyldig adkim-verdi kan gi uventet alignment-behandling.","Bruk r (relaxed) eller s (strict), eller fjern taggen for standard relaxed-modus."],
DKIM_SELECTORS_NOT_PROVIDED:["DKIM ikke kontrollert","Ingen selector ble oppgitt; dette er ikke et bestått resultat.","Finn selectors i e-postleverandørens konfigurasjon eller autentiserte e-postheadere. Skann hver selector separat."],
DKIM_SELECTOR_INVALID:["Ugyldig DKIM-selector","Selectoren har ugyldig format og ble ikke spurt opp.","Kontroller selector-navnet i leverandørens DNS-oppsett og oppgi kun selector-delen."],
DKIM_SELECTOR_MISSING:["DKIM-post ikke funnet for selector","Denne selectorens offentlige nøkkel ble ikke funnet på forventet DNS-navn.","Bekreft selector og DNS-navn hos utsendingsleverandøren. Publiser korrekt offentlig nøkkel; roter nøkkel hvis privatnøkkel kan være eksponert."],
DKIM_KEY_REVOKED:["DKIM-nøkkel tom eller tilbakekalt","En tom p-verdi betyr at selectorens nøkkel er tilbakekalt.","Publiser ny offentlig nøkkel og oppdater utsendingstjenesten med tilhørende privatnøkkel på en sikker måte."],
DKIM_KEY_WEAK:["DKIM-nøkkelen er mindre enn 2048 bit","Kortere RSA-nøkler gir svakere sikkerhetsmargin enn anbefalt moderne praksis.","Roter til RSA 2048-bit eller sterkere hvis leverandøren støtter det. Oppdater selector uten å avbryte legitim e-post."],
DKIM_KEY_INVALID:["DKIM-nøkkeldata ugyldig","Publisert p-verdi kunne ikke dekodes som forventet base64.","Sammenlign DNS-posten med leverandørens publiserte nøkkel og kontroller TXT-segmentering." ]
};
const labels={pass:"Bestått",warning:"Merknad",fail:"Ikke bestått",not_checked:"Ikke kontrollert",incomplete:"Ufullstendig"};
const sev={high:"Høy",medium:"Middels",low:"Lav",info:"Info"};
function el(tag,cls,text){const n=document.createElement(tag);if(cls)n.className=cls;if(text!==undefined)n.textContent=text;return n}
function dateLabel(value){if(!value)return "Ukjent tidspunkt";const d=new Date(value);return Number.isNaN(d.getTime())?value:d.toLocaleString("no-NO",{dateStyle:"medium",timeStyle:"short"})}
function missingChecks(scan){return Object.values(scan.checks||{}).filter(c=>c.status==="not_checked").length}
function riskLabel(scan){return scan.risk_level||"ukjent"}
function renderStats(){
 const host=document.getElementById("stats");host.replaceChildren();
 const latest=scans[scans.length-1];
 const domains=new Set(scans.map(x=>x.domain)).size;
 const open=scans.reduce((sum,s)=>sum+Object.values(s.checks||{}).reduce((n,c)=>n+(c.findings||[]).filter(f=>f.severity==="high").length,0),0);
 const items=[["Arkiverte skanninger",String(scans.length),"Hver kjøring lagres lokalt"],["Unike domener",String(domains),"I denne lokale historikken"],["Siste score",latest?latest.risk_score+"/100":"—",latest?riskLabel(latest)+" · indikativ":"Ingen skanninger ennå"],["Høy-alvorlige funn",String(open),"Summerte funn i arkivet"]];
 for(const [a,b,c] of items){const card=el("div","stat");card.append(el("div","stat-label",a),el("div","stat-value",b),el("div","stat-note",c));host.append(card)}
 document.getElementById("updated").textContent=latest?"Sist oppdatert "+dateLabel(latest.scanned_at):"Ingen skanninger lagret ennå";
}
function buildHistory(){
 const host=document.getElementById("scan-list");host.replaceChildren();
 document.getElementById("history-count").textContent=scans.length+" kjøringer";
 if(!scans.length){host.append(el("div","empty","Ingen skanninger i arkivet. Kjør skanneren for å begynne."));return}
 [...scans].reverse().forEach((scan,reverseIndex)=>{const index=scans.length-1-reverseIndex;const button=el("button","scan-item"+(index===scans.length-1?" active":""));button.type="button";button.dataset.index=String(index);button.append(el("div","scan-domain",scan.domain));const meta=el("div","scan-meta");meta.append(el("span","",dateLabel(scan.scanned_at)),el("span","pill "+(missingChecks(scan)?"incomplete":scan.risk_level),missingChecks(scan)?"Delvis":scan.risk_level));button.append(meta);button.addEventListener("click",()=>{document.querySelectorAll(".scan-item").forEach(x=>x.classList.remove("active"));button.classList.add("active");renderDetail(index)});host.append(button)});
}
function findingNode(finding){
 const box=el("div","finding");const head=el("div","finding-title");head.append(el("span","severity "+(finding.severity||"info"),sev[finding.severity]||finding.severity||"Info"),el("span","",descriptions[finding.code]?.[0]||finding.code||"Funn"));box.append(head);
 const detail=descriptions[finding.code];box.append(el("p","",detail?detail[1]:(finding.message||"")));
 if(detail){const action=el("p","action");const strong=el("strong","","Anbefalt tiltak: ");action.append(strong,document.createTextNode(detail[2]));box.append(action)}
 return box
}
function renderDetail(index){
 const scan=scans[index];const host=document.getElementById("scan-detail");host.replaceChildren();
 if(!scan){host.append(el("div","empty","Ingen skanningsdata å vise."));return}
 const head=el("div","detail-head");const title=el("div");title.append(el("div","eyebrow","Skanningsresultat"),el("h2","",scan.domain),el("div","subtle","Kjørt "+dateLabel(scan.scanned_at)+" · Resolver "+(scan.resolver||"ukjent")));head.append(title);
 const unchecked=missingChecks(scan);head.append(el("div","coverage",unchecked?`${3-unchecked}/3 kontrollområder kjørt · ukontrollerte områder er ikke bekreftet`:"Alle kontrollområder i denne kjøringen er kontrollert"));host.append(head);
 const checks=el("div","checks");
 for(const [name,check] of Object.entries(scan.checks||{})){
  const card=el("article","check");const top=el("div","check-top");top.append(el("h3","",name.toUpperCase()),el("span","pill "+check.status,labels[check.status]||check.status));card.append(top);
  if(check.record)card.append(el("div","record",check.record));
  if(check.findings?.length)check.findings.forEach(f=>card.append(findingNode(f)));else card.append(el("p","subtle","Ingen funn fra denne kontrollen."));
  checks.append(card);
 }
 host.append(checks);
 const assessment=riskLabel(scan);
 const disclaimer=el("p","subtle","Score "+scan.risk_score+"/100 ("+assessment+") er skannerens enkle indikator. Den er ikke sannsynlighet for angrep eller garanti for beskyttelse. Kontroller med status «ikke kontrollert» inngår ikke som bestått.");
 host.append(disclaimer);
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
    document = PAGE.replace("__SCAN_DATA__", _safe_json(all_scans))
    _atomic_write(page_path, document)
    return page_path
