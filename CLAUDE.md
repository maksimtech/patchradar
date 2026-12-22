# PatchRadar — istruzioni per Claude Code

Claude Code legge questo file da solo. Contiene regole di lavoro e fatti che il
repository conferma; la storia sta nel CHANGELOG e nelle pull request, non qui.

## Cos'è

Raccolta di CVE per il software in una watchlist, con CLI (`add`, `remove`,
`list`, `scan`, `status`, `serve`, `collector`, `import`, `debian`), API e
interfaccia web FastAPI (`patchradar serve`) e database SQLite in
`~/.patchradar/patchradar.db`. Cosa contatta in rete, cosa scrive su disco e chi
può usare l'interfaccia web è in `docs/nis2-compliance.md`, sezioni 2 e 3.

## Regole di lavoro

- **Ogni modifica passa da una pull request** su `main`, unita quando i controlli
  obbligatori sono verdi. Dal 2026-10-12 il ruleset la impone senza eccezioni,
  nemmeno per il proprietario: un push diretto su `main` viene rifiutato, e lo è
  anche `gh pr merge --admin`. Anche il commit di versione passa da una PR (vedi
  `RELEASING.md`).
- **Commit firmati** con l'identità e la chiave configurate nel repository:
  `git log -1 --format=%G?` deve dare `G`. Messaggi `tipo(ambito): …`, con il
  perché nel corpo. La riga `Co-Authored-By` la indica l'ambiente di Claude Code;
  non scrivere nomi di modello né link a sessioni in questo file.
- **TDD**: il test che riproduce il difetto fallisce prima della correzione, e si
  vede fallire.
- **Niente mock.** Input reali, oggetti reali, server locali veri. Al confine di
  rete si possono riprodurre solo risposte registrate dal servizio vero, in
  fixture che lo dichiarano (`_recorded`); una fixture costruita o ricavata si
  dichiara `_derived`. Risposte inventate e patch di funzioni interne per
  simulare un comportamento non si usano. "Non misurato" non è zero. Alcuni test
  esistenti costruiscono risposte a mano: non è il modello da copiare.
- **`docs/nis2-compliance.md` è documentazione per i clienti** ed è tenuta al
  codice da `tests/test_nis2_evidence.py`: se cambiano gli host contattati, i file
  scritti, gli endpoint dell'API, l'immagine o i workflow, il documento si
  aggiorna nella stessa PR. Nessuna affermazione che il repository non possa
  dimostrare.
- **Avvisi di sicurezza accettati** solo in `SECURITY-EXCEPTIONS.toml`, con motivo
  e `review_by`; mai `# nosec` o `# noqa` per zittire uno scanner.
- **Repository di terzi**: nessuna issue, PR o commento senza conferma esplicita
  del proprietario.

## Piani di lavoro, verde e merge

Vale per ogni piano in punti che il proprietario scrive, anche per quelli ancora
da sviluppare.

- **Un punto alla volta.** Alla fine di ogni punto ci si ferma e si porta il
  rapporto del punto. Il punto successivo parte solo se **tutti** i precedenti
  sono verdi e con un nuovo ok del proprietario.
- **Verde vuol dire tutto questo:**
  - la PR ha tutti i controlli verdi;
  - prima di chiedere il merge si fanno tre controlli: la PR tocca solo i file
    attesi, ogni commit risulta Verified su GitHub, e Security Posture ha girato
    davvero sul commit di testa;
  - il merge avviene solo dopo un "ok merge" esplicito del proprietario per
    quella PR;
  - dopo il merge, Security Posture è verde su `main`.
- **"In corso", "saltato" e "not evaluated" non sono verde.** Se un controllo è
  saltato apposta, si dice quale e perché.
- **Unica eccezione: il rosso di `Tests (Python 3.16-dev)`.** Si accetta solo se
  l'output coincide con un fallimento registrato come noto: oggi è
  `module 'asyncio' has no attribute 'get_event_loop_policy'` di pytest-asyncio,
  con nessun test che passa o fallisce e nessun altro errore. Vale fino alla
  scadenza registrata, il 2027-05-04; dopo si ridecide.
- **Repository senza Security Posture.** Se un piano riguarda un repository che
  non ha Security Posture, lo si dice all'inizio del piano e si concorda un
  controllo equivalente. Un controllo che non esiste non conta come verde.
- **Se la CI è rossa**, non si rilancia alla cieca: si riportano il job fallito e
  le ultime righe del suo log.
- **Prima si verifica, poi si scrive.** Ogni affermazione di un rapporto si
  controlla prima di scriverla.

## Comandi

Come li esegue la CI (Quality e Tests). Su Windows il Python del venv è
`.venv/Scripts/python`, su Linux `.venv/bin/python`. Le dipendenze di sviluppo
sono un gruppo PEP 735 e servono pip 25.1 o successivo. I test asincroni girano
con `asyncio_mode = "auto"`.

```bash
python -m venv .venv
.venv/Scripts/python -m pip install --upgrade pip
.venv/Scripts/python -m pip install --group dev -e .
.venv/Scripts/python -m pytest -q
.venv/Scripts/ruff check src tests benchmarks scripts tools
.venv/Scripts/mypy src/patchradar
uv lock --check            # con uv 0.12.18, la versione fissata in quality.yml
```

## Release

**Tag e release solo al Patch Tuesday**, il prossimo è il 2027-01-12, e solo con
l'ok esplicito del proprietario. Uniche eccezioni: i fix fuori ciclo `ANNO.N.y`,
sempre con il suo ok.

`scripts/bump_version.py` porta la versione (CalVer `YYYY.count[.fix]`, vedi
`RELEASING.md`), fa girare la suite e mette il commit su `release/<versione>`; poi
pubblica quel ramo e apre la PR con auto-merge. Dopo il merge, `git pull` e
`scripts/release.py`, che non spinge nulla: verifica che `main` locale sia quello
del remoto e crea la release GitHub su quel commit, con un tag senza `v` (per
esempio `2026.46`). Eccezione a "niente merge senza ok merge": `bump_version.py`
si lancia solo con l'ok esplicito di Massimo, e quell'ok vale anche per
l'auto-merge di quella PR. Non vale per il tag né per la release, che richiedono
un ok a parte. Fino alla chiusura dell'1.3, niente bump con auto-merge. L'evento di release fa partire PyPI e l'immagine
`maksimtech/patchradar:2026.46`; poi Release Evidence (`sbom.yml`) allega SBOM e
scansioni datate. Per una release già uscita:
`gh workflow run sbom.yml -f tag=2026.46`.

## Note

- `law_fetcher.py` e `law_cache.py` sono copiati, non condivisi, in mailradar,
  exeradar, cookieradar, apkradar e patchradar: una correzione va portata in
  tutte le copie. I redirect si seguono a mano e mai in chiaro
  (`_get_over_https`): Cellar risponde con un 303 verso `http://`.
- Chiavi lette dall'ambiente: `NVD_API_KEY` (facoltativa), `VULDB_API_KEY` (senza,
  VulDB non viene interrogato), `PATCHRADAR_API_KEY` (protegge solo le scritture
  dell'API), `PATCHRADAR_ALLOWED_HOSTS` (nomi a cui l'interfaccia web risponde oltre
  al loopback; ogni altro `Host` riceve 421), `PATCHRADAR_HOME` (sposta solo la cache
  dei testi di legge).
