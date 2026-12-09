# SecureNet

**SecureNet** è un prototipo di Network Intrusion Detection System (NIDS) sviluppato per analizzare eventi di rete, riconoscere comportamenti potenzialmente malevoli e notificare gli alert attraverso una dashboard web. Il progetto affianca una modalità di simulazione del traffico a una modalità di acquisizione reale tramite Scapy, così da poter essere avviato anche in un ambiente di sviluppo privo di privilegi di cattura.

L'applicazione è organizzata in due parti:

- **Backend**: Python e FastAPI, responsabile dell'acquisizione degli eventi, del rilevamento, della gestione degli alert, dell'autenticazione e delle API.
- **Frontend**: React e Vite, che fornisce l'interfaccia per consultare le statistiche, visualizzare gli alert in tempo reale e amministrare i rilevatori.

Il database predefinito è **SQLite**, gestito tramite SQLAlchemy. La configurazione può essere cambiata per utilizzare un database compatibile con SQLAlchemy, ad esempio PostgreSQL. Il file SQLite locale non è incluso nell'archivio commentato: viene creato automaticamente al primo avvio, evitando di distribuire lo storico e i dati degli account presenti nell'ambiente originale.

---

## Funzionalità principali

- Acquisizione di pacchetti tramite **Scapy** oppure generazione di traffico sintetico tramite simulatore.
- Rilevamento di port scan, SYN flood, tentativi ripetuti di accesso, firme sospette nel payload e indirizzi IP in blacklist.
- Attivazione, disattivazione e configurazione dei rilevatori senza modificare il motore.
- Gestione degli alert tramite validazione, deduplicazione ed escalation della gravità.
- Salvataggio dello storico degli alert e consultazione tramite API.
- Aggiornamento in tempo reale di alert e statistiche tramite **WebSocket**.
- Dashboard con statistiche aggregate, grafico temporale, traffico recente e storico filtrabile.
- Autenticazione con ruoli `admin` e `viewer`, password protette e token JWT.
- Test automatici unitari, di integrazione, sicurezza e resilienza; script per i benchmark.

> **Nota sul perimetro del prototipo:** SecureNet è un progetto dimostrativo e didattico, non un prodotto IDS pronto per la messa in produzione. Le strategie utilizzano euristiche e firme configurate nel codice: i risultati devono essere interpretati come indicatori e non come prova certa di un attacco.

---

## Tecnologie utilizzate

| Area | Tecnologia | Utilizzo |
|---|---|---|
| Backend | Python | Logica applicativa e motore IDS |
| API | FastAPI | Endpoint REST e WebSocket |
| Cattura | Scapy | Acquisizione e decodifica dei pacchetti |
| Database | SQLite / SQLAlchemy | Persistenza degli alert e degli utenti |
| Autenticazione | PyJWT, `hashlib.scrypt` | Token JWT e hash delle password |
| Frontend | React | Interfaccia utente a componenti |
| Tooling frontend | Vite | Server di sviluppo e build |
| Test | pytest, httpx | Verifica automatica del backend e delle API |
| Benchmark | script Python, CSV e Matplotlib | Misurazione e rappresentazione delle prestazioni |

Le dipendenze Python sono elencate in `backend/requirements.txt`; quelle JavaScript sono definite in `frontend/package.json`.

---

## Struttura del progetto

```text
securenet/
├── README.md
├── .gitignore
│
├── backend/
│   ├── app/
│   │   ├── alerts/
│   │   │   ├── handlers.py
│   │   │   └── observers.py
│   │   ├── capture/
│   │   │   ├── simulator.py
│   │   │   └── sniffer.py
│   │   ├── detection/
│   │   │   ├── base.py
│   │   │   └── strategies.py
│   │   ├── auth.py
│   │   ├── database.py
│   │   ├── engine.py
│   │   ├── main.py
│   │   ├── models.py
│   │   ├── pipeline.py
│   │   ├── repository.py
│   │   ├── windows.py
│   │   └── ws.py
│   │
│   ├── test_quality/
│   ├── tests/
│   ├── requirements.txt
│   ├── risultati_bench.csv
│   ├── grafico_throughput_10000.png
│   └── grafico_scalabilita.png
│
└── frontend/
    ├── index.html
    ├── package.json
    ├── package-lock.json
    ├── vite.config.js
    └── src/
        ├── components/
        ├── hooks/
        ├── App.jsx
        ├── api.js
        ├── format.js
        ├── main.jsx
        ├── session.js
        └── styles.css
```

### Organizzazione del backend

| File / cartella | Responsabilità |
|---|---|
| `app/main.py` | Crea l'applicazione FastAPI, gestisce il ciclo di vita, espone gli endpoint REST e il WebSocket. |
| `app/models.py` | Definisce gli oggetti di dominio `NetworkEvent`, `Detection`, `Alert` e l'enumerazione `Severity`. |
| `app/engine.py` | Riceve gli eventi, li inoltra alle strategie abilitate e invia i rilevamenti alla catena degli alert. |
| `app/pipeline.py` | Costruisce il motore e configura le strategie e i componenti di gestione degli alert. |
| `app/detection/` | Contiene l'interfaccia delle strategie e gli algoritmi di rilevamento concreti. |
| `app/alerts/` | Contiene la catena di elaborazione degli alert e gli osservatori che ne gestiscono la distribuzione. |
| `app/capture/` | Implementa il simulatore di traffico e la cattura reale tramite Scapy. |
| `app/auth.py` | Gestisce password, utenti, token JWT, ruoli e limitazione dei tentativi di login. |
| `app/database.py` | Configura SQLAlchemy e definisce le tabelle `alerts` e `users`. |
| `app/repository.py` | Esegue le query per storico, filtri, statistiche e serie temporali. |
| `app/windows.py` | Fornisce finestre temporali utilizzate dalle strategie e dall'escalation. |
| `app/ws.py` | Gestisce i client WebSocket connessi e l'invio dei messaggi. |
| `tests/` | Contiene i test del comportamento del motore, dell'autenticazione e delle API. |
| `test_quality/` | Contiene verifiche di qualità, resilienza, integrazione e script di benchmark. |

### Organizzazione del frontend

| File / cartella | Responsabilità |
|---|---|
| `src/main.jsx` | Punto di ingresso React. |
| `src/App.jsx` | Componente radice e coordinamento delle schermate. |
| `src/api.js` | Funzioni centralizzate per le richieste HTTP al backend. |
| `src/session.js` | Memorizzazione della sessione nel `sessionStorage`. |
| `src/format.js` | Etichette e funzioni di formattazione condivise. |
| `src/hooks/useLiveFeed.js` | Hook che gestisce il WebSocket e gli aggiornamenti in tempo reale. |
| `src/components/Dashboard.jsx` | Dashboard con riepiloghi, grafici e traffico recente. |
| `src/components/History.jsx` | Consultazione dello storico degli alert. |
| `src/components/Detectors.jsx` | Consultazione e configurazione dei rilevatori e avvio degli scenari simulati. |
| `src/components/AlertTable.jsx` | Tabella degli alert con dettagli espandibili. |
| `src/components/TimelineChart.jsx` | Grafico temporale degli alert per gravità. |
| `src/components/Login.jsx` | Schermata di autenticazione. |
| `src/components/Account.jsx` | Cambio password e gestione degli utenti. |
| `src/components/SeverityBadge.jsx` | Indicatore grafico del livello di gravità. |
| `src/styles.css` | Stili dell'interfaccia. |

---

## Architettura e flusso di elaborazione

Il flusso principale parte da una sorgente di eventi. La sorgente può essere il simulatore oppure lo sniffer Scapy; entrambe producono oggetti `NetworkEvent`, in modo che il motore non debba conoscere la provenienza del traffico.

```text
       SORGENTE DEGLI EVENTI
       ┌─────────────────────┐
       │ Simulatore / Scapy  │
       └──────────┬──────────┘
                  │ NetworkEvent
                  ▼
       ┌─────────────────────┐
       │   DetectionEngine   │
       └──────────┬──────────┘
                  │
        ┌─────────┼──────────┐
        ▼         ▼          ▼
     Strategy  Strategy   Strategy
        └─────────┼──────────┘
                  │ Detection
                  ▼
       ┌─────────────────────┐
       │ Alert Chain         │
       │ Validazione         │
       │ Deduplicazione      │
       │ Escalation          │
       │ Notifica            │
       └──────────┬──────────┘
                  │ Alert
                  ▼
       ┌─────────────────────┐
       │      Observer       │
       ├─────────────────────┤
       │ Database            │
       │ WebSocket           │
       │ Log                 │
       └─────────────────────┘
```

In parallelo, il frontend interroga le API REST per recuperare storico e statistiche e mantiene una connessione WebSocket per ricevere gli aggiornamenti in tempo reale.

### Pattern di progettazione

**Strategy — `backend/app/detection/`**

Ogni algoritmo implementa l'interfaccia `DetectionStrategy` e il metodo `analyze(event)`. Il motore invoca le strategie abilitate senza dipendere dai dettagli dei singoli algoritmi. Ogni strategia può essere attivata, disattivata e riconfigurata tramite l'API; il frontend espone queste operazioni agli amministratori.

**Chain of Responsibility — `backend/app/alerts/handlers.py`**

Un alert attraversa una sequenza di handler indipendenti:

1. `ValidationHandler`: scarta gli alert incompleti.
2. `DeduplicationHandler`: sopprime le ripetizioni della stessa regola e coppia sorgente/destinazione durante il periodo di cooldown.
3. `EscalationHandler`: aumenta la gravità quando una sorgente genera più alert nella finestra temporale considerata.
4. `NotificationHandler`: inoltra l'alert al subject che gestisce gli osservatori.

Un handler può restituire `None` per interrompere la catena e scartare l'alert.

**Observer — `backend/app/alerts/observers.py`**

`AlertSubject` notifica gli osservatori registrati. Nel progetto sono presenti:

- `DatabaseObserver`, che salva l'alert nello storico e assegna l'identificativo;
- `WebSocketObserver`, che invia l'alert ai client collegati;
- `LogObserver`, che registra l'evento nei log del backend.

L'ordine di registrazione è rilevante: il `DatabaseObserver` viene eseguito prima del `WebSocketObserver`, così l'identificativo assegnato dal database è già presente nel messaggio trasmesso.

---

## Strategie di rilevamento incluse

I parametri riportati sono i valori predefiniti definiti nel codice e possono essere modificati tramite l'interfaccia o l'API.

| Strategia | Comportamento osservato | Parametri predefiniti / gravità |
|---|---|---|
| `port_scan` | Molte porte di uno stesso destinatario contattate dalla stessa sorgente. | 15 porte distinte in 10 secondi; gravità media. |
| `syn_flood` | Numero elevato di pacchetti TCP SYN tra sorgente e destinatario. | 100 SYN in 5 secondi; gravità alta. |
| `brute_force` | Tentativi di connessione ripetuti verso servizi di autenticazione. | 10 tentativi in 30 secondi sulle porte 22, 21, 23 e 3389; gravità alta. |
| `payload_signature` | Ricerca nel payload di firme associate a SQL injection, XSS, path traversal e command injection. | Firme abilitate per impostazione predefinita; gravità definita dalla firma. |
| `blacklist` | Traffico proveniente da un indirizzo IP presente nella lista configurata. | `198.51.100.66`; gravità alta. |

La strategia di brute force considera le richieste di connessione TCP SYN sulle porte configurate: non verifica l'effettivo esito dell'autenticazione, che non è ricavabile da un semplice SYN.

La strategia basata sulle firme esamina il payload disponibile nell'evento. Nella cattura reale il contenuto viene limitato a una porzione del pacchetto; inoltre, il traffico cifrato non rende normalmente leggibile il contenuto applicativo.

---

## Requisiti

- Python **3.10 o superiore** (il codice utilizza annotazioni e funzionalità moderne di Python).
- Node.js e npm.
- Un sistema operativo supportato da Python e dalle dipendenze del progetto.
- Per la modalità di simulazione non sono necessari privilegi di amministratore.
- Per la cattura reale servono i privilegi e i componenti richiesti da Scapy (ad esempio Npcap su Windows).

---

## Installazione e avvio

Aprire due terminali, uno per il backend e uno per il frontend.

### 1. Backend

```bash
cd securenet/backend

# Crea e attiva un ambiente virtuale
python -m venv .venv

# macOS / Linux
source .venv/bin/activate

# Windows PowerShell:
# .venv\Scripts\Activate.ps1

# Installa le dipendenze
pip install -r requirements.txt

# Avvia il server API
uvicorn app.main:app --reload
```

Il backend è disponibile su `http://localhost:8000`.

La documentazione interattiva delle API è disponibile su `http://localhost:8000/docs`.

### 2. Frontend

In un secondo terminale:

```bash
cd securenet/frontend

# Installa le dipendenze
npm install

# Avvia il server di sviluppo
npm run dev
```

Aprire quindi `http://localhost:5173`.

In modalità predefinita (`simulator`) il backend genera traffico dimostrativo. Dopo l'avvio è possibile accedere alla dashboard e utilizzare la sezione **Rilevatori** per avviare manualmente gli scenari disponibili.

---

## Primo accesso e account amministratore

Quando il database non contiene ancora utenti, SecureNet crea automaticamente un account amministratore.

Se non viene impostata la variabile `SECURENET_ADMIN_PASSWORD`, il backend genera una password casuale e la mostra **una sola volta nel terminale** al primo avvio. Effettuare l'accesso e cambiare la password dalla sezione **Account**.

È possibile definire le credenziali iniziali tramite variabili d'ambiente prima di avviare il backend:

```bash
export SECURENET_ADMIN_USER=admin
export SECURENET_ADMIN_PASSWORD='inserire-una-password-sicura'
uvicorn app.main:app --reload
```

Su Windows PowerShell:

```powershell
$env:SECURENET_ADMIN_USER = "admin"
$env:SECURENET_ADMIN_PASSWORD = "inserire-una-password-sicura"
uvicorn app.main:app --reload
```

Queste variabili vengono utilizzate solo quando non esistono ancora utenti nel database.

### Ruoli

| Ruolo | Permessi |
|---|---|
| `admin` | Può consultare i dati, modificare i rilevatori, avviare simulazioni, svuotare lo storico e gestire gli utenti. |
| `viewer` | Può consultare dashboard, storico, statistiche e configurazione dei rilevatori, senza modificarli. |

### Misure di autenticazione presenti

- Le password sono memorizzate come hash `scrypt` con salt casuale.
- Le sessioni utilizzano token JWT firmati con algoritmo HS256.
- Il ruolo e l'esistenza dell'utente vengono verificati sul database durante l'autenticazione della richiesta.
- Il token ha una durata predefinita di 8 ore.
- I tentativi di accesso errati sono limitati per account e per indirizzo IP.
- Il token WebSocket viene inviato nel primo messaggio della connessione e non nell'URL.
- Il frontend conserva il token in `sessionStorage`, quindi la sessione non viene mantenuta dopo la chiusura della scheda del browser.

---

## Configurazione tramite variabili d'ambiente

| Variabile | Valore predefinito | Descrizione |
|---|---|---|
| `SECURENET_MODE` | `simulator` | Sorgente degli eventi: `simulator` oppure `live`. |
| `SECURENET_IFACE` | Interfaccia predefinita del sistema | Interfaccia di rete utilizzata in modalità live. |
| `SECURENET_BPF` | Nessun filtro | Filtro BPF applicato alla cattura Scapy, ad esempio `tcp or udp`. |
| `SECURENET_DB_URL` | `sqlite:///./securenet.db` | URL di connessione SQLAlchemy. |
| `SECURENET_SECRET_KEY` | Generata casualmente all'avvio | Chiave usata per firmare i token JWT. |
| `SECURENET_ADMIN_USER` | `admin` | Nome dell'amministratore iniziale. |
| `SECURENET_ADMIN_PASSWORD` | Generata casualmente | Password dell'amministratore iniziale, se non esistono utenti. |
| `SECURENET_TOKEN_TTL_MINUTES` | `480` | Durata del token in minuti. |

Per generare una chiave segreta:

```bash
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

Impostare `SECURENET_SECRET_KEY` con il valore ottenuto prima di avviare il backend. Se non viene impostata, viene creata una chiave nuova a ogni avvio e i token delle sessioni precedenti non saranno più validi.

### Utilizzo di PostgreSQL

Il database può essere cambiato tramite `SECURENET_DB_URL`. Per esempio, con un driver PostgreSQL compatibile con SQLAlchemy:

```bash
pip install "psycopg[binary]"
export SECURENET_DB_URL="postgresql+psycopg://utente:password@localhost/securenet"
```

Il database e l'utente PostgreSQL devono essere già stati creati.

---

## Modalità di cattura reale

Per utilizzare Scapy invece del simulatore, impostare `SECURENET_MODE=live` e, se necessario, specificare l'interfaccia e il filtro BPF.

Esempio su Linux/macOS:

```bash
cd securenet/backend
source .venv/bin/activate

SECURENET_MODE=live \
SECURENET_IFACE=eth0 \
SECURENET_BPF="tcp or udp" \
sudo -E .venv/bin/uvicorn app.main:app --reload
```

Il nome `eth0` è solo un esempio: deve essere sostituito con il nome effettivo dell'interfaccia di rete.

Su Windows è necessario installare Npcap e avviare il terminale con privilegi adeguati. La cattura reale richiede autorizzazioni elevate perché accede ai pacchetti dell'interfaccia di rete.

---

## API principali

Le API protette richiedono l'intestazione:

```http
Authorization: Bearer <token>
```

| Metodo | Endpoint | Accesso | Descrizione |
|---|---|---|---|
| `GET` | `/api/health` | Pubblico | Verifica lo stato del servizio e la modalità attiva. |
| `POST` | `/api/auth/login` | Pubblico | Autentica l'utente e restituisce il token. |
| `GET` | `/api/auth/me` | Autenticato | Restituisce i dati dell'utente corrente. |
| `POST` | `/api/auth/password` | Autenticato | Modifica la password dell'utente corrente. |
| `GET` | `/api/users` | Admin | Elenca gli utenti. |
| `POST` | `/api/users` | Admin | Crea un nuovo utente. |
| `DELETE` | `/api/users/{username}` | Admin | Elimina un utente, escluso l'account con cui si è autenticati. |
| `GET` | `/api/capture` | Autenticato | Restituisce modalità e stato della sorgente di traffico. |
| `GET` | `/api/alerts` | Autenticato | Restituisce lo storico con filtri e paginazione. |
| `DELETE` | `/api/alerts` | Admin | Svuota lo storico degli alert. |
| `GET` | `/api/stats` | Autenticato | Restituisce statistiche aggregate. |
| `GET` | `/api/stats/timeline` | Autenticato | Restituisce la serie temporale (`range=1h`, `24h` o `7d`). |
| `GET` | `/api/detectors` | Autenticato | Elenca le strategie e i relativi parametri. |
| `PATCH` | `/api/detectors/{name}` | Admin | Modifica stato e parametri di una strategia. |
| `POST` | `/api/simulate/{scenario}` | Admin | Accoda uno scenario di attacco in modalità simulatore. |
| `WS` | `/ws/live` | Autenticato | Trasmette alert e statistiche in tempo reale. |

Per il WebSocket, il client deve inviare come primo messaggio JSON un oggetto con tipo `auth` e token. Il server rifiuta la connessione se il token manca o non è valido.

---

## Test automatici

I test del backend sono organizzati in due cartelle:

- `backend/tests/`: test del motore, autenticazione, API e conversione dei pacchetti.
- `backend/test_quality/`: test di qualità, sicurezza, integrazione e fault injection.

Per eseguire la suite:

```bash
cd securenet/backend
source .venv/bin/activate
pytest
```

Su Windows, attivare l'ambiente virtuale con il comando PowerShell indicato nella sezione di installazione.

Per eseguire solo i test principali:

```bash
pytest tests/
```

Per eseguire i test di qualità:

```bash
pytest test_quality/
```

---

## Benchmark

La cartella `backend/test_quality/` contiene lo script `benchmark_pcap.py`, che misura le prestazioni del motore su eventi letti da un file PCAP oppure generati dallo script stesso.

Esempio:

```bash
cd securenet/backend
python -m test_quality.benchmark_pcap \
  --loads 500 2500 10000 \
  --strategies port_scan syn_flood brute_force payload_signature blacklist all \
  --csv risultati_benchmark.csv
```

Per utilizzare un file PCAP:

```bash
python test_quality/benchmark_pcap.py --pcap percorso/al/file.pcap
```

Lo script riporta metriche quali:

- throughput, espresso in eventi elaborati al secondo;
- latenza al 95° percentile;
- percentuale di eventi persi nel modello di benchmark;
- utilizzo CPU;
- memoria RAM.

I file `risultati_bench.csv`, `grafico_throughput_10000.png` e `grafico_scalabilita.png` inclusi nel progetto sono gli artefatti sperimentali già presenti nell'archivio. I valori rappresentati dipendono dall'ambiente e dalla configurazione in cui è stato eseguito il benchmark.

---

## Limiti e considerazioni

- Il database conserva gli **alert**, non ogni singolo pacchetto analizzato.
- Le regole di rilevamento sono euristiche e basate su soglie o firme: possono produrre falsi positivi e falsi negativi.
- La strategia di brute force osserva i tentativi di connessione sulle porte configurate, non l'esito reale del login.
- Il contenuto dei pacchetti cifrati non è normalmente disponibile in chiaro per l'analisi delle firme.
- La blacklist iniziale contiene un indirizzo di esempio e deve essere configurata in base al contesto di utilizzo.
- La deduplicazione sopprime gli alert ripetuti durante il cooldown: lo storico non rappresenta quindi il numero totale dei singoli eventi simili.
- Il controllo dei tentativi di login usa l'indirizzo IP visto direttamente dal backend. In presenza di reverse proxy è necessario configurare correttamente la gestione dell'IP del client.
- Per un'eventuale distribuzione reale sono necessari HTTPS, una chiave JWT persistente e protetta, una configurazione adeguata dei permessi e ulteriori verifiche di sicurezza e carico.

---
