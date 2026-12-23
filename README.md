# DNS Mapper

## About

I created DNS Mapper to understand the DNS architecture of particular domains, and how everything behind a domain maps together.

Enter a domain and you get:

- **Resolution diagram:** how the name resolves, step by step, from your resolver through the root, TLD and authoritative servers.
- **Infrastructure map:** its nameservers, mail servers, IP addresses and networks, and how they connect.
- **Details:** DNS records, DNSSEC status and a log of the queries made.

If a lookup fails, the diagrams still show where and why it failed.

**Subdomain lookup** is optional: tick **Discover subdomains** before analysing. It checks names seen in DNS data and public certificate logs (crt.sh), plus 10 common names such as `www` and `mail`. The names appear on the infrastructure map. It does not find every subdomain.

## Getting started

You need Python 3.11 or newer.

### 1. Create a virtual environment

macOS / Linux:

```bash
python3 -m venv venv
source venv/bin/activate
```

Windows:

```bash
python -m venv venv
venv\Scripts\activate
```

### 2. Install the requirements

```bash
pip install -r requirements.txt
```

### 3. Run

```bash
python app.py
```

Open <http://127.0.0.1:5050> in your browser. Press Ctrl+C to stop.


## Screenshots

### Home page

![Home page](screenshots/01%20-%20Home%20Page.png)

### Subdomains and DNS record types

![Subdomains and DNS record types](screenshots/02%20-%20Homepage%20with%20Subdomains%20and%20types%20of%20DNS%20Records.png)

### Resolution architecture of google.com

![Resolution architecture of google.com](screenshots/03%20-%20Resolution%20Archtecture%20of%20Google.png)

### Subdomains of google.com

![Subdomains of google.com](screenshots/04%20-%20Subdomains%20of%20Google.png)

### Stages of resolution

![Stages of resolution](screenshots/05%20-%20Stages%20of%20Resolution.png)

## License

[MIT](LICENSE) 
