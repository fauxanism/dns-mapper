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

![Screenshot 1](screenshots/screenshot-1.png)

![Screenshot 2](screenshots/screenshot-2.png)

![Screenshot 3](screenshots/screenshot-3.png)

![Screenshot 4](screenshots/screenshot-4.png)

![Screenshot 5](screenshots/screenshot-5.png)

## License

[MIT](LICENSE) 
