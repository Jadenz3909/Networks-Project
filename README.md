# Socket-Based Networked File Sharing Cloud Server (CNT3004)

Team: Jaden Zomir, Sutton Wilterdink, Samuel Murillo

A file-sharing server and client built on plain TCP sockets in Python (no FTP).
The server handles every client in its own thread. Passwords are sent
RSA-encrypted and stored only as salted scrypt hashes. Every upload/download is
checked with SHA-256.

## Files

| File | Purpose |
|---|---|
| `server/src/server.py` | multithreaded TCP server, file operations, login check |
| `server/src/login_info.py` | user list (salted scrypt hashes); run it to add/remove users |
| `server/src/analysis.py` | network analysis module, starts with the server, saves statistics to `server/src/results/server_stats.csv` |
| `client/client.py` | command-line client (`connect`, `upload`, `download`, `delete`, `dir`, `subfolder`); saves `results/client_stats.csv` |
| `server/REQUEST_SYNTAX.md` | message formats and status codes |
| `tools/make_test_files.py` | creates the 25 MB text, 1 GB audio and 2 GB video test files |
| `tools/make_graphs.py` | turns the saved statistics into the report graphs |

Needs **Python 3.12 or newer**.

## Setup

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r server/requirements.txt
```

### Keys (RSA password encryption)

`private_key.pem` is never committed. Generate a pair, keep the private key in
`server/src/` and put the public key in `client/`:

```bash
openssl genrsa -out server/src/private_key.pem 2048
openssl rsa -in server/src/private_key.pem -pubout -out client/public_key.pem
```

### Users

```bash
cd server/src
python login_info.py      # choose: new -> username/password ... then: exit (saves)
```

### Port (optional)

Create `server/src/.env` containing `SERVER_PORT=5678` (5678 is the default).

## Run

Server (from `server/src`, the folder that holds `private_key.pem`):

```bash
cd server/src
python server.py          # prints "Server listening on <ip>:<port>"
```

Client (from `client`):

```bash
cd client
python client.py
> help
> connect <server ip> <port>
> upload <local file> [remote folder]
> download <remote file>
> dir [remote folder]
> delete <remote file>
> subfolder create|delete <path>
> quit
```

## Network analysis

The analysis module starts with the server and records, for every command:
upload/download speed (MB/s), transfer time, and response time. Results are
stored in `server/src/results/server_stats.csv` (server view) and
`client/results/client_stats.csv` (client view).

```bash
python tools/make_test_files.py     # create the three test files
python tools/make_graphs.py         # create figures in report_figures/
```
