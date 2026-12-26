"""Filtro DNS que bloqueia golpes, malware e mineração em todo o sistema.

Como funciona: um dnsmasq próprio, só em 127.0.0.77, responde "não existe" para os domínios
das listas e repassa o resto ao DNS da rede. Uma interface virtual (nodus0) diz ao
systemd-resolved para usar esse dnsmasq por padrão. Isso não altera arquivos de rede:
removida a interface, o DNS volta ao normal na hora, inclusive se o filtro cair. VPNs com
domínios próprios (Tailscale, corporativas) continuam atendidas pelo DNS delas, porque o
resolved prefere a rota mais específica.

Quando uma VPN assume todo o DNS, o resolved perguntaria aos dois ao mesmo tempo: o bloqueio
falharia e as consultas vazariam da VPN para a rede local. O filtro então se retira e volta
sozinho quando a VPN sai.

Este módulo é executado como root pelas unidades mintsec-dnsfilter*.service
(comandos run, detach e update) e lido, sem privilégio, pelo painel.
"""

from __future__ import annotations

import fcntl
import json
import os
import re
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

STATE_DIR = Path("/var/lib/nodusguard-dns")
SERVICE_UNIT = "mintsec-dnsfilter.service"
UPDATE_UNIT = "mintsec-dnsfilter-update.service"
UPDATE_TIMER = "mintsec-dnsfilter-update.timer"

LISTEN_ADDRESS = "127.0.0.77"  # em loopback, o Docker não o repassa aos contêineres
LINK_NAME = "nodus0"
LINK_ADDRESS = "192.0.2.77/32"  # faixa reservada para documentação: nunca sai do computador
# Só existe dentro do filtro: resolver este nome prova que as consultas passam por ele.
CANARY_DOMAIN = "filtro-ativo.nodusguard.internal"

_BLOCKED = "blocked.conf"
_ACTIVE = "servers.conf"  # as listas já com as exceções do usuário aplicadas
_UPSTREAM = "upstream.conf"
_EXCEPTIONS = "exceptions.json"
_STATUS = "status.json"
_MAX_LIST_BYTES = 30_000_000
_MAX_DOMAINS = 1_000_000  # hoje são 270 mil; cada milhão ocupa uns 80 MB no dnsmasq
_DOWNLOAD_SECONDS = 180.0  # o systemd dá 10 minutos para as três listas
_MIN_KEPT_RATIO = 0.5
_POLL_SECONDS = 1.0
_FULL_CHECK_SECONDS = 30.0

RESOLV_CONF = Path("/etc/resolv.conf")
_STUB_ADDRESS = "127.0.0.53"
# O arquivo do NetworkManager só tem o DNS da rede; o do resolved inclui o próprio filtro e as VPNs
_NETWORK_DNS_FILES = (Path("/run/NetworkManager/no-stub-resolv.conf"), Path("/run/systemd/resolve/resolv.conf"))

DOMAIN_RE = re.compile(
    r"^(?=.{4,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+\Z"
)

# Um erro de lista não pode deixar o computador sem atualizações nem o usuário sem saída.
NEVER_BLOCK = frozenset(
    {
        "archive.ubuntu.com", "clamav.net", "debian.org", "github.com", "githubusercontent.com",
        "google.com", "launchpad.net", "linuxmint.com", "mozilla.org", "ubuntu.com",
        "nodusguard.internal",  # onde fica o CANARY_DOMAIN: bloqueado, o filtro pareceria quebrado
    }
)  # fmt: skip

# Categorias de país, como com.br e co.uk: bloquear uma tiraria do ar todos os sites registrados nela
_REGISTRY_RE = re.compile(r"^(?:[a-z0-9-]+\.br|(?:ac|co|com|edu|go|gob|gouv|gov|gub|mil|ne|net|or|org)\.[a-z]{2})\Z")
# Têm o mesmo formato, mas são domínios comuns que as listas bloqueiam de propósito
_NOT_REGISTRIES = frozenset({"co.cc", "co.gp", "edu.eu", "go.ly"})


@dataclass(frozen=True)
class BlockList:
    category: str
    url: str
    minimum: int  # abaixo disto a resposta não é a lista, e sim um erro


# HaGeZi: GPL-3.0. NoCoin: MIT. As listas são baixadas da origem, não redistribuídas.
BLOCK_LISTS = (
    BlockList(
        "ameaca",
        "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif.medium-onlydomains.txt",
        50_000,
    ),
    BlockList(
        "golpe",
        "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/fake-onlydomains.txt",
        1_000,
    ),
    BlockList(
        "mineracao", "https://raw.githubusercontent.com/hoshsadiq/adblock-nocoin-list/master/hosts.txt", 100
    ),
)


def parse_domains(text: str) -> set[str]:
    """Extrai domínios de listas simples ou no formato hosts, ignorando o que não for domínio."""
    domains: set[str] = set()
    for line in text.splitlines():
        fields = line.split("#", 1)[0].split()
        if not fields:
            continue
        name = (fields[1] if len(fields) == 2 and fields[0] in ("0.0.0.0", "127.0.0.1") else fields[0]).lower()
        if DOMAIN_RE.match(name) and not name.replace(".", "").isdigit():
            domains.add(name)
            if len(domains) > _MAX_DOMAINS:
                raise ValueError("lista com domínios demais")
    return domains


def _parents(domain: str) -> Iterable[str]:
    labels = domain.split(".")
    return (".".join(labels[i:]) for i in range(len(labels)))


def protects_system(domain: str) -> bool:
    """Bloquear este domínio atingiria um serviço essencial, parte dele ou os sites de um país?"""
    if _REGISTRY_RE.match(domain) and domain not in _NOT_REGISTRIES:
        return True
    return any(parent in NEVER_BLOCK for parent in _parents(domain)) or any(
        essential.endswith(f".{domain}") for essential in NEVER_BLOCK
    )


def _nameservers(path: Path) -> list[str]:
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []
    return [fields[1] for fields in map(str.split, lines) if len(fields) >= 2 and fields[0] == "nameserver"]


def _by_link(output: str) -> dict[str, list[str]]:
    """Interpreta a saída do resolvectl: "Global: x" e "Link 3 (wg0): y z", que pode continuar abaixo."""
    result: dict[str, list[str]] = {}
    link = ""
    for line in output.splitlines():
        match = re.match(r"^(?:Link \d+ \((.+?)\)|(Global)):(.*)$", line)
        if match:
            link = match[1] or ""
            result[link] = match[3].split()
        elif line[:1].isspace():
            result.setdefault(link, []).extend(line.split())
    return result


def find_conflict(domains: str, dns_over_tls: str, resolv_conf: Path | None = None) -> tuple[str, str] | None:
    """Motivo para o filtro não poder atuar, como (tipo, interface), ou None.

    Recebe as saídas de ``resolvectl domain`` e ``resolvectl dnsovertls``.
    """
    resolv_conf = resolv_conf or RESOLV_CONF
    if resolv_conf.exists() and set(_nameservers(resolv_conf)) != {_STUB_ADDRESS}:
        return "resolv_conf", ""
    for link, names in _by_link(domains).items():
        if link != LINK_NAME and "~." in names:
            return ("vpn", link) if link else ("global", "")
    for link, mode in _by_link(dns_over_tls).items():
        if link != LINK_NAME and mode[:1] in (["yes"], ["opportunistic"]):
            return "dns_over_tls", link
    return None


def _write_public(path: Path, text: str) -> None:
    """Grava de forma atômica um arquivo que o painel e o dnsmasq leem sem privilégio."""
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise


def _read_json(path: Path, default: Any) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default


def _download(url: str) -> str:
    import http.client  # só quando há rede a usar: carregam vários MB
    import urllib.request

    request = urllib.request.Request(url, headers={"User-Agent": "NodusGuard"})
    deadline = time.monotonic() + _DOWNLOAD_SECONDS
    data = bytearray()
    try:
        with urllib.request.urlopen(request, timeout=20) as response:  # noqa: S310 - endereços fixos https
            if url.startswith("https:") and not response.url.startswith("https:"):
                raise ValueError("a lista foi desviada para um endereço sem criptografia")
            while chunk := response.read1(1 << 16):
                data += chunk
                if len(data) > _MAX_LIST_BYTES:
                    raise ValueError("Lista de bloqueio maior que o esperado.")
                if time.monotonic() > deadline:
                    raise TimeoutError("a lista demorou demais para chegar")
            # O último domínio, cortado, bloquearia outro site: exemplo.com.br viraria exemplo.com
            if response.length:
                raise ValueError("a lista chegou incompleta")
            if response.length is None:  # o servidor não disse o tamanho: só valem linhas terminadas
                del data[data.rfind(b"\n") + 1 :]
    except http.client.HTTPException as exc:
        raise OSError(f"resposta inválida do servidor ({type(exc).__name__})") from exc
    return data.decode("utf-8", "replace")


class FilterFiles:
    """Listas, exceções e situação do filtro em disco."""

    def __init__(self, state_dir: Path = STATE_DIR) -> None:
        self.dir = state_dir

    @property
    def has_lists(self) -> bool:
        return (self.dir / _BLOCKED).is_file()

    def status(self) -> dict[str, Any]:
        data = _read_json(self.dir / _STATUS, {})
        return data if isinstance(data, dict) else {}

    def exceptions(self) -> list[str]:
        data = _read_json(self.dir / _EXCEPTIONS, [])
        return [d for d in data if isinstance(d, str) and DOMAIN_RE.match(d)] if isinstance(data, list) else []

    def set_exceptions(self, domains: Iterable[str]) -> None:
        _write_public(self.dir / _EXCEPTIONS, json.dumps(sorted(set(domains))))
        if self.has_lists:
            self._write_active_rules()

    def find_block(self, domain: str) -> tuple[str, str] | None:
        """Regra que bloqueia o domínio, como (domínio da regra, categoria)."""
        if any(parent in self.exceptions() for parent in _parents(domain)):
            return None
        wanted = {f"server=/{parent}/": parent for parent in _parents(domain)}
        category = ""
        best: tuple[str, str] | None = None
        try:
            with (self.dir / _BLOCKED).open(encoding="utf-8") as handle:
                for line in handle:
                    line = line.rstrip("\n")
                    if line.startswith("# categoria="):
                        category = line.partition("=")[2]
                    elif line in wanted and (best is None or len(wanted[line]) > len(best[0])):
                        best = (wanted[line], category)
        except OSError:
            return None
        return best

    def update(self, fetch: Callable[[str], str] = _download) -> dict[str, Any]:
        """Baixa as listas. Uma lista que falhar mantém a versão anterior dela."""
        previous = self._current_by_category()
        by_category: dict[str, set[str]] = {}
        failures: list[str] = []
        for source in BLOCK_LISTS:
            old = previous.get(source.category, set())
            try:
                new = {d for d in parse_domains(fetch(source.url)) if not protects_system(d)}
                if len(new) < max(source.minimum, len(old) * _MIN_KEPT_RATIO):
                    raise ValueError(f"lista com apenas {len(new)} domínios")
                if sum(map(len, by_category.values())) + len(new) > _MAX_DOMAINS:
                    raise ValueError("lista com domínios demais")
            except (OSError, ValueError) as exc:
                failures.append(f"{source.category}: {exc}")
                new = old
            by_category[source.category] = new
        if not any(by_category.values()):
            raise RuntimeError(f"Nenhuma lista de bloqueio pôde ser baixada ({'; '.join(failures)}).")

        parts: list[str] = []
        seen: set[str] = set()
        for category, domains in by_category.items():
            parts.append(f"# categoria={category}")
            parts += [f"server=/{domain}/" for domain in sorted(domains - seen)]
            seen |= domains
        _write_public(self.dir / _BLOCKED, "\n".join(parts) + "\n")
        self._write_active_rules()
        now = datetime.now().astimezone().isoformat(timespec="seconds")
        status = {
            "checked_at": now,
            # Com falha, mantém a data anterior para que o painel acabe avisando
            "updated_at": (failures and self.status().get("updated_at")) or now,
            "domains": len(seen),
            "failures": failures,
        }
        _write_public(self.dir / _STATUS, json.dumps(status, ensure_ascii=False))
        return status

    def _current_by_category(self) -> dict[str, set[str]]:
        result: dict[str, set[str]] = {}
        category = ""
        try:
            for line in (self.dir / _BLOCKED).read_text(encoding="utf-8").splitlines():
                if line.startswith("# categoria="):
                    category = line.partition("=")[2]
                elif line.startswith("server=/"):
                    result.setdefault(category, set()).add(line[len("server=/") : -1])
        except OSError:
            pass
        return result

    def _write_active_rules(self) -> None:
        """Junta listas e exceções num arquivo que o dnsmasq relê com SIGHUP."""
        allowed = set(self.exceptions())
        lines = (self.dir / _BLOCKED).read_text(encoding="utf-8").splitlines(keepends=True)
        if allowed:
            # Liberar um domínio libera também os subdomínios que tenham regra própria
            lines = [
                line
                for line in lines
                if not line.startswith("server=/")
                or not any(parent in allowed for parent in _parents(line.split("/", 2)[1]))
            ]
        # "#" devolve o domínio ao DNS normal, mesmo que um domínio acima dele esteja bloqueado
        lines += [f"server=/{domain}/#\n" for domain in sorted(allowed)]
        _write_public(self.dir / _ACTIVE, "".join(lines))

    def write_upstream(self, sources: Iterable[Path] = _NETWORK_DNS_FILES) -> None:
        """Anota os servidores DNS da rede; o dnsmasq percebe a mudança sozinho."""
        servers: list[str] = []
        for source in sources:
            servers = [s for s in _nameservers(source) if s not in (LISTEN_ADDRESS, _STUB_ADDRESS)]
            if servers:
                break
        text = "".join(f"nameserver {server}\n" for server in servers)
        path = self.dir / _UPSTREAM
        if not path.is_file() or path.read_text(encoding="utf-8") != text:
            _write_public(path, text)

    def write_config(self) -> Path:
        self._write_active_rules()
        self.write_upstream()
        lines = [
            "port=53",
            f"listen-address={LISTEN_ADDRESS}",
            "bind-interfaces",
            "pid-file=",  # o arquivo padrão pertence ao dnsmasq do sistema, se houver
            "no-hosts",
            "user=nobody",
            "cache-size=2000",
            f"resolv-file={self.dir / _UPSTREAM}",
            f"servers-file={self.dir / _ACTIVE}",
            f"address=/{CANARY_DOMAIN}/{LISTEN_ADDRESS}",
        ]
        path = self.dir / "dnsmasq.conf"
        _write_public(path, "\n".join(lines) + "\n")
        return path


# --- Comandos executados como root pelo systemd ---


def _run(*argv: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(argv, check=check, capture_output=True, text=True, timeout=20)


def _answers_directly() -> bool:
    """Pergunta ao dnsmasq sem passar pelo DNS do sistema."""
    question = b"".join(bytes([len(p)]) + p.encode() for p in CANARY_DOMAIN.split(".")) + b"\0"
    query = struct.pack(">HHHHHH", 0x4E47, 0x0100, 1, 0, 0, 0) + question + struct.pack(">HH", 1, 1)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(0.5)
        try:
            sock.sendto(query, (LISTEN_ADDRESS, 53))
            return sock.recv(512).endswith(socket.inet_aton(LISTEN_ADDRESS))
        except OSError:
            return False


def _detach() -> None:
    _run("ip", "link", "delete", LINK_NAME, check=False)
    _run("resolvectl", "flush-caches", check=False)


def _attach() -> None:
    _run("ip", "link", "delete", LINK_NAME, check=False)
    _run("ip", "link", "add", LINK_NAME, "type", "dummy")
    try:
        _run("ip", "address", "add", LINK_ADDRESS, "dev", LINK_NAME)
        _run("ip", "link", "set", LINK_NAME, "up")
        _run("resolvectl", "dns", LINK_NAME, LISTEN_ADDRESS)
        _run("resolvectl", "dnsovertls", LINK_NAME, "no")  # o trecho até o filtro não sai do computador
        _run("resolvectl", "domain", LINK_NAME, "~.")
        _run("resolvectl", "flush-caches")
    except (subprocess.SubprocessError, OSError):
        _detach()
        raise


def _link_has_address() -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        try:
            fcntl.ioctl(sock, 0x8915, struct.pack("256s", LINK_NAME.encode()))  # SIOCGIFADDR
            return True
        except OSError:
            return False


class FilterDaemon:
    """Mantém o dnsmasq no ar e só desvia o DNS do sistema enquanto isso for seguro."""

    def __init__(self, files: FilterFiles) -> None:
        self.files = files
        self._reload = False
        self._note = ""
        self._notify_socket: str | None = None

    def run(self) -> None:
        signal.signal(signal.SIGTERM, lambda *_args: sys.exit(0))
        signal.signal(signal.SIGHUP, lambda *_args: setattr(self, "_reload", True))
        self._notify_socket = os.environ.pop("NOTIFY_SOCKET", None)  # os comandos chamados também o usariam
        config = self.files.write_config()
        dnsmasq = subprocess.Popen(["/usr/sbin/dnsmasq", "--keep-in-foreground", f"--conf-file={config}"])
        try:
            deadline = time.monotonic() + 15
            while not _answers_directly():
                if dnsmasq.poll() is not None or time.monotonic() > deadline:
                    raise RuntimeError("O filtro não respondeu; o DNS do sistema não foi alterado.")
                time.sleep(0.2)
            self._watch(dnsmasq)
        finally:
            _detach()
            dnsmasq.terminate()
            dnsmasq.wait(timeout=10)

    def _watch(self, dnsmasq: subprocess.Popen[bytes]) -> None:
        seen: object = None
        checked_at = 0.0
        ready = False
        while dnsmasq.poll() is None:
            if self._reload:
                self._reload = False
                dnsmasq.send_signal(signal.SIGHUP)
                _run("resolvectl", "flush-caches", check=False)
            current = self._network_state()
            if current != seen or time.monotonic() - checked_at > _FULL_CHECK_SECONDS:
                checked_at = time.monotonic()
                try:
                    self.sync()
                    seen = current
                except (OSError, subprocess.SubprocessError) as exc:
                    self._say(f"a rede ainda não aceitou o filtro, nova tentativa em seguida: {exc}")
            if not ready:
                ready = True
                _notify_ready(self._notify_socket)
            time.sleep(_POLL_SECONDS)
        raise RuntimeError("O dnsmasq encerrou.")

    @staticmethod
    def _network_state() -> object:
        """O resolved reescreve seu arquivo a cada mudança de DNS ou domínio de qualquer interface."""
        stamps = []
        for path in (*_NETWORK_DNS_FILES, RESOLV_CONF):
            try:
                st = path.stat()
                stamps.append((st.st_ino, st.st_mtime_ns))
            except OSError:
                stamps.append(None)
        return stamps, _link_has_address()

    def sync(self) -> None:
        """Liga ou retira o filtro conforme a situação atual da rede."""
        self.files.write_upstream()
        domains = _run("resolvectl", "domain").stdout
        conflict = find_conflict(domains, _run("resolvectl", "dnsovertls").stdout)
        if conflict is not None:
            if LINK_NAME in _by_link(domains):
                _detach()
            self._say(f"em pausa: {' '.join(conflict)}")
        elif not _link_has_address() or _by_link(domains).get(LINK_NAME) != ["~."]:
            _attach()
            self._say("filtrando")

    def _say(self, note: str) -> None:
        if note != self._note:
            self._note = note
            print(f"nodusguard-dns: {note}", flush=True)


def _notify_ready(address: str | None) -> None:
    if address:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
            sock.sendto(b"READY=1", "\0" + address[1:] if address.startswith("@") else address)


def main(argv: list[str] | None = None) -> int:
    command = (argv if argv is not None else sys.argv[1:])[:1]
    files = FilterFiles()
    try:
        if command == ["run"]:
            if not files.has_lists:
                raise RuntimeError("Listas de bloqueio ainda não baixadas.")
            FilterDaemon(files).run()
        elif command == ["detach"]:
            _detach()
        elif command == ["update"]:
            status = files.update()
            print(json.dumps(status, ensure_ascii=False))
            reload = _run("systemctl", "try-reload-or-restart", SERVICE_UNIT, check=False)
            if reload.returncode != 0:
                raise RuntimeError(f"As listas foram baixadas, mas não entraram em vigor: {reload.stderr.strip()}")
        else:
            print("uso: mint-security-dns run|detach|update", file=sys.stderr)
            return 2
    except (RuntimeError, OSError, subprocess.SubprocessError) as exc:
        print(f"nodusguard-dns: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
