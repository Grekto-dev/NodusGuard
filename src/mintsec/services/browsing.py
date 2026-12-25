"""Módulo 5: Navegação segura (filtro DNS do sistema, exceções e detecção de DoH)."""

from __future__ import annotations

import json
import re
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from mintsec.contracts import ModuleManifest, ModuleState, ModuleStatus
from mintsec.dns_filter import (
    CANARY_DOMAIN,
    DOMAIN_RE,
    LISTEN_ADDRESS,
    SERVICE_UNIT,
    UPDATE_TIMER,
    UPDATE_UNIT,
    FilterFiles,
    find_conflict,
)
from mintsec.formatting import parse_timestamp
from mintsec.services.base import ModuleService

# Até a 0.3.0 o módulo gravava este arquivo, que mudava o NetworkManager sem filtrar nada.
LEGACY_NM_DROPIN = Path("/etc/NetworkManager/conf.d/99-mintsec-dns.conf")

_LISTS_STALE_AFTER = timedelta(days=7)

BLOCK_CATEGORY_LABELS = {
    "ameaca": "Lista de ameaças: phishing e malware",
    "golpe": "Lista de golpes e lojas falsas",
    "mineracao": "Lista de mineração indesejada",
}


def _conflict_text(conflict: tuple[str, str]) -> str:
    kind, link = conflict
    return {
        "vpn": f"Em pausa: a VPN {link} cuida de todo o DNS. O filtro volta sozinho quando ela desconectar.",
        "global": "O systemd-resolved está configurado para usar outro DNS em todos os domínios (Domains=~.).",
        "dns_over_tls": (
            "O DNS criptografado (DNS sobre TLS) está ligado neste sistema e o filtro o desligaria. "
            "Desligue-o antes, se preferir o filtro."
        ),
        "resolv_conf": "O /etc/resolv.conf não aponta para o systemd-resolved, e alguns programas escapariam do filtro.",
    }[kind]


def _validate_domain(domain: str) -> str:
    clean = str(domain).strip().lower().rstrip(".")
    if not DOMAIN_RE.match(clean):
        raise ValueError(f"Domínio inválido: {domain}")
    return clean


class BrowsingService(ModuleService):
    """Liga e desliga o filtro DNS e informa se ele está de fato em uso."""

    def __init__(
        self,
        *,
        manifest: ModuleManifest,
        config_store: Any,
        pending_store: Any,
        history_store: Any,
        package_inspector: Any = None,
        runner: Any = None,
        authorizer: Any = None,
        filter_files: FilterFiles | None = None,
        legacy_dropin: Path = LEGACY_NM_DROPIN,
    ) -> None:
        super().__init__(
            manifest=manifest,
            config_store=config_store,
            pending_store=pending_store,
            history_store=history_store,
            package_inspector=package_inspector,
            runner=runner,
            authorizer=authorizer,
        )
        self.files = filter_files or FilterFiles()
        self.legacy_dropin = legacy_dropin
        self._doh_cache: tuple[str, tuple[tuple[str, int, int], ...], list[dict[str, str]]] | None = None

    def detect_vpn_private_domains(self) -> list[str]:
        """Consulta domínios privados de VPN ativos via resolvectl (somente leitura)."""
        resolvectl = self.runner.which("resolvectl")
        if not resolvectl:
            return []
        res = self.runner.run([resolvectl, "domain"], timeout=3.0)
        if res.returncode != 0:
            return []
        domains: list[str] = []
        for line in res.stdout.splitlines():
            if not any(tok in line for tok in ("tun", "wg", "tailscale", "vpn")):
                continue
            for part in line.split(":", 1)[-1].split():
                clean = part.lstrip("~")
                if "." in clean and clean not in domains:
                    domains.append(clean)
        return domains

    def detect_browser_doh(self, home_dir: Path | None = None) -> list[dict[str, str]]:
        """Inspeciona (somente leitura) se Firefox/Chromium usam DoH próprio fora do filtro."""
        base = home_dir or Path.home()
        candidate_files: list[Path] = []
        ff_root = base / ".mozilla/firefox"
        if ff_root.is_dir():
            candidate_files.extend(sorted(ff_root.glob("*/prefs.js")))
        for _, rel in (
            ("Chromium", ".config/chromium/Default/Preferences"),
            ("Google Chrome", ".config/google-chrome/Default/Preferences"),
        ):
            pref_file = base / rel
            if pref_file.is_file():
                candidate_files.append(pref_file)

        sig_list: list[tuple[str, int, int]] = []
        for fpath in candidate_files:
            try:
                st = fpath.stat()
                sig_list.append((str(fpath), int(st.st_mtime_ns), int(st.st_size)))
            except OSError:
                continue
        sig = tuple(sig_list)
        if self._doh_cache is not None and self._doh_cache[0] == str(base) and self._doh_cache[1] == sig:
            return [dict(item) for item in self._doh_cache[2]]

        warnings: list[dict[str, str]] = []
        if ff_root.is_dir():
            for prefs in ff_root.glob("*/prefs.js"):
                try:
                    txt = prefs.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue
                if "network.trr.mode" not in txt:
                    continue
                match = re.search(r'user_pref\("network\.trr\.mode",\s*(\d+)\)', txt)
                if match and int(match.group(1)) in (2, 3):
                    warnings.append(
                        {
                            "browser": "Firefox",
                            "profile": prefs.parent.name,
                            "detail": "DNS sobre HTTPS (DoH) próprio ativado; consultas do navegador ficam fora da cobertura local.",
                        }
                    )

        for br_name, rel in (
            ("Chromium", ".config/chromium/Default/Preferences"),
            ("Google Chrome", ".config/google-chrome/Default/Preferences"),
        ):
            pref_file = base / rel
            if pref_file.is_file():
                try:
                    raw_txt = pref_file.read_text(encoding="utf-8", errors="replace")
                    if "dns_over_https" not in raw_txt:
                        continue
                    data = json.loads(raw_txt)
                    doh_mode = data.get("dns_over_https", {}).get("mode", "")
                    # "automatic" só usa DoH com provedores que o navegador reconhece, nunca com o filtro
                    if doh_mode == "secure":
                        warnings.append(
                            {
                                "browser": br_name,
                                "profile": "Default",
                                "detail": f"DoH próprio ({doh_mode}) ativo no navegador fora da cobertura do filtro local.",
                            }
                        )
                except Exception:
                    pass
        self._doh_cache = (str(base), sig, [dict(item) for item in warnings])
        return warnings

    def is_filtering(self) -> bool:
        """Resolve um nome que só o filtro conhece e confirma que ele é o único caminho."""
        res = self.runner.run(["getent", "ahostsv4", CANARY_DOMAIN], timeout=8.0)
        answered = res.returncode == 0 and res.stdout.split()[:1] == [LISTEN_ADDRESS]
        return answered and self.find_conflict() is None

    def find_conflict(self) -> tuple[str, str] | None:
        """Configuração de DNS que impede o filtro de atuar, como (tipo, interface)."""
        domains, dns_over_tls = (
            self.runner.run(["resolvectl", what], timeout=5.0).stdout for what in ("domain", "dnsovertls")
        )
        return find_conflict(domains, dns_over_tls)

    def lookup_block_origin(self, domain: str) -> dict[str, Any]:
        """Informa se o domínio está nas listas e por qual delas."""
        clean = _validate_domain(domain)
        found = self.files.find_block(clean)
        if found is not None:
            rule, category = found
            return {
                "domain": clean,
                "blocked": True,
                "rule": rule,
                "origin": BLOCK_CATEGORY_LABELS.get(category, category),
            }
        labels = clean.split(".")
        allowed = {".".join(labels[i:]) for i in range(len(labels))} & set(self.files.exceptions())
        origin = "Exceção local ativa" if allowed else "Não está nas listas de bloqueio"
        return {"domain": clean, "blocked": False, "rule": "", "origin": origin}

    def _change_exceptions(self, domain: str, *, allow: bool) -> ModuleStatus:
        clean = _validate_domain(domain)
        current = set(self.files.exceptions())
        self.files.set_exceptions(current | {clean} if allow else current - {clean})
        self._systemctl("try-reload-or-restart", SERVICE_UNIT)
        return self.query_status()

    def add_local_exception(self, domain: str) -> ModuleStatus:
        return self._change_exceptions(domain, allow=True)

    def remove_local_exception(self, domain: str) -> ModuleStatus:
        return self._change_exceptions(domain, allow=False)

    def query_status(self) -> ModuleStatus:
        engine = self.package_inspector.inspect_package("dnsmasq-base", binaries=["dnsmasq"])
        details: dict[str, Any] = {
            "domains": 0,
            "updated_at": None,
            "local_exceptions": self.files.exceptions(),
            "vpn_private_domains": self.detect_vpn_private_domains(),
            "doh_warnings": self.detect_browser_doh(),
        }
        if not engine.installed:
            return self.build_status(
                state=ModuleState.AUSENTE,
                installed_version=None,
                package_origin="Não instalado",
                mode_summary="Filtro DNS local não instalado",
                evidence="Nenhum motor DNS local instalado.",
                details=details,
            )

        lists = self.files.status()
        details.update(domains=int(lists.get("domains") or 0), updated_at=lists.get("updated_at"))
        updated = parse_timestamp(lists.get("updated_at"))
        stale = updated is None or datetime.now().astimezone() - updated > _LISTS_STALE_AFTER
        if self.is_filtering():
            state = ModuleState.DEGRADADO if stale else ModuleState.ATIVO
            mode_summary = f"Filtro DNS ativo · {details['domains']} domínio(s) bloqueado(s)"
            evidence = (
                "Listas de bloqueio desatualizadas há mais de 7 dias."
                if stale
                else "Consultas do sistema passam pelo filtro; domínios privados de VPN preservados."
            )
        elif self._module_enabled_flag(False):
            state = ModuleState.DEGRADADO
            conflict = self.find_conflict()
            if conflict is not None:
                mode_summary = "Filtro DNS em pausa"
                evidence = _conflict_text(conflict)
            else:
                mode_summary = "Filtro DNS ligado, mas sem efeito"
                evidence = "As consultas do sistema não estão passando pelo filtro. Ative de novo para corrigir."
        else:
            state = ModuleState.DESATIVADO
            mode_summary = "Filtro DNS desativado"
            evidence = "Ative para bloquear domínios de golpes, malware e mineração."
        return self.build_status(
            state=state,
            installed_version=engine.version,
            package_origin=engine.origin,
            mode_summary=mode_summary,
            evidence=evidence,
            last_confirmed_at=lists.get("checked_at"),
            degraded_reason=evidence if state == ModuleState.DEGRADADO else None,
            details=details,
        )

    # --- Executado pelo serviço root ---

    def _systemctl(self, *args: str, timeout: float = 60.0) -> None:
        res = self.runner.run(["systemctl", *args], timeout=timeout)
        if res.returncode != 0:
            raise RuntimeError(f"systemctl {' '.join(args)}: {res.stderr.strip() or 'falhou'}")

    def _remove_legacy_dropin(self) -> None:
        if self.legacy_dropin.is_file():
            self.legacy_dropin.unlink()
            self.runner.run(["systemctl", "reload", "NetworkManager.service"], timeout=20.0)

    def configure(self, **options: Any) -> ModuleStatus:
        if options:
            raise ValueError("O filtro de navegação não aceita opções.")
        return self.query_status()

    def enable(self, **options: Any) -> ModuleStatus:
        self.configure(**options)
        self._remove_legacy_dropin()
        if not self.files.has_lists:
            self._systemctl("start", UPDATE_UNIT, timeout=150.0)
        try:
            self._systemctl("enable", SERVICE_UNIT, UPDATE_TIMER)
            # Zera a contagem de partidas: tentativas anteriores não podem impedir esta
            self.runner.run(["systemctl", "reset-failed", SERVICE_UNIT], timeout=20.0)
            self._systemctl("restart", SERVICE_UNIT, UPDATE_TIMER)
            if not self.is_filtering():
                conflict = self.find_conflict()
                if conflict is None:
                    raise RuntimeError("O filtro iniciou, mas o DNS do sistema não passou a usá-lo.")
                if conflict[0] != "vpn":  # uma VPN é passageira; o resto exige decisão do usuário
                    raise RuntimeError(_conflict_text(conflict))
        except RuntimeError:
            # Melhor sem filtro do que com o DNS num meio-termo
            self.runner.run(["systemctl", "disable", "--now", SERVICE_UNIT, UPDATE_TIMER], timeout=60.0)
            raise
        self._set_module_enabled_flag(True)
        self.record_event(
            action="Filtro DNS local ativado",
            reason="O filtro entra em vigor sempre que nenhuma VPN controla todo o DNS.",
            confirmation_state="confirmed",
            actor="user",
            reversible=True,
        )
        return self.query_status()

    def disable(self, *, revert_suite_changes: bool = False) -> ModuleStatus:
        self._systemctl("disable", "--now", SERVICE_UNIT, UPDATE_TIMER)
        self._remove_legacy_dropin()
        if revert_suite_changes:
            self.files.set_exceptions([])
        self._set_module_enabled_flag(False)
        self.record_event(
            action="Filtro DNS local desativado",
            reason="Configuração DNS anterior restaurada.",
            confirmation_state="confirmed",
            actor="user",
        )
        return self.query_status()
