"""Senha das cópias guardada no chaveiro da sessão (GNOME Keyring ou compatível)."""

from __future__ import annotations

from typing import Any


class SecretStoreError(RuntimeError):
    pass


class SecretStore:
    """Guarda uma senha por destino de cópia. Nunca grava senha em arquivo do NodusGuard."""

    def _backend(self) -> tuple[Any, Any]:
        try:
            import gi

            gi.require_version("Secret", "1")
            from gi.repository import Secret
        except (ImportError, ValueError) as exc:
            raise SecretStoreError("Chaveiro do sistema indisponível.") from exc
        schema = Secret.Schema.new(
            "org.mintsecurity.Suite.Backup", Secret.SchemaFlags.NONE, {"repo": Secret.SchemaAttributeType.STRING}
        )
        return Secret, schema

    def save(self, repo: str, password: str) -> None:
        from gi.repository import GLib

        secret, schema = self._backend()
        try:
            stored = secret.password_store_sync(
                schema, {"repo": repo}, secret.COLLECTION_DEFAULT, "NodusGuard: senha das cópias", password, None
            )
        except GLib.Error as exc:
            raise SecretStoreError(f"O chaveiro recusou a senha: {exc.message}") from exc
        if not stored:
            raise SecretStoreError("O chaveiro não guardou a senha.")

    def load(self, repo: str) -> str | None:
        """Senha guardada, ou None se não houver ou o chaveiro estiver bloqueado."""
        from gi.repository import GLib

        try:
            secret, schema = self._backend()
            return secret.password_lookup_sync(schema, {"repo": repo}, None)
        except (SecretStoreError, GLib.Error):
            return None

    def forget(self, repo: str) -> None:
        from gi.repository import GLib

        try:
            secret, schema = self._backend()
            secret.password_clear_sync(schema, {"repo": repo}, None)
        except (SecretStoreError, GLib.Error):
            pass
