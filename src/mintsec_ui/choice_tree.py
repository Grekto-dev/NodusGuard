"""Árvore de pastas com caixas de seleção, carregada aos poucos e sem travar a janela."""

from __future__ import annotations

import itertools
import queue
import threading
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import Any

import gi

gi.require_version("Gtk", "3.0")
from gi.repository import GLib, Gtk, Pango  # noqa: E402

from mintsec.backup_plan import PathChoice  # noqa: E402
from mintsec.formatting import display_path  # noqa: E402
from mintsec_ui.a11y import set_accessible  # noqa: E402
from mintsec_ui.i18n import format_ui_bytes, tr  # noqa: E402

_MAX_ROWS_PER_FOLDER = 2000
_ITEM, _NAME, _ACTIVE, _MIXED, _ICON, _SIZE, _SELECTABLE = range(7)


@dataclass(frozen=True)
class TreeItem:
    path: str
    name: str
    is_dir: bool
    size: int | None = None


class ChoiceTree(Gtk.ScrolledWindow):
    """Mostra ``choice`` e a altera conforme o usuário marca e desmarca.

    ``load`` lista uma pasta e ``measure`` (opcional) calcula o tamanho dela; os dois rodam fora da
    interface. ``list_children`` serve para pastas que ainda não foram abertas na árvore.
    """

    def __init__(
        self,
        choice: PathChoice,
        *,
        title: str,
        load: Callable[[str], list[TreeItem]],
        measure: Callable[[str, threading.Event], int | None] | None = None,
        on_changed: Callable[[], None] = lambda: None,
        list_children: Callable[[str], Iterable[str]] | None = None,
    ) -> None:
        super().__init__()
        self.choice = choice
        self._load = load
        self._measure = measure
        self._on_changed = on_changed
        self._list_children = list_children or (lambda _folder: [])
        # Só a interface toca nas linhas: soltar um objeto do GTK em outra thread derruba o aplicativo.
        # Linhas de itens nunca são removidas, e o iterador de um TreeStore vale enquanto a linha existir
        self._rows: dict[int, Gtk.TreeIter] = {}
        self._children: dict[str, list[TreeItem]] = {}
        self._loading: set[str] = set()
        self._stopped = threading.Event()
        # A pasta aberta por último é medida primeiro
        self._to_measure: queue.PriorityQueue[tuple[int, int, str]] = queue.PriorityQueue()
        self._order = itertools.count()

        self.store = Gtk.TreeStore(object, str, bool, bool, str, str, bool)
        self.view = Gtk.TreeView(model=self.store)
        self.view.set_enable_search(False)
        set_accessible(self.view, title, tr("tree.a11y"))

        name_column = Gtk.TreeViewColumn(title)
        name_column.set_expand(True)
        toggle = Gtk.CellRendererToggle()
        toggle.connect("toggled", self._on_toggled)
        name_column.pack_start(toggle, False)
        for attribute, column in (("active", _ACTIVE), ("inconsistent", _MIXED), ("visible", _SELECTABLE)):
            name_column.add_attribute(toggle, attribute, column)
        icon = Gtk.CellRendererPixbuf()
        name_column.pack_start(icon, False)
        name_column.add_attribute(icon, "icon-name", _ICON)
        text = Gtk.CellRendererText(ellipsize=Pango.EllipsizeMode.MIDDLE)
        name_column.pack_start(text, True)
        name_column.add_attribute(text, "text", _NAME)
        self.view.append_column(name_column)
        size_column = Gtk.TreeViewColumn(tr("tree.size"), Gtk.CellRendererText(xalign=1.0), text=_SIZE)
        size_column.set_min_width(110)
        self.view.append_column(size_column)
        self.view.connect("row-expanded", self._on_expanded)
        self.view.connect("row-activated", self._on_activated)

        self.set_policy(Gtk.PolicyType.AUTOMATIC, Gtk.PolicyType.AUTOMATIC)
        self.set_shadow_type(Gtk.ShadowType.IN)
        self.add(self.view)
        if measure is not None:
            threading.Thread(target=self._measure_all, daemon=True).start()

    def stop(self) -> None:
        """Encerra o trabalho em segundo plano; chamar ao fechar o diálogo."""
        self._stopped.set()
        self._to_measure.put((-len(self._children) - 1, next(self._order), ""))
        self._rows.clear()

    def add_top(self, item: TreeItem, *, expand: bool = False) -> None:
        row = self._append(None, item)
        if expand:
            self.view.expand_row(self.store.get_path(row), False)

    def _append(self, parent: Gtk.TreeIter | None, item: TreeItem) -> Gtk.TreeIter:
        size = format_ui_bytes(item.size) if item.size is not None else ""
        icon = "folder-symbolic" if item.is_dir else "text-x-generic-symbolic"
        state = self.choice.state(item.path)
        row = self.store.append(
            parent, [item, display_path(item.name), state == "all", state == "some", icon, size, True]
        )
        if item.is_dir:
            self._append_note(row, tr("tree.loading"))  # a seta de abrir só aparece se houver um filho
            if self._measure is not None and parent is not None:  # no topo há discos inteiros
                self._to_measure.put((-len(self._children), self._remember(row), item.path))
        return row

    def _remember(self, row: Gtk.TreeIter) -> int:
        key = next(self._order)
        self._rows[key] = row.copy()
        return key

    def _append_note(self, parent: Gtk.TreeIter, text: str) -> None:
        self.store.append(parent, [None, text, False, False, "", "", False])

    # --- Carga das pastas ---

    def _on_expanded(self, _view: Gtk.TreeView, row: Gtk.TreeIter, _path: Gtk.TreePath) -> None:
        item = self.store[row][_ITEM]
        first = self.store.iter_children(row)
        is_pending = first is not None and self.store[first][_ITEM] is None and item.path not in self._children
        if not is_pending or item.path in self._loading:
            return
        self._loading.add(item.path)
        key = self._remember(row)

        def _worker() -> None:
            try:
                found: list[TreeItem] | Exception = self._load(item.path)
            except (OSError, RuntimeError) as exc:
                found = exc
            GLib.idle_add(self._show_children, item.path, key, found)

        threading.Thread(target=_worker, daemon=True).start()

    def _show_children(self, folder: str, key: int, found: list[TreeItem] | Exception) -> bool:
        self._loading.discard(folder)
        parent = self._rows.pop(key, None)
        if self._stopped.is_set() or parent is None:
            return False
        items = found if isinstance(found, list) else []
        if isinstance(found, list):  # uma falha pode ser passageira: fechar e abrir a pasta tenta de novo
            self._children[folder] = items
        note = self.store.iter_children(parent)
        for item in items[:_MAX_ROWS_PER_FOLDER]:
            self._append(parent, item)
        if isinstance(found, Exception):
            self.store[note][_NAME] = tr("tree.unreadable")
        elif not items:
            self.store[note][_NAME] = tr("tree.empty")
        elif len(items) > _MAX_ROWS_PER_FOLDER:
            self._append_note(parent, tr("tree.more", count=len(items) - _MAX_ROWS_PER_FOLDER))
        if items:
            self.store.remove(note)
        self.view.expand_row(self.store.get_path(parent), False)
        return False

    def _measure_all(self) -> None:
        while True:
            _priority, key, path = self._to_measure.get()
            if self._stopped.is_set():
                return
            size = self._measure(path, self._stopped) if self._measure is not None else None
            GLib.idle_add(self._show_size, key, size)

    def _show_size(self, key: int, size: int | None) -> bool:
        row = self._rows.pop(key, None)
        if size is not None and not self._stopped.is_set() and row is not None:
            self.store[row][_SIZE] = format_ui_bytes(size)
        return False

    # --- Seleção ---

    def _on_toggled(self, _cell: Gtk.CellRendererToggle, path: str) -> None:
        self.toggle(self.store[path][_ITEM])

    def _on_activated(self, view: Gtk.TreeView, path: Gtk.TreePath, _column: Gtk.TreeViewColumn) -> None:
        item = self.store[path][_ITEM]
        if item is not None and item.is_dir and not view.row_expanded(path):
            view.expand_row(path, False)
        elif item is not None and item.is_dir:
            view.collapse_row(path)
        elif item is not None:
            self.toggle(item)

    def toggle(self, item: TreeItem) -> None:
        def _children(folder: str) -> list[str]:
            if folder in self._children:
                return [child.path for child in self._children[folder]]
            return list(self._list_children(folder))

        if self.choice.state(item.path) == "all":
            self.choice.leave_out(item.path, _children)
        else:
            self.choice.include(item.path, _children)
        self.refresh()
        self._on_changed()

    def refresh(self) -> None:
        def _update(store: Gtk.TreeStore, _path: Gtk.TreePath, row: Gtk.TreeIter) -> bool:
            item = store[row][_ITEM]
            if item is not None:
                state = self.choice.state(item.path)
                store[row][_ACTIVE], store[row][_MIXED] = state == "all", state == "some"
            return False

        self.store.foreach(_update)

    def is_loaded(self, folder: str) -> bool:
        return folder in self._children


def choice_dialog(parent: Gtk.Window, title: str, hint: str, accept: str) -> tuple[Gtk.Dialog, Any]:
    """Janela grande com um texto de orientação e os botões de cancelar e confirmar."""
    dialog = Gtk.Dialog(title=title, transient_for=parent, modal=True)
    dialog.get_style_context().add_class("mintsec-dialog")
    dialog.set_default_size(780, 600)
    for label, response in ((tr("common.cancel"), Gtk.ResponseType.CANCEL), (accept, Gtk.ResponseType.OK)):
        button = dialog.add_button(label, response)
        set_accessible(button, label, label)
    button.get_style_context().add_class("suggested-action")
    area = dialog.get_content_area()
    area.set_border_width(12)
    area.set_spacing(8)
    label = Gtk.Label(label=hint, xalign=0.0)
    label.set_line_wrap(True)
    label.get_style_context().add_class("mintsec-muted")
    area.pack_start(label, False, False, 0)
    return dialog, area
