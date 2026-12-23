"""Una carpeta que no se puede leer no se salta en silencio."""

import os

import pytest

from leakhound.__main__ import main

pytestmark = pytest.mark.skipif(os.name == "nt" or os.geteuid() == 0, reason="hacen falta permisos de Unix")


@pytest.fixture
def closed(tmp_path):
    folder = tmp_path / "cerrada"
    folder.mkdir()
    (folder / "config.ini").write_text("nada\n")
    folder.chmod(0)
    yield folder
    folder.chmod(0o755)


def test_avisa_de_la_carpeta_y_no_la_da_por_buena(tmp_path, closed, capsys):
    assert main(["scan", str(tmp_path)]) == 2
    assert "cerrada" in capsys.readouterr().err


def test_si_es_la_carpeta_pedida_tambien(closed, capsys):
    assert main(["scan", str(closed)]) == 2
    assert "no se ha podido leer" in capsys.readouterr().err


def test_las_que_no_se_miran_nunca_no_avisan(tmp_path, capsys):
    folder = tmp_path / "node_modules"
    folder.mkdir()
    folder.chmod(0)
    try:
        assert main(["scan", str(tmp_path)]) == 0
    finally:
        folder.chmod(0o755)
    assert capsys.readouterr().err == ""


def test_la_ventana_tambien_lo_cuenta(tmp_path, closed):
    gui = pytest.importorskip("leakhound.gui")
    [line] = gui.search(tmp_path, False).unread
    assert line.startswith("cerrada/ (")
    assert gui.unread_text([]) == ""
    assert gui.unread_text(["a", "b", "c", "d", "e"]) == "Sin mirar: a, b, c y 2 más"
