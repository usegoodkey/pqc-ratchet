import importlib.util
import io
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path

spec = importlib.util.spec_from_file_location("pages_evidence", Path(__file__).parents[1] / "pages_evidence.py")
evidence = importlib.util.module_from_spec(spec)
spec.loader.exec_module(evidence)


def archive(extra=(), no_css=False):
    result = io.BytesIO()
    with tarfile.open(fileobj=result, mode="w") as tar:
        for name in ("./index.html", "./check.sh", "./assets/css/style.css"):
            if no_css and name.endswith(".css"):
                continue
            item = tarfile.TarInfo(name)
            item.size = 1
            tar.addfile(item, io.BytesIO(b"x"))
        for name, kind in extra:
            item = tarfile.TarInfo(name)
            item.type = kind
            if kind == tarfile.SYMTYPE:
                item.linkname = "../secret"
            tar.addfile(item, io.BytesIO(b""))
    return result.getvalue()


class EvidenceTests(unittest.TestCase):
    def test_exact_file_inventory(self):
        self.assertEqual(set(evidence.inventory(archive())), {"index.html", "check.sh", "assets/css/style.css"})

    def test_missing_css(self):
        with self.assertRaises(ValueError):
            evidence.inventory(archive(no_css=True))

    def test_reject_bad_members(self):
        for name, kind in (("./index.html", tarfile.REGTYPE), ("../x", tarfile.REGTYPE),
                           ("/x", tarfile.REGTYPE), ("./link", tarfile.SYMTYPE), ("./index.html/x", tarfile.REGTYPE),
                           ("./hard", tarfile.LNKTYPE)):
            with self.subTest(name=name), self.assertRaises(ValueError):
                evidence.inventory(archive(((name, kind),)))

    def test_reject_trailing_payload(self):
        with self.assertRaises(ValueError):
            evidence.inventory(archive() + b"second payload")

    def test_zip_binding(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "pages.zip"
            with zipfile.ZipFile(path, "w") as zipped:
                zipped.writestr("artifact.tar", archive())
            self.assertEqual(evidence.unpack_zip(path, evidence.sha(path.read_bytes())), archive())
            with self.assertRaises(ValueError):
                evidence.unpack_zip(path, "0" * 64)
            with zipfile.ZipFile(path, "a") as zipped:
                zipped.writestr("other", b"x")
            with self.assertRaises(ValueError):
                evidence.unpack_zip(path, evidence.sha(path.read_bytes()))


if __name__ == "__main__":
    unittest.main()
