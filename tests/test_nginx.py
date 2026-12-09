"""Exercise the real nginx parser without touching the installed configuration."""
import errno
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src/sbin"))
from ag_core import NGINX_MAPS, Transformer, ingress
import ag_runtime


@unittest.skipUnless(shutil.which("nginx"), "nginx executable is not available")
class NginxSyntaxTests(unittest.TestCase):
    def test_generated_apache_and_fpm_configurations_compile(self):
        self.compile("closed")

    def test_fail_open_apache_and_fpm_configurations_compile(self):
        self.compile("open")

    def test_selected_paths_compile_in_both_failure_modes(self):
        for mode in ("closed", "open"):
            with self.subTest(mode=mode):
                self.compile(mode, scope="selected", included_paths=["/forums/*", "/help/", "/a space"])

    def test_generic_images_compile_for_all_and_selected_paths(self):
        for mode in ("closed", "open"):
            for scope, paths in (("all", []), ("selected", ["/forums"])):
                with self.subTest(mode=mode, scope=scope):
                    self.compile(mode, image_style="generic", scope=scope, included_paths=paths)

    def compile(self, failure_mode, **scope):
        with tempfile.TemporaryDirectory(prefix="ag-nginx-") as temp:
            root = Path(temp)
            (root / "7").mkdir()
            source = "\n".join(p.read_text() for p in sorted((Path(__file__).parent / "fixtures").glob("*.conf")))
            transformed = Transformer(7, "a" * 64, run=temp, read_include=lambda p: Path(p).read_text(),
                                      failure_mode=failure_mode, **scope).transform(source)
            temporary_paths = " ".join(f"{kind}_temp_path {root}/{kind};" for kind in ("client_body", "proxy", "fastcgi", "scgi", "uwsgi"))
            config = f'''user root root;
error_log stderr;
pid {root}/nginx.pid;
events {{}}
http {{
    access_log off;
    {temporary_paths}
    {NGINX_MAPS}
    {ingress(7, temp)}
    {transformed}
}}
'''
            (root / "nginx.conf").write_text(config)
            result = subprocess.run([shutil.which("nginx"), "-t", "-e", "stderr", "-p", temp + "/", "-c", str(root / "nginx.conf")],
                                    capture_output=True, text=True)
            # This managed workspace forbids sockets even for nginx -t. Require
            # parser success and permit only that specific post-parse limitation.
            self.assertIn("syntax is ok", result.stderr, result.stderr)
            if result.returncode:
                self.assertIn("Operation not permitted", result.stderr, result.stderr)
                self.assertIn("setsockopt", result.stderr, result.stderr)

    def test_live_response_logging_and_restart_after_stale_sockets(self):
        with tempfile.TemporaryDirectory(prefix="ag-nginx-") as temp:
            root = Path(temp)
            private = root / "7"
            private.mkdir()
            with socket.socket(socket.AF_UNIX) as probe:
                try:
                    probe.bind(str(root / "probe.sock"))
                except OSError as exc:
                    if exc.errno not in (errno.EPERM, errno.EACCES):
                        raise
                    self.skipTest("local socket binding is restricted")
            source = f'''server {{
                listen 127.0.0.1:18080;
                access_log {root}/access.log;
                location / {{ default_type text/plain; return 200 "site"; }}
            }}'''
            transformed = Transformer(7, "a" * 64, run=temp).transform(source)
            edge = root / "edge.sock"
            transformed = transformed.replace("127.0.0.1:18080", f"unix:{edge}", 1)
            config = f'''daemon off;
master_process off;
error_log stderr;
pid {root}/nginx.pid;
events {{}}
http {{
    access_log {root}/access.log;
    {" ".join(f"{kind}_temp_path {root}/{kind};" for kind in ("client_body", "proxy", "fastcgi", "scgi", "uwsgi"))}
    {NGINX_MAPS}
    {ingress(7, temp)}
    {transformed}
    server {{
        listen unix:{private}/anubis.sock;
        access_log off;
        location = /origin-error {{ return 504 "origin timeout"; }}
        location = /origin-bad-gateway {{ return 502 "origin bad gateway"; }}
        location = /site {{ proxy_pass http://unix:{private}/router.sock; }}
        location / {{ return 200 "$http_x_plesk_anubis_normalized_path"; }}
    }}
}}
'''
            (root / "nginx.conf").write_text(config)
            nginx = [shutil.which("nginx"), "-e", "stderr", "-p", temp + "/", "-c", str(root / "nginx.conf")]
            def wait_for_edge(process):
                deadline = time.monotonic() + 5
                while not edge.exists() and process.poll() is None and time.monotonic() < deadline:
                    time.sleep(0.02)
                self.assertTrue(edge.exists(), "nginx did not start")

            def request(path):
                with socket.socket(socket.AF_UNIX) as client:
                    client.settimeout(3)
                    client.connect(str(edge))
                    client.sendall(f"GET {path} HTTP/1.0\r\nHost: test\r\n\r\n".encode())
                    with client.makefile("rb") as response:
                        return response.read()

            process = subprocess.Popen(nginx, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
            try:
                wait_for_edge(process)
                self.assertTrue(request("/site").endswith(b"site"))
                normalized = request("/docs//guide?query=1")
                self.assertTrue(normalized.endswith(b"/docs/guide?"), normalized)
                for path, status, body in (("/origin-error", b" 504 ", b"origin timeout"),
                                           ("/origin-bad-gateway", b" 502 ", b"origin bad gateway")):
                    response = request(path)
                    self.assertIn(status, response.splitlines()[0])
                    self.assertTrue(response.endswith(body), response)
                with patch.object(ag_runtime, "RUN", root):
                    ag_runtime.clean_nginx_sockets()
                    self.assertTrue((private / "router.sock").is_socket())
                    (private / "anubis.sock").unlink()
                    outage = request("/protected")
                    self.assertIn(b" 503 ", outage.splitlines()[0])
                    self.assertIn(b"Website protection is temporarily unavailable", outage)
                    process.kill()
                    process.wait(timeout=5)
                    self.assertEqual(len((root / "access.log").read_text().splitlines()), 5)
                    self.assertTrue((private / "router.sock").is_socket())
                    ag_runtime.clean_nginx_sockets()
                    self.assertFalse((private / "router.sock").exists())
                # The public listener is only a Unix socket in this fixture.
                edge.unlink()
                process.communicate(timeout=5)
                process = subprocess.Popen(nginx, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
                wait_for_edge(process)
                self.assertTrue(request("/site").endswith(b"site"))
            finally:
                if process.poll() is None:
                    process.terminate()
                process.communicate(timeout=5)


if __name__ == "__main__":
    unittest.main()
