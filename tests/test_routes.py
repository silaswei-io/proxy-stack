"""The verifier resolves public aliases against the physical private manifest."""
import io
import fcntl
import json
import os
import re
import tempfile
import unittest
import urllib.error
from contextlib import redirect_stdout
from email.message import Message
from pathlib import Path
from unittest.mock import patch

from proxy_stack.cli import main, verify
from proxy_stack.model import Settings
from proxy_stack.routes import (
    UNIVERSAL_QUERY_ALLOWED,
    UNIVERSAL_QUERY_CLASH,
    UNIVERSAL_UA_CLASH,
    asset_paths,
    labelled_paths,
    universal_path,
)
from proxy_stack.storage import Store


class VerifyRoutesTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.store = Store(Path(self.temp.name).resolve() / 'data')
        self.store.init(Settings('proxy.example.com', 'Test'))
        self.token = self.store.state()['users']['owner']['token']
        self.paths = asset_paths(self.token)
        self.calls = []

    def open(self, request, timeout):
        url = request if isinstance(request, str) else request.full_url
        raw = url.removeprefix('https://proxy.example.com')
        method = 'GET' if isinstance(request, str) else request.get_method()
        ua = '' if isinstance(request, str) else (request.get_header('User-agent') or '')
        self.calls.append((raw, method))
        uni = universal_path(self.token)
        if raw == uni or raw.startswith(uni + '?'):
            query = raw.split('?', 1)[1] if '?' in raw else ''
            if '?' in raw and not re.fullmatch(UNIVERSAL_QUERY_ALLOWED, query):
                raise urllib.error.HTTPError(url, 404, 'not found', None, None)
            is_clash = bool(re.fullmatch(UNIVERSAL_QUERY_CLASH, query)) or (
                '?' not in raw and bool(re.search(UNIVERSAL_UA_CLASH, ua))
            )
            name = 'sub/' + self.token + ('/clash.yaml' if is_clash else '/base64.txt')
            mime = 'application/yaml' if is_clash else 'text/plain'
            filename = 'proxy-stack.yaml' if is_clash else 'proxy-stack'
            body = b'' if method == 'HEAD' else (self.store.current() / name).read_bytes()
            result = io.BytesIO(body)
            result.status = 200
            result.headers = Message()
            for key, value in (('Content-Type', mime + '; charset=utf-8'), ('Cache-Control', 'no-store'),
                               ('Referrer-Policy', 'no-referrer'), ('X-Content-Type-Options', 'nosniff'),
                               ('Vary', 'User-Agent'), ('profile-update-interval', '24'),
                               ('Content-Disposition', f'attachment; filename="{filename}"')):
                result.headers[key] = value
            return result
        for clean, name, mime in self.paths:
            if raw in (clean, '/' + name):
                body = b'' if method == 'HEAD' else (self.store.current() / name).read_bytes()
                result = io.BytesIO(body)
                result.status = 200
                result.headers = Message()
                for key, value in (('Content-Type', mime), ('Cache-Control', 'no-store'),
                                   ('Referrer-Policy', 'no-referrer'), ('X-Content-Type-Options', 'nosniff')):
                    result.headers[key] = value
                return result
        raise urllib.error.HTTPError(url, 404, 'not found', None, None)

    def test_verify_checks_both_aliases_and_all_embedded_resources(self):
        with patch('proxy_stack.cli.urllib.request.build_opener') as build:
            build.return_value.open.side_effect = self.open
            result = verify(self.store)
        self.assertEqual(result['http_verified'], len(self.paths) * 2)
        self.assertGreaterEqual(result['universal_verified'], 11)
        for clean, name, _ in self.paths:
            for alias in (clean, '/' + name):
                for method in ('GET', 'HEAD'):
                    self.assertIn((alias, method), self.calls)
        uni = universal_path(self.token)
        for suffix in ('', '?target=clash', '?target=mihomo', '?target=base64', '?target=shadowrocket', '?target=v2rayn'):
            self.assertIn((uni + suffix, 'GET'), self.calls)
        self.assertIn((uni, 'HEAD'), self.calls)
        portable = ('/' + self.token + '/quantumult-x/rules-portable',
                    'sub/' + self.token + '/qx/rules-portable.list', 'text/plain')
        self.assertIn(portable, self.paths)
        b64 = ('/' + self.token + '/base64', 'sub/' + self.token + '/base64.txt', 'text/plain')
        self.assertIn(b64, self.paths)
        config = json.loads((self.store.current() / self.paths[0][1]).read_text())
        for resource in config['rule-providers'].values():
            self.assertIn((resource['url'].removeprefix('https://proxy.example.com'), 'GET'), self.calls)

    def test_network_verification_releases_model_lock_and_rejects_publication_race(self):
        original = self.open
        def open_unlocked(request, timeout):
            with (self.store.locks / 'operation.lock').open('a') as lock:
                fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            return original(request, timeout)
        with patch('proxy_stack.cli.urllib.request.build_opener') as build:
            build.return_value.open.side_effect = open_unlocked
            verify(self.store)
        count = []
        def racing(request, timeout):
            response = open_unlocked(request, timeout)
            if not count:
                count.append(True)
                self.store.init(self.store.settings(self.store.state()))
            return response
        with patch('proxy_stack.cli.urllib.request.build_opener') as build:
            build.return_value.open.side_effect = racing
            with self.assertRaisesRegex(ValueError, 'publication changed'):
                verify(self.store)

    def test_verify_does_not_accept_wrong_body_or_mime_on_canonical_route(self):
        for failure in ('body', 'mime', 'privacy'):
            def bad(request, timeout):
                response = self.open(request, timeout)
                if not isinstance(request, str) and request.full_url.endswith('/quantumult-x/nodes'):
                    if failure == 'body':
                        response = io.BytesIO(b'wrong identity')
                        response.status = 200
                        response.headers = self.open(request, timeout).headers
                    else:
                        response.headers.replace_header('Content-Type' if failure == 'mime' else 'Referrer-Policy', 'text/html' if failure == 'mime' else 'wrong')
                return response
            with self.subTest(failure=failure), patch('proxy_stack.cli.urllib.request.build_opener') as build:
                build.return_value.open.side_effect = bad
                with self.assertRaises(ValueError):
                    verify(self.store)

    def test_links_use_clean_paths_and_full_app_name_without_rotating_identity(self):
        before = self.store.state()['users']
        output = io.StringIO()
        with patch.dict(os.environ, PROXY_STACK_DATA=str(self.store.root)), redirect_stdout(output):
            self.assertEqual(main(['links', '--labelled']), 0)
        text = output.getvalue()
        self.assertEqual(text.count('Quantumult X'), 4)
        self.assertNotIn('/sub/', text)
        for label, clean in labelled_paths(self.token):
            self.assertIn('https://proxy.example.com' + clean, text)
            self.assertIn(label + ': ', text)
        self.assertEqual(len(labelled_paths(self.token)), 7)
        self.assertEqual(labelled_paths(self.token)[0][1], '/' + self.token + '/sub')
        self.assertIn('?target=clash|base64', text)
        self.assertIn('https://proxy.example.com/' + self.token + '/base64', text)
        self.assertEqual(self.store.state()['users'], before)
